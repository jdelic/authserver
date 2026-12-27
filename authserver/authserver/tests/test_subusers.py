from typing import Any, cast

from django.contrib.auth import authenticate
from django.test import TestCase
from django.test.utils import override_settings
from django.urls import reverse
from django.utils.html import escape

from authserver import selfservice_views
from authserver.selfservice_forms import SubUserEditForm
from authserver.selfservice_views import DASHBOARD_TAB_SUBUSERS
from mailauth import models
from mailauth.tests.test_namespaces import NamespaceFixtureMixin


@override_settings(ALLOWED_HOSTS=["testserver", "example.com"])
class SubUserSelfServiceTests(NamespaceFixtureMixin, TestCase):
    def setUp(self) -> None:
        self.create_fixtures()
        self.perm_mine = self.make_permission("perm.mine")
        self.perm_other = self.make_permission("perm.other")
        self.group_mine = models.MNGroup.objects.create(name="group.mine")
        self.group_other = models.MNGroup.objects.create(name="group.other")
        self.owner.app_permissions.add(self.perm_mine)
        self.owner.app_groups.add(self.group_mine)
        self.client.force_login(self.owner)

    def create_subuser(self, namespace: Any = None, extension: str = "failsafe", fullname: str = "Failsafe") -> Any:
        return self.client.post(reverse("selfservice-subuser-create"), {
            "namespace": (namespace or self.owner_alias).pk,
            "extension": extension,
            "fullname": fullname,
        })

    def test_dashboard_shows_logins_tab(self) -> None:
        sub = self.make_subuser(self.info_alias, "x")
        response = self.client.get(reverse("selfservice-dashboard") + "?tab=logins")
        self.assertEqual(200, response.status_code)
        self.assertEqual(DASHBOARD_TAB_SUBUSERS, response.context["active_tab"])
        self.assertContains(response, 'data-dashboard-tab="logins"')
        self.assertContains(response, "info-x<wbr>@example.com")
        self.assertContains(response, reverse("selfservice-subuser-edit", args=[sub.pk]))
        # only the owner's namespaces, never someone else's
        self.assertEqual(["info@example.com", "jonas@example.com"],
                         [n["alias"].address for n in response.context["namespaces"]])

    def test_owner_creates_subuser_and_sees_password_once(self) -> None:
        response = self.create_subuser()
        self.assertEqual(200, response.status_code)
        self.assertIn("no-cache", response["Cache-Control"])
        password = response.context["password"]
        self.assertContains(response, escape(password))

        sub = models.MNUser.objects.get(identifier="jonas-failsafe@example.com")
        self.assertEqual(self.owner_alias, sub.namespace_alias)
        self.assertEqual("jonas-failsafe", sub.delivery_mailbox.mailprefix)  # type: ignore[union-attr]
        self.assertEqual("Failsafe", sub.fullname)
        self.assertEqual(sub, authenticate(username="jonas-failsafe@example.com", password=password))

    def test_cannot_create_subuser_in_someone_elses_namespace(self) -> None:
        response = self.create_subuser(namespace=self.bob_alias)
        self.assertEqual(400, response.status_code)
        self.assertFalse(models.MNUser.objects.filter(namespace_alias__isnull=False).exists())

        reserved = self.make_reserved("ci")
        response = self.create_subuser(namespace=reserved)
        self.assertEqual(400, response.status_code)
        self.assertFalse(models.MNUser.objects.filter(namespace_alias__isnull=False).exists())

    def test_extension_is_validated(self) -> None:
        for extension in ["a-b", "a+b", "a b", "a@b"]:
            with self.subTest(extension=extension):
                self.assertEqual(400, self.create_subuser(extension=extension).status_code)
        self.assertFalse(models.MNUser.objects.filter(namespace_alias__isnull=False).exists())
        self.assertEqual(200, self.create_subuser(extension="Ci.Reg_1").status_code)
        self.assertTrue(models.MNUser.objects.filter(identifier="jonas-ci.reg_1@example.com").exists())

    def test_cannot_create_subuser_at_existing_owner_alias(self) -> None:
        self.make_owner_alias("failsafe")
        response = self.create_subuser()
        self.assertEqual(400, response.status_code)
        self.assertContains(response, "You already use jonas-failsafe@example.com as an alias", status_code=400)
        self.assertEqual(200, self.create_subuser(extension="other").status_code)
        self.assertEqual(400, self.create_subuser(extension="other").status_code)

    def test_edit_permissions_limited_to_owner(self) -> None:
        sub = self.make_subuser(self.owner_alias, "failsafe")
        sub.app_permissions.add(self.perm_other)  # granted by an admin
        url = reverse("selfservice-subuser-edit", args=[sub.pk])
        response = self.client.get(url)
        self.assertEqual(200, response.status_code)
        self.assertContains(response, "perm.mine")
        self.assertNotContains(response, "perm.other")
        self.assertContains(response, "group.mine")
        self.assertNotContains(response, "group.other")

        # forged POSTs
        for field, value in [("app_permissions", self.perm_other.pk), ("app_groups", self.group_other.pk)]:
            with self.subTest(field=field):
                response = self.client.post(url, {"fullname": "Sub", field: [value]})
                self.assertEqual(400, response.status_code)

        response = self.client.post(url, {"fullname": "Renamed", "app_permissions": [self.perm_mine.pk],
                                          "app_groups": [self.group_mine.pk]})
        self.assertEqual(302, response.status_code)
        sub.refresh_from_db()
        self.assertEqual("Renamed", sub.fullname)
        # the admin's grant is kept (and stays ineffective)
        self.assertEqual({self.perm_mine, self.perm_other}, set(sub.app_permissions.all()))
        self.assertEqual({self.perm_mine}, sub.get_all_app_permissions())
        self.assertEqual([self.group_mine], list(sub.app_groups.all()))

        response = self.client.post(url, {"fullname": "Renamed"})
        self.assertEqual(302, response.status_code)
        self.assertEqual({self.perm_other}, set(sub.app_permissions.all()))
        self.assertEqual([], list(sub.app_groups.all()))

    def test_owner_cannot_touch_other_owners_subusers(self) -> None:
        bob_sub = self.make_subuser(self.bob_alias, "sub")
        for name, method in [("selfservice-subuser-edit", "get"), ("selfservice-subuser-edit", "post"),
                             ("selfservice-subuser-password", "get"), ("selfservice-subuser-password", "post"),
                             ("selfservice-subuser-activate", "post"),
                             ("selfservice-subuser-deactivate", "post"), ("selfservice-subuser-delete", "get"),
                             ("selfservice-subuser-delete", "post")]:
            with self.subTest(view=name, method=method):
                response = getattr(self.client, method)(reverse(name, args=[bob_sub.pk]), {"fullname": "x"})
                self.assertEqual(404, response.status_code)
        bob_sub.refresh_from_db()
        self.assertTrue(bob_sub.is_active)
        self.assertEqual("Sub sub", bob_sub.fullname)

    def test_reset_password_activate_deactivate_and_delete(self) -> None:
        sub = self.make_subuser(self.owner_alias, "failsafe")
        svc = models.MNServiceUser.objects.create(user=sub, username="svc-failsafe")

        response = self.client.get(reverse("selfservice-subuser-password", args=[sub.pk]))
        self.assertContains(response, "Create a new password?")
        self.assertEqual(sub, authenticate(username="jonas-failsafe@example.com", password="subsecret"))
        response = self.client.post(reverse("selfservice-subuser-password", args=[sub.pk]))
        self.assertEqual(200, response.status_code)
        password = response.context["password"]
        self.assertIsNone(authenticate(username="jonas-failsafe@example.com", password="subsecret"))
        self.assertEqual(sub, authenticate(username="jonas-failsafe@example.com", password=password))

        self.client.post(reverse("selfservice-subuser-deactivate", args=[sub.pk]))
        sub.refresh_from_db()
        self.assertFalse(sub.is_active)
        self.assertIsNone(authenticate(username="jonas-failsafe@example.com", password=password))
        self.client.post(reverse("selfservice-subuser-activate", args=[sub.pk]))
        sub.refresh_from_db()
        self.assertTrue(sub.is_active)

        response = self.client.get(reverse("selfservice-subuser-delete", args=[sub.pk]))
        self.assertContains(response, "jonas-failsafe@example.com")
        self.assertContains(response, "svc-failsafe")
        self.assertTrue(models.MNUser.objects.filter(pk=sub.pk).exists())
        response = self.client.post(reverse("selfservice-subuser-delete", args=[sub.pk]))
        self.assertEqual(302, response.status_code)
        self.assertFalse(models.MNUser.objects.filter(pk=sub.pk).exists())
        self.assertFalse(models.MNServiceUser.objects.filter(pk=svc.pk).exists())
        self.assertFalse(models.EmailAlias.objects.filter(mailprefix="jonas-failsafe").exists())

    def test_alias_create_form_namespace_rules(self) -> None:
        url = reverse("selfservice-alias-create")
        for prefix in ["jonas+x", "bob-x", "nobase-x"]:
            with self.subTest(prefix=prefix):
                response = self.client.post(url, {"mailprefix": prefix, "domain": self.domain.pk})
                self.assertEqual(400, response.status_code)
                self.assertFalse(models.EmailAlias.objects.filter(mailprefix=prefix).exists())

        response = self.client.post(url, {"mailprefix": "jonas-shop", "domain": self.domain.pk})
        self.assertEqual(302, response.status_code)
        shop = models.EmailAlias.objects.get(mailprefix="jonas-shop")
        self.assertEqual(self.owner, shop.user)

        # owner aliases can be blocked, unblocked and deleted, but not turned into mailing lists
        self.client.post(reverse("selfservice-alias-block", args=[shop.pk]))
        shop.refresh_from_db()
        self.assertTrue(shop.blacklisted)
        self.client.post(reverse("selfservice-alias-unblock", args=[shop.pk]))
        shop.refresh_from_db()
        self.assertFalse(shop.blacklisted)
        response = self.client.get(reverse("selfservice-dashboard"))
        self.assertNotContains(response, reverse("selfservice-alias-convert-mailing-list", args=[shop.pk]))
        response = self.client.post(reverse("selfservice-alias-convert-mailing-list", args=[shop.pk]),
                                    {"name": "x", "addresses": "a@example.org"})
        self.assertEqual(400, response.status_code)
        shop.refresh_from_db()
        self.assertEqual(self.owner, shop.user)
        self.client.post(reverse("selfservice-alias-delete", args=[shop.pk]))
        self.assertFalse(models.EmailAlias.objects.filter(pk=shop.pk).exists())

    def test_deleting_base_alias_with_subusers_needs_confirmation(self) -> None:
        sub = self.make_subuser(self.info_alias, "x")
        models.MNServiceUser.objects.create(user=sub, username="svc-info-x")
        news = self.make_owner_alias("news", base=self.info_alias)
        url = reverse("selfservice-alias-delete", args=[self.info_alias.pk])

        response = self.client.post(url)
        self.assertEqual(200, response.status_code)
        self.assertContains(response, "info-x@example.com")
        self.assertContains(response, "svc-info-x")
        self.assertContains(response, "info-news@example.com")
        self.assertTrue(models.EmailAlias.objects.filter(pk=self.info_alias.pk).exists())

        # a login created after the page was shown needs a new confirmation
        confirmed = response.context["namespaces"][0].confirmation_keys
        late = self.make_subuser(self.info_alias, "late")
        response = self.client.post(url, {"confirmed": confirmed})
        self.assertEqual(200, response.status_code)
        self.assertContains(response, "the list has changed")
        self.assertContains(response, "info-late@example.com")
        self.assertEqual(2, models.MNUser.objects.filter(pk__in=[sub.pk, late.pk]).count())

        confirmed = response.context["namespaces"][0].confirmation_keys
        for key in confirmed:
            self.assertContains(response, 'name="confirmed" value="%s"' % key)
        response = self.client.post(url, {"confirmed": confirmed})
        self.assertEqual(302, response.status_code)
        self.assertFalse(models.EmailAlias.objects.filter(pk=self.info_alias.pk).exists())
        self.assertFalse(models.MNUser.objects.filter(pk=sub.pk).exists())
        self.assertFalse(models.EmailAlias.objects.filter(pk=news.pk).exists())
        self.assertTrue(models.MNUser.objects.filter(pk=self.owner.pk).exists())

    def test_bulk_deleting_base_aliases_with_subusers_needs_confirmation(self) -> None:
        sub = self.make_subuser(self.info_alias, "x")
        news = self.make_owner_alias("news", base=self.info_alias)
        shop = models.EmailAlias.objects.create(mailprefix="shop", domain=self.domain, user=self.owner)
        # the owner alias is selected too, but is deleted along with its base and only listed once
        alias_ids = [self.info_alias.pk, news.pk, shop.pk, self.owner_alias.pk]
        url = reverse("selfservice-alias-bulk")

        response = self.client.post(url, {"action": "delete", "alias_ids": alias_ids})
        self.assertEqual(200, response.status_code)
        self.assertTemplateUsed(response, "selfservice/alias_delete_confirm.html")
        content = response.content.decode("utf-8")
        self.assertIn("info-x@example.com", content)
        self.assertEqual(1, content.count("info-news@example.com"))
        self.assertIn("shop@example.com", content)
        # the primary delivery alias is never deleted, so it isn't offered either
        self.assertNotIn("jonas@example.com", content)
        self.assertEqual(4, models.EmailAlias.objects.filter(pk__in=alias_ids).count())
        self.assertTrue(models.MNUser.objects.filter(pk=sub.pk).exists())

        confirmed = response.context["namespaces"][0].confirmation_keys
        late = self.make_subuser(self.info_alias, "late")
        response = self.client.post(url, {"action": "delete", "alias_ids": alias_ids, "confirmed": confirmed})
        self.assertContains(response, "the list has changed")
        self.assertEqual(4, models.EmailAlias.objects.filter(pk__in=alias_ids).count())
        late.delete()

        response = self.client.post(url, {"action": "delete", "alias_ids": alias_ids, "confirmed": confirmed},
                                    follow=True)
        self.assertContains(response, "Deleted 3 aliases.")
        self.assertContains(response, "Also deleted 1 login in their namespaces.")
        self.assertContains(response, "Skipped 1 primary delivery alias.")
        self.assertEqual([self.owner_alias.pk], list(models.EmailAlias.objects.filter(pk__in=alias_ids)
                                                      .values_list("pk", flat=True)))
        self.assertFalse(models.MNUser.objects.filter(pk=sub.pk).exists())

    def test_edit_keeps_concurrent_password_reset_and_deactivation(self) -> None:
        sub = self.make_subuser(self.info_alias, "x")
        form = SubUserEditForm(self.owner, {"fullname": "New name", "app_permissions": [self.perm_mine.pk]},
                               instance=models.MNUser.objects.get(pk=sub.pk))
        self.assertTrue(form.is_valid(), form.errors)

        sub.set_password("changed")
        sub.is_active = False
        sub.save()
        form.save()

        sub = models.MNUser.objects.get(pk=sub.pk)
        self.assertEqual("New name", sub.fullname)
        self.assertEqual([self.perm_mine], list(sub.app_permissions.all()))
        self.assertFalse(sub.is_active)
        self.assertTrue(sub.check_password("changed"))

    def test_edit_saves_everything_or_nothing(self) -> None:
        sub = self.make_subuser(self.info_alias, "x")
        form = SubUserEditForm(self.owner, {"fullname": "New name", "app_permissions": [self.perm_mine.pk],
                                            "app_groups": [self.group_mine.pk]},
                               instance=models.MNUser.objects.get(pk=sub.pk))
        self.assertTrue(form.is_valid(), form.errors)
        form.cleaned_data["app_groups"] = [object()]
        with self.assertRaises(TypeError):
            form.save()

        sub.refresh_from_db()
        self.assertEqual("Sub x", sub.fullname)
        self.assertFalse(sub.app_permissions.exists())

    def test_bulk_deleting_aliases_without_namespace_content_needs_no_confirmation(self) -> None:
        shop = models.EmailAlias.objects.create(mailprefix="shop", domain=self.domain, user=self.owner)
        response = self.client.post(reverse("selfservice-alias-bulk"),
                                    {"action": "delete", "alias_ids": [shop.pk, self.info_alias.pk]}, follow=True)
        self.assertContains(response, "Deleted 2 aliases.")
        self.assertFalse(models.EmailAlias.objects.filter(pk__in=[shop.pk, self.info_alias.pk]).exists())

    def test_converting_base_alias_with_subusers_to_mailing_list_is_rejected(self) -> None:
        self.make_subuser(self.info_alias, "x")
        response = self.client.post(reverse("selfservice-alias-convert-mailing-list", args=[self.info_alias.pk]),
                                    {"name": "x", "addresses": "a@example.org"})
        self.assertEqual(400, response.status_code)
        self.assertContains(response, "info-x@example.com", status_code=400)
        self.info_alias.refresh_from_db()
        self.assertEqual(self.owner, self.info_alias.user)


@override_settings(ALLOWED_HOSTS=["testserver", "example.com"])
class SubUserDashboardRestrictionTests(NamespaceFixtureMixin, TestCase):
    def setUp(self) -> None:
        self.create_fixtures()
        self.sub = self.make_subuser(self.owner_alias, "failsafe")
        self.client.force_login(self.sub)

    def test_subuser_dashboard_hides_alias_mailing_list_and_logins_tabs(self) -> None:
        response = self.client.get(reverse("selfservice-dashboard"))
        self.assertEqual(200, response.status_code)
        self.assertEqual("service-users", response.context["active_tab"])
        for tab in ["aliases", "mailing-lists", "logins"]:
            self.assertNotContains(response, 'data-dashboard-tab="%s"' % tab)
            self.assertNotContains(response, 'data-dashboard-panel="%s"' % tab)
        self.assertContains(response, 'data-dashboard-tab="service-users"')
        self.assertContains(response, 'data-dashboard-tab="email-agent-tokens"')
        self.assertContains(response, "This login belongs to <strong>jonas@example.com</strong>")

        response = self.client.get(reverse("selfservice-dashboard") + "?tab=aliases")
        self.assertEqual("service-users", response.context["active_tab"])
        response = self.client.get("/")
        self.assertEqual(200, response.status_code)
        self.assertEqual("service-users", response.context["active_tab"])

    def test_only_these_views_allow_subusers(self) -> None:
        # extend this list deliberately: everything else must stay closed to sub-users
        self.assertFalse(selfservice_views.SelfServiceAccessMixin.subuser_allowed)
        allowed = {
            name for name, view in vars(selfservice_views).items()
            if isinstance(view, type) and issubclass(view, selfservice_views.SelfServiceAccessMixin)
            and view.subuser_allowed
        }
        self.assertEqual({
            "DashboardView",
            "ServiceUserCreateView",
            "ServiceUserDeleteView",
            "EmailAgentAuthTokenCreateView",
            "EmailAgentAuthTokenCleanupView",
            "EmailAgentAuthTokenBurnView",
        }, allowed)

    def test_subuser_cannot_use_alias_mailing_list_or_login_views(self) -> None:
        mlist = models.MailingList.objects.create(name="list", addresses=["a@example.org"], owner=self.sub)
        list_alias = models.EmailAlias.objects.create(mailprefix="team", domain=self.domain, forward_to=mlist)
        alias_id = cast(int, self.sub.delivery_mailbox_id)
        requests = [
            ("post", reverse("selfservice-alias-create"), {"mailprefix": "jonas-more", "domain": self.domain.pk}),
            ("post", reverse("selfservice-alias-bulk"), {"action": "block", "alias_ids": [alias_id]}),
            ("post", reverse("selfservice-alias-block", args=[alias_id]), {}),
            ("post", reverse("selfservice-alias-delete", args=[alias_id]), {}),
            ("get", reverse("selfservice-alias-convert-mailing-list", args=[alias_id]), {}),
            ("get", reverse("selfservice-mailing-list-edit", args=[list_alias.pk]), {}),
            ("post", reverse("selfservice-mailing-list-delete", args=[list_alias.pk]), {}),
            ("post", reverse("selfservice-subuser-create"),
             {"namespace": self.owner_alias.pk, "extension": "x", "fullname": "x"}),
        ]
        for method, url, data in requests:
            with self.subTest(url=url):
                self.assertEqual(403, getattr(self.client, method)(url, data).status_code)
        self.assertEqual(1, models.EmailAlias.objects.filter(user=self.sub).count())
        self.assertFalse(models.EmailAlias.objects.get(pk=alias_id).blacklisted)
        self.assertTrue(models.EmailAlias.objects.filter(pk=list_alias.pk).exists())
        self.assertEqual(1, models.MNUser.objects.filter(namespace_alias__isnull=False).count())

    def test_subuser_can_manage_service_users_and_tokens(self) -> None:
        response = self.client.post(reverse("selfservice-service-user-create"), {
            "username": "6c1f6b8e-9a7c-4b7a-9f39-2c2b3cbd2d11", "password": "svc-password-123", "description": "x",
        })
        self.assertEqual(302, response.status_code)
        self.assertTrue(models.MNServiceUser.objects.filter(user=self.sub).exists())
        response = self.client.post(reverse("selfservice-email-agent-auth-token-create"))
        self.assertEqual(302, response.status_code)
        self.assertTrue(models.EmailAgentAuthToken.objects.filter(creator=self.sub).exists())
