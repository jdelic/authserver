import base64
import json
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from typing import Any, Dict, List, Optional, Tuple, cast
from unittest import mock

from django.contrib.auth import authenticate, SESSION_KEY
from django.core.exceptions import ValidationError
from django.core.management import call_command
from django.db import connection, IntegrityError, transaction
from django.test import TestCase
from django.test.utils import override_settings
from django.urls import reverse

from authserver.selfservice_forms import EmailAliasCreateForm
from mailauth import models, namespaces
from mailauth.auth import UnixCryptCompatibleSHA256Hasher
from mailauth.oauth2 import ClientPermissionValidator
from mailauth.utils import generate_rsa_key


class FastHasherMixin:
    """
    The production hasher uses over a million rounds. Use fewer in these tests, verification reads the round
    count from the stored hash.
    """
    _rounds_patch: Any

    @classmethod
    def setUpClass(cls) -> None:
        cls._rounds_patch = mock.patch.object(UnixCryptCompatibleSHA256Hasher, "rounds", 1000)
        cls._rounds_patch.start()
        super().setUpClass()  # type: ignore[misc]

    @classmethod
    def tearDownClass(cls) -> None:
        super().tearDownClass()  # type: ignore[misc]
        cls._rounds_patch.stop()


class NamespaceFixtureMixin(FastHasherMixin):
    domain: models.Domain
    owner: models.MNUser
    owner_alias: models.EmailAlias
    info_alias: models.EmailAlias
    bob: models.MNUser
    bob_alias: models.EmailAlias

    def create_fixtures(self) -> None:
        self.domain = models.Domain.objects.create(name="example.com", jwtkey=generate_rsa_key().private_key,
                                                   jwt_subdomains=True)
        self.owner, self.owner_alias = self.make_main_user("jonas")
        self.info_alias = models.EmailAlias.objects.create(mailprefix="info", domain=self.domain, user=self.owner)
        self.bob, self.bob_alias = self.make_main_user("bob")

    def make_main_user(self, name: str, **kwargs: Any) -> Tuple[models.MNUser, models.EmailAlias]:
        user = models.MNUser.objects.create_user(identifier=name, fullname=name.title(), password="secret", **kwargs)
        alias = models.EmailAlias.objects.create(mailprefix=name, domain=self.domain, user=user)
        user.delivery_mailbox = alias
        user.save()
        return user, alias

    def make_subuser(self, base: models.EmailAlias, ext: str, password: str = "subsecret",
                     **kwargs: Any) -> models.MNUser:
        address = "%s-%s@%s" % (base.mailprefix, ext, base.domain.name)
        user = models.MNUser.objects.create_user(identifier=address, fullname="Sub %s" % ext, password=password,
                                                 namespace_alias=base, **kwargs)
        user.full_clean()
        alias = models.EmailAlias(mailprefix="%s-%s" % (base.mailprefix, ext), domain=base.domain, user=user)
        alias.full_clean()
        alias.save()
        user.delivery_mailbox = alias
        user.full_clean()
        user.save()
        return user

    def make_owner_alias(self, ext: str, blacklisted: bool = False,
                         base: Optional[models.EmailAlias] = None) -> models.EmailAlias:
        base = base or self.owner_alias
        alias = models.EmailAlias(mailprefix="%s-%s" % (base.mailprefix, ext), domain=base.domain, user=base.user,
                                  blacklisted=blacklisted)
        alias.full_clean()
        alias.save()
        return alias

    def make_reserved(self, prefix: str) -> models.EmailAlias:
        alias = models.EmailAlias(mailprefix=prefix, domain=self.domain, blacklisted=True)
        alias.full_clean()
        alias.save()
        return alias

    def make_permission(self, name: str) -> models.MNApplicationPermission:
        return models.MNApplicationPermission.objects.create(name=name, permission_name=name)


class CaseInsensitiveAliasTests(NamespaceFixtureMixin, TestCase):
    def setUp(self) -> None:
        self.create_fixtures()

    def test_aliases_differing_only_in_case_are_rejected(self) -> None:
        other, _ = self.make_main_user("other")
        with self.assertRaisesMessage(ValidationError, "already exists"):
            models.EmailAlias(mailprefix="Jonas", domain=self.domain, user=other).full_clean()
        with self.assertRaises(IntegrityError), transaction.atomic():
            models.EmailAlias.objects.create(mailprefix="Jonas", domain=self.domain, user=other)

    def test_self_service_rejects_alias_differing_only_in_case(self) -> None:
        other, _ = self.make_main_user("other")
        form = EmailAliasCreateForm(other, {"mailprefix": "JONAS", "domain": self.domain.pk})
        self.assertFalse(form.is_valid())
        self.assertIn("already exists", str(form.errors))

    def test_namespace_matching_ignores_case(self) -> None:
        other, _ = self.make_main_user("other")
        with self.assertRaisesMessage(ValidationError, "belongs to another user"):
            models.EmailAlias(mailprefix="Jonas-x", domain=self.domain, user=other).full_clean()

        label = models.EmailAlias(mailprefix="Jonas-x", domain=self.domain, user=self.owner)
        label.full_clean()
        label.save()
        self.owner.full_clean()
        self.assertEqual([label], list(namespaces.namespace_aliases(self.owner_alias)))


class SplitPrefixTests(TestCase):
    def test_split_prefix(self) -> None:
        self.assertEqual(("jonas", None), namespaces.split_prefix("jonas"))
        self.assertEqual(("jonas", "shop"), namespaces.split_prefix("jonas-shop"))
        self.assertEqual(("a", "b-c"), namespaces.split_prefix("a-b-c"))
        self.assertEqual(("jonas", "x"), namespaces.split_prefix("jonas+x"))
        self.assertEqual(("a", "b-c"), namespaces.split_prefix("a+b-c"))
        self.assertEqual(("a", "b+c"), namespaces.split_prefix("a-b+c"))
        self.assertTrue(namespaces.is_base_prefix("jonas"))
        self.assertFalse(namespaces.is_base_prefix("jonas-x"))
        self.assertFalse(namespaces.is_base_prefix("jonas+x"))


class EmailAliasValidationTests(NamespaceFixtureMixin, TestCase):
    def setUp(self) -> None:
        self.create_fixtures()

    def assertAliasInvalid(self, alias: models.EmailAlias, fragment: str) -> None:
        with self.assertRaises(ValidationError) as cm:
            alias.full_clean()
        self.assertIn(fragment, " ".join(cm.exception.messages))

    def test_plus_is_rejected(self) -> None:
        self.assertAliasInvalid(models.EmailAlias(mailprefix="jonas+x", domain=self.domain, user=self.owner),
                                "'+' is not allowed")
        self.assertAliasInvalid(models.EmailAlias(mailprefix="other+x", domain=self.domain, user=self.owner),
                                "'+' is not allowed")

    def test_dashext_without_base_is_rejected(self) -> None:
        self.assertAliasInvalid(models.EmailAlias(mailprefix="nobase-x", domain=self.domain, user=self.owner),
                                "doesn't exist")

    def test_dashext_under_mailing_list_base_is_rejected(self) -> None:
        mlist = models.MailingList.objects.create(name="list", addresses=["a@example.org"])
        models.EmailAlias.objects.create(mailprefix="team", domain=self.domain, forward_to=mlist)
        self.assertAliasInvalid(models.EmailAlias(mailprefix="team-x", domain=self.domain, user=self.owner),
                                "is a mailing list")

    def test_dashext_mailing_list_is_rejected(self) -> None:
        mlist = models.MailingList.objects.create(name="list", addresses=["a@example.org"])
        self.assertAliasInvalid(models.EmailAlias(mailprefix="jonas-list", domain=self.domain, forward_to=mlist),
                                "can't be mailing lists")

    def test_dashext_owned_by_other_main_user_is_rejected(self) -> None:
        self.assertAliasInvalid(models.EmailAlias(mailprefix="jonas-bob", domain=self.domain, user=self.bob),
                                "belongs to another user")

    def test_dashext_owned_by_subuser_of_other_owner_is_rejected(self) -> None:
        bob_sub = self.make_subuser(self.bob_alias, "sub")
        bob_sub.delivery_mailbox = None
        bob_sub.save()
        models.EmailAlias.objects.filter(user=bob_sub).delete()
        self.assertAliasInvalid(models.EmailAlias(mailprefix="jonas-sub", domain=self.domain, user=bob_sub),
                                "belongs to another user")

    def test_valid_subuser_alias_and_owner_alias_are_accepted(self) -> None:
        sub = self.make_subuser(self.owner_alias, "failsafe")
        self.assertEqual("jonas-failsafe", cast(models.EmailAlias, sub.delivery_mailbox).mailprefix)
        self.make_owner_alias("shop")
        self.make_owner_alias("leaked", blacklisted=True)
        self.make_owner_alias("a-b-c")
        self.make_owner_alias("news", base=self.info_alias)

    def test_subuser_owns_exactly_one_alias(self) -> None:
        sub = self.make_subuser(self.owner_alias, "failsafe")
        self.assertAliasInvalid(models.EmailAlias(mailprefix="jonas-second", domain=self.domain, user=sub),
                                "can only own one alias")
        self.assertAliasInvalid(models.EmailAlias(mailprefix="subbase", domain=self.domain, user=sub),
                                "is a sub-user")

    def test_reserved_aliases(self) -> None:
        self.assertAliasInvalid(models.EmailAlias(mailprefix="ci", domain=self.domain, blacklisted=False),
                                "reserved alias")
        self.assertAliasInvalid(models.EmailAlias(mailprefix="ci-x", domain=self.domain, blacklisted=True),
                                "Reserved aliases can't contain")
        reserved = self.make_reserved("ci")
        self.assertTrue(reserved.is_reserved)
        self.assertIn("(Reserved)", str(reserved))
        # nobody but sub-users can live in a reserved namespace
        self.assertAliasInvalid(models.EmailAlias(mailprefix="ci-x", domain=self.domain, user=self.owner),
                                "reserved namespace")
        sub = self.make_subuser(reserved, "reg-1")
        self.assertEqual(reserved, sub.namespace_alias)

    def test_check_constraint_rejects_unblocked_alias_without_target(self) -> None:
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                models.EmailAlias.objects.create(mailprefix="orphan", domain=self.domain, blacklisted=False)
        models.EmailAlias.objects.create(mailprefix="orphan", domain=self.domain, blacklisted=True)
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                models.EmailAlias.objects.filter(mailprefix="orphan").update(blacklisted=False)

    def test_moving_a_delivery_mailbox_to_another_user_is_rejected(self) -> None:
        self.owner_alias.user = self.bob
        self.assertAliasInvalid(self.owner_alias, "is the delivery mailbox of jonas")


class LifecycleTests(NamespaceFixtureMixin, TestCase):
    def setUp(self) -> None:
        self.create_fixtures()
        self.sub_a = self.make_subuser(self.owner_alias, "a")
        self.sub_b = self.make_subuser(self.owner_alias, "b")
        self.sub_info = self.make_subuser(self.info_alias, "x")
        self.bob_sub = self.make_subuser(self.bob_alias, "y")
        self.service_user = models.MNServiceUser.objects.create(user=self.sub_a, username="svc-sub-a")
        self.shop = self.make_owner_alias("shop")
        self.info_news = self.make_owner_alias("news", base=self.info_alias)

    def assertGone(self, *objs: Any) -> None:
        for obj in objs:
            self.assertFalse(type(obj).objects.filter(pk=obj.pk).exists(), "%s still exists" % obj)

    def assertExists(self, *objs: Any) -> None:
        for obj in objs:
            self.assertTrue(type(obj).objects.filter(pk=obj.pk).exists(), "%s is gone" % obj)

    def test_deleting_a_base_alias_deletes_exactly_its_namespace(self) -> None:
        info_sub_alias = self.sub_info.delivery_mailbox
        self.info_alias.delete()
        self.assertGone(self.sub_info, info_sub_alias, self.info_news)
        self.assertExists(self.owner, self.sub_a, self.sub_b, self.bob_sub, self.shop)

    def test_deleting_a_base_alias_via_queryset(self) -> None:
        models.EmailAlias.objects.filter(pk=self.info_alias.pk).delete()
        self.assertGone(self.sub_info, self.info_news)
        self.assertExists(self.owner, self.sub_a, self.shop)

    def test_deleting_the_owners_delivery_alias_deletes_owner_and_all_subusers(self) -> None:
        self.owner_alias.delete()
        self.assertGone(self.owner, self.sub_a, self.sub_b, self.sub_info, self.service_user, self.shop,
                        self.info_news)
        self.assertExists(self.bob, self.bob_sub)

    def test_deleting_the_owner_deletes_all_subusers(self) -> None:
        models.MNUser.objects.filter(pk=self.owner.pk).delete()
        self.assertGone(self.sub_a, self.sub_b, self.sub_info, self.service_user)
        self.assertExists(self.bob, self.bob_sub)

    def test_deleting_a_subuser_deletes_its_alias_and_service_users(self) -> None:
        alias = self.sub_a.delivery_mailbox
        self.sub_a.delete()
        self.assertGone(alias, self.service_user)
        self.assertExists(self.owner, self.sub_b, self.owner_alias)

    def test_moving_or_renaming_a_base_alias_with_subusers_is_rejected(self) -> None:
        other_domain = models.Domain.objects.create(name="example.net")
        for field, value in [("mailprefix", "renamed"), ("domain", other_domain), ("user", self.bob)]:
            alias = models.EmailAlias.objects.get(pk=self.info_alias.pk)
            setattr(alias, field, value)
            with self.subTest(field=field):
                with self.assertRaises(ValidationError) as cm:
                    alias.full_clean()
                self.assertIn("info-x@example.com", " ".join(cm.exception.messages))

        mlist = models.MailingList.objects.create(name="list", addresses=["a@example.org"])
        alias = models.EmailAlias.objects.get(pk=self.info_alias.pk)
        alias.user = None
        alias.forward_to = mlist
        with self.assertRaises(ValidationError):
            alias.full_clean()

        # blocking it is not a move
        alias = models.EmailAlias.objects.get(pk=self.info_alias.pk)
        alias.blacklisted = True
        alias.full_clean()

    def test_moving_a_base_alias_with_only_owner_aliases_is_rejected(self) -> None:
        self.sub_info.delete()
        alias = models.EmailAlias.objects.get(pk=self.info_alias.pk)
        alias.mailprefix = "renamed"
        with self.assertRaises(ValidationError) as cm:
            alias.full_clean()
        self.assertIn("info-news@example.com", " ".join(cm.exception.messages))

        self.info_news.delete()
        alias.full_clean()
        alias.save()

    def test_reserved_alias_can_be_given_an_owner(self) -> None:
        reserved = self.make_reserved("ci")
        ci_sub = self.make_subuser(reserved, "reg-1")
        reserved.user = self.bob
        reserved.full_clean()
        reserved.save()
        ci_sub.refresh_from_db()
        self.assertEqual(self.bob, ci_sub.namespace_owner)
        # but a sub-user can't own it
        reserved.user = self.sub_a
        with self.assertRaises(ValidationError):
            reserved.full_clean()


class MNUserValidationTests(NamespaceFixtureMixin, TestCase):
    def setUp(self) -> None:
        self.create_fixtures()

    def assertUserInvalid(self, user: models.MNUser, fragment: str) -> None:
        with self.assertRaises(ValidationError) as cm:
            user.full_clean()
        self.assertIn(fragment, " ".join(cm.exception.messages))

    def test_namespace_must_be_base_alias_of_main_user(self) -> None:
        user = models.MNUser.objects.create_user(identifier="new", fullname="New", password="x")
        shop = self.make_owner_alias("shop")
        user.namespace_alias = shop
        self.assertUserInvalid(user, "is not a base alias")

        sub = self.make_subuser(self.owner_alias, "sub")
        models.EmailAlias.objects.filter(user=sub).update(mailprefix="subbase")  # bypass validation
        user.namespace_alias = models.EmailAlias.objects.get(mailprefix="subbase")
        self.assertUserInvalid(user, "Sub-users can't have sub-users")

        mlist = models.MailingList.objects.create(name="list", addresses=["a@example.org"])
        user.namespace_alias = models.EmailAlias.objects.create(mailprefix="team", domain=self.domain,
                                                                forward_to=mlist)
        self.assertUserInvalid(user, "is a mailing list")

        self.owner.namespace_alias = self.owner_alias
        self.assertUserInvalid(self.owner, "its own namespace")

    def test_subuser_is_not_staff(self) -> None:
        sub = self.make_subuser(self.owner_alias, "sub")
        sub.is_staff = True
        self.assertUserInvalid(sub, "can't be staff")
        sub.is_staff = False
        sub.is_superuser = True
        self.assertUserInvalid(sub, "can't be staff")

    def test_subuser_owns_one_alias_under_namespace(self) -> None:
        sub = self.make_subuser(self.owner_alias, "sub")
        models.EmailAlias.objects.create(mailprefix="info-sub", domain=self.domain, user=sub)  # bypass validation
        self.assertUserInvalid(sub, "can only own one alias")

        models.EmailAlias.objects.filter(mailprefix="info-sub").delete()
        sub.namespace_alias = self.info_alias
        self.assertUserInvalid(sub, "is not in the namespace of info@example.com")

    def test_main_user_becoming_subuser_needs_valid_aliases(self) -> None:
        self.bob.namespace_alias = self.owner_alias
        self.assertUserInvalid(self.bob, "is not in the namespace")

    def test_main_user_delivery_mailbox_must_be_base_alias(self) -> None:
        shop = self.make_owner_alias("shop")
        self.owner.delivery_mailbox = shop
        self.assertUserInvalid(self.owner, "must be a base alias")

    def test_main_user_dashext_aliases_outside_own_namespace(self) -> None:
        shop = self.make_owner_alias("shop")
        models.EmailAlias.objects.filter(pk=shop.pk).update(user=self.bob)  # bypass validation
        self.assertUserInvalid(self.bob, "is not in one of this user's namespaces")

    def test_incomplete_subuser_without_alias_is_valid(self) -> None:
        user = models.MNUser.objects.create_user(identifier="new", fullname="New", password="x",
                                                 namespace_alias=self.owner_alias)
        user.full_clean()


@override_settings(ALLOWED_HOSTS=["testserver", "example.com"])
class AuthenticationTests(NamespaceFixtureMixin, TestCase):
    def setUp(self) -> None:
        self.create_fixtures()
        self.sub = self.make_subuser(self.owner_alias, "failsafe")
        self.service_user = models.MNServiceUser(user=self.sub, username="svc-failsafe")
        self.service_user.set_password("svc-secret")
        self.service_user.save()
        self.shop = self.make_owner_alias("shop")

    def checkpassword(self, username: str, password: Optional[str]) -> int:
        data = {"username": username}
        if password is not None:
            data["password"] = password
        response = self.client.post(reverse("checkpassword"), data=json.dumps(data), content_type="application/json",
                                    secure=True, HTTP_HOST="example.com")
        return response.status_code

    def login_form(self, username: str, password: str) -> Any:
        return self.client.post(reverse("authserver-login"), {"username": username, "password": password})

    def test_subuser_password_login(self) -> None:
        self.assertEqual(self.sub, authenticate(username="jonas-failsafe@example.com", password="subsecret"))
        self.assertEqual(self.sub, authenticate(username="svc-failsafe", password="svc-secret"))
        self.assertIsNone(authenticate(username="jonas-failsafe@example.com", password="secret"))
        self.assertEqual(200, self.checkpassword("jonas-failsafe@example.com", "subsecret"))
        self.assertEqual(200, self.checkpassword("svc-failsafe", "svc-secret"))
        self.assertEqual(200, self.checkpassword("jonas-failsafe@example.com", None))
        self.assertEqual(self.sub, models.MNUser.objects.resolve_user("jonas-failsafe@example.com"))

        response = self.login_form("jonas-failsafe@example.com", "subsecret")
        self.assertEqual(302, response.status_code)
        self.assertEqual(str(self.sub.pk), self.client.session[SESSION_KEY])

    def assertSubuserLoginFails(self) -> None:
        self.assertIsNone(authenticate(username="jonas-failsafe@example.com", password="subsecret"))
        self.assertIsNone(authenticate(username="svc-failsafe", password="svc-secret"))
        self.assertEqual(401, self.checkpassword("jonas-failsafe@example.com", "subsecret"))
        self.assertEqual(401, self.checkpassword("svc-failsafe", "svc-secret"))
        self.assertEqual(401, self.checkpassword("jonas-failsafe@example.com", None))
        with self.assertRaises(models.UnresolvableUserException):
            models.MNUser.objects.resolve_user("jonas-failsafe@example.com")

    def test_inactive_subuser_cannot_log_in(self) -> None:
        self.sub.is_active = False
        self.sub.save()
        self.assertSubuserLoginFails()

    def test_subuser_of_inactive_owner_cannot_log_in(self) -> None:
        self.owner.is_active = False
        self.owner.save()
        self.assertSubuserLoginFails()
        # resolve_user without require_active (used by management commands) still finds it
        self.assertEqual(self.sub, models.MNUser.objects.resolve_user("jonas-failsafe@example.com",
                                                                      require_active=False))

    def test_inactive_main_user_cannot_log_in(self) -> None:
        self.owner.is_active = False
        self.owner.save()
        self.assertIsNone(authenticate(username="jonas@example.com", password="secret"))
        self.assertEqual(401, self.checkpassword("jonas@example.com", "secret"))

    def test_deactivating_the_owner_ends_subuser_sessions(self) -> None:
        self.client.force_login(self.sub)
        self.assertEqual(200, self.client.get(reverse("selfservice-dashboard")).status_code)
        self.owner.is_active = False
        self.owner.save()
        response = self.client.get(reverse("selfservice-dashboard"))
        self.assertEqual(302, response.status_code)
        self.assertIn(reverse("authserver-login"), response["Location"])

    def test_owner_alias_logs_in_as_owner(self) -> None:
        # like every alias of a user, an owner alias is a login name of that user
        self.assertEqual(self.owner, authenticate(username="jonas-shop@example.com", password="secret"))
        self.assertEqual(200, self.checkpassword("jonas-shop@example.com", "secret"))
        self.assertEqual(200, self.checkpassword("jonas-shop@example.com", None))
        self.assertEqual(self.owner, models.MNUser.objects.resolve_user("jonas-shop@example.com"))
        self.assertIsNone(authenticate(username="jonas-shop@example.com", password="subsecret"))
        self.assertEqual(self.owner, authenticate(username="jonas@example.com", password="secret"))
        self.assertEqual(self.owner, authenticate(username="info@example.com", password="secret"))

    def test_alias_logs_in_as_the_user_it_belongs_to(self) -> None:
        # rows created by bulk updates that break the namespace rules still log in as the user they belong to
        models.EmailAlias.objects.filter(pk=self.shop.pk).update(user=self.bob)
        self.bob.set_password("bobsecret")
        self.bob.save()
        self.assertEqual(self.bob, authenticate(username="jonas-shop@example.com", password="bobsecret"))
        self.assertIsNone(authenticate(username="jonas-shop@example.com", password="secret"))
        models.EmailAlias.objects.filter(pk=cast(int, self.sub.delivery_mailbox_id)).update(mailprefix="subbase")
        self.assertEqual(self.sub, authenticate(username="subbase@example.com", password="subsecret"))

    def test_mailing_list_and_reserved_aliases_are_no_logins(self) -> None:
        mlist = models.MailingList.objects.create(name="list", addresses=["a@example.org"])
        models.EmailAlias.objects.create(mailprefix="team", domain=self.domain, forward_to=mlist)
        self.make_reserved("ci")
        self.assertIsNone(authenticate(username="team@example.com", password="secret"))
        self.assertIsNone(authenticate(username="ci@example.com", password="secret"))
        with self.assertRaises(models.UnresolvableUserException):
            models.MNUser.objects.resolve_user("team@example.com", require_active=False)

    def test_reserved_namespace_subusers_log_in(self) -> None:
        reserved = self.make_reserved("ci")
        ci_sub = self.make_subuser(reserved, "reg-1", password="cisecret")
        self.assertEqual(ci_sub, authenticate(username="ci-reg-1@example.com", password="cisecret"))
        self.assertTrue(ci_sub.is_login_allowed)
        self.assertIsNone(ci_sub.namespace_owner)


class PermissionTests(NamespaceFixtureMixin, TestCase):
    def setUp(self) -> None:
        self.create_fixtures()
        self.sub = self.make_subuser(self.owner_alias, "failsafe")
        self.perm_a = self.make_permission("perm.a")
        self.perm_b = self.make_permission("perm.b")
        self.group = models.MNGroup.objects.create(name="group")
        self.group.group_permissions.add(self.perm_b)

    def test_subuser_permissions_are_intersected_with_the_owner(self) -> None:
        self.sub.app_permissions.add(self.perm_a)
        self.sub.app_groups.add(self.group)
        self.assertEqual(set(), self.sub.get_all_app_permissions())
        self.assertEqual([], self.sub.get_effective_app_groups())
        self.assertEqual({self.perm_a, self.perm_b}, self.sub.get_ineffective_app_permissions())

        self.owner.app_permissions.add(self.perm_a)
        self.assertEqual({self.perm_a}, self.sub.get_all_app_permissions())
        self.assertTrue(self.sub.has_app_permission("perm.a"))
        self.assertFalse(self.sub.has_app_permission("perm.b"))

        # the owner gets perm.b directly: the sub-user's permission via the group becomes effective, the group
        # itself doesn't (the owner isn't a member)
        self.owner.app_permissions.add(self.perm_b)
        self.assertEqual({self.perm_a, self.perm_b}, self.sub.get_all_app_permissions())
        self.assertEqual([], self.sub.get_effective_app_groups())
        self.owner.app_groups.add(self.group)
        self.assertEqual([self.group], self.sub.get_effective_app_groups())

        # revoking from the owner revokes from the sub-user
        self.owner.app_permissions.remove(self.perm_a)
        self.assertEqual({self.perm_b}, self.sub.get_all_app_permissions())

    def test_reserved_namespace_subusers_are_not_intersected(self) -> None:
        ci_sub = self.make_subuser(self.make_reserved("ci"), "reg-1")
        ci_sub.app_permissions.add(self.perm_a)
        self.assertEqual({self.perm_a}, ci_sub.get_all_app_permissions())


class AdminTests(NamespaceFixtureMixin, TestCase):
    def setUp(self) -> None:
        self.create_fixtures()
        self.admin_user = models.MNUser.objects.create_superuser(identifier="admin", fullname="Admin",
                                                                 password="secret")
        self.client.force_login(self.admin_user)
        self.sub = self.make_subuser(self.info_alias, "x")
        self.shop = self.make_owner_alias("news", base=self.info_alias)

    def test_delete_confirmation_lists_subusers_and_owner_aliases(self) -> None:
        response = self.client.get(reverse("admin:mailauth_emailalias_delete", args=[self.info_alias.pk]))
        self.assertEqual(200, response.status_code)
        self.assertContains(response, "info-x@example.com")
        self.assertContains(response, "info-news@example.com")

        response = self.client.post(reverse("admin:mailauth_emailalias_delete", args=[self.info_alias.pk]),
                                    {"post": "yes"})
        self.assertEqual(302, response.status_code)
        self.assertFalse(models.MNUser.objects.filter(pk=self.sub.pk).exists())
        self.assertFalse(models.EmailAlias.objects.filter(pk=self.shop.pk).exists())

    def test_admin_creates_reserved_alias_with_block_email_forced(self) -> None:
        response = self.client.post(reverse("admin:mailauth_emailalias_add"), {
            "mailprefix": "ci", "domain": self.domain.pk, "user": "", "forward_to": "",
        })
        self.assertEqual(302, response.status_code, response.content)
        reserved = models.EmailAlias.objects.get(mailprefix="ci")
        self.assertTrue(reserved.is_reserved)
        self.assertTrue(reserved.blacklisted)

    def test_admin_assigning_owner_to_reserved_alias_warns(self) -> None:
        reserved = self.make_reserved("ci")
        self.make_subuser(reserved, "reg-1")
        response = self.client.get(reverse("admin:mailauth_emailalias_change", args=[reserved.pk]))
        self.assertContains(response, "ci-reg-1@example.com")
        self.assertContains(response, "makes that user the owner of these sub-users")

        response = self.client.post(reverse("admin:mailauth_emailalias_change", args=[reserved.pk]), {
            "mailprefix": "ci", "domain": self.domain.pk, "user": self.bob.pk, "forward_to": "", "blacklisted": "on",
        }, follow=True)
        self.assertIn("bob now owns the sub-users of ci@example.com: ci-reg-1@example.com.",
                      [str(m) for m in response.context["messages"]])

    def test_admin_warns_about_ineffective_subuser_permissions(self) -> None:
        perm = self.make_permission("perm.a")
        url = reverse("admin:mailauth_mnuser_change", args=[self.sub.pk])
        response = self.client.get(url)
        self.assertEqual(200, response.status_code)
        form = response.context["adminform"].form
        data = {}  # type: Dict[str, Any]
        for name, field in form.fields.items():
            value = form.initial.get(name, field.initial)
            if value is None or name in ("password", "last_login"):
                continue
            if isinstance(value, (list, tuple)):
                data[name] = [getattr(v, "pk", v) for v in value]
            elif isinstance(value, bool):
                if value:
                    data[name] = "on"
            else:
                data[name] = getattr(value, "pk", value)
        data["app_permissions"] = [perm.pk]
        data.update({"passkeys-TOTAL_FORMS": "0", "passkeys-INITIAL_FORMS": "0"})
        response = self.client.post(url, data, follow=True)
        self.assertEqual(200, response.status_code)
        self.assertTrue(any("these have no effect: permission perm.a" in str(m)
                            for m in response.context["messages"]))

    def test_owner_change_page_lists_subusers(self) -> None:
        response = self.client.get(reverse("admin:mailauth_mnuser_change", args=[self.owner.pk]))
        self.assertContains(response, "info-x@example.com")
        response = self.client.get(reverse("admin:mailauth_mnuser_changelist") + "?is_subuser=yes")
        self.assertContains(response, "info-x@example.com")
        self.assertNotContains(response, ">bob<")


class SPAPITests(NamespaceFixtureMixin, TestCase):
    def setUp(self) -> None:
        self.create_fixtures()
        self.imap = self.make_permission("mail.imap")
        self.sub = self.make_subuser(self.owner_alias, "failsafe")
        self.service_user = models.MNServiceUser(user=self.sub, username="svc-failsafe")
        self.service_user.set_password("svc-secret")
        self.service_user.save()
        self.shop = self.make_owner_alias("shop")
        self.blocked = self.make_owner_alias("leaked", blacklisted=True)
        call_command("spapi", "install")

    def credentials(self, login: str, permission: Optional[str] = None) -> Optional[Tuple[str, str, str]]:
        with connection.cursor() as cursor:
            if permission is None:
                cursor.execute("SELECT * FROM authserver_get_credentials(%s)", [login])
            else:
                cursor.execute("SELECT * FROM authserver_get_credentials(%s, %s)", [login, permission])
            return cursor.fetchone()

    def resolve(self, address: str) -> List[str]:
        with connection.cursor() as cursor:
            cursor.execute("SELECT * FROM authserver_resolve_alias(%s)", [address])
            return [r[0] for r in cursor.fetchall()]

    def iterate_users(self) -> List[str]:
        with connection.cursor() as cursor:
            cursor.execute("SELECT * FROM authserver_iterate_users()")
            return sorted(r[0] for r in cursor.fetchall())

    def test_subuser_gets_owner_mailbox(self) -> None:
        # the one-argument variant performs no permission check
        self.assertEqual(("jonas-failsafe@example.com", self.sub.__dict__["password"], "jonas@example.com"),
                         self.credentials("jonas-failsafe@example.com"))
        self.assertEqual(("svc-failsafe", self.service_user.__dict__["password"], "jonas@example.com"),
                         self.credentials("svc-failsafe"))

        # the two-argument variant returns the same rows if the sub-user has the permission
        self.owner.app_permissions.add(self.imap)
        self.assertIsNone(self.credentials("jonas-failsafe@example.com", "mail.imap"))
        self.assertIsNone(self.credentials("svc-failsafe", "mail.imap"))
        self.sub.app_permissions.add(self.imap)
        self.assertEqual(self.credentials("jonas-failsafe@example.com"),
                         self.credentials("jonas-failsafe@example.com", "mail.imap"))
        self.assertEqual(self.credentials("svc-failsafe"), self.credentials("svc-failsafe", "mail.imap"))

        # main users are unchanged
        self.assertEqual("jonas@example.com", cast(Tuple[str, str, str], self.credentials("jonas@example.com"))[2])
        self.assertEqual("jonas@example.com",
                         cast(Tuple[str, str, str], self.credentials("info@example.com", "mail.imap"))[2])

    def test_subuser_permission_is_intersected_with_owner(self) -> None:
        self.sub.app_permissions.add(self.imap)
        self.assertIsNone(self.credentials("jonas-failsafe@example.com", "mail.imap"))
        self.owner.app_permissions.add(self.imap)
        self.assertIsNotNone(self.credentials("jonas-failsafe@example.com", "mail.imap"))
        group = models.MNGroup.objects.create(name="mail")
        group.group_permissions.add(self.imap)
        self.owner.app_permissions.remove(self.imap)
        self.owner.app_groups.add(group)
        self.assertIsNotNone(self.credentials("svc-failsafe", "mail.imap"))

    def test_inactive_owner_or_subuser_gets_no_row(self) -> None:
        self.owner.app_permissions.add(self.imap)
        self.sub.app_permissions.add(self.imap)
        self.owner.is_active = False
        self.owner.save()
        for permission in [None, "mail.imap"]:
            self.assertIsNone(self.credentials("jonas-failsafe@example.com", permission))
            self.assertIsNone(self.credentials("svc-failsafe", permission))
        self.owner.is_active = True
        self.owner.save()
        self.sub.is_active = False
        self.sub.save()
        for permission in [None, "mail.imap"]:
            self.assertIsNone(self.credentials("jonas-failsafe@example.com", permission))
            self.assertIsNone(self.credentials("svc-failsafe", permission))

    def test_owner_alias_gets_a_row_like_every_alias(self) -> None:
        self.owner.app_permissions.add(self.imap)
        expected = ("jonas-shop@example.com", self.owner.__dict__["password"], "jonas@example.com")
        self.assertEqual(expected, self.credentials("jonas-shop@example.com"))
        self.assertEqual(expected, self.credentials("jonas-shop@example.com", "mail.imap"))
        # a row moved to another user by a bulk update returns that user's credentials
        models.EmailAlias.objects.filter(pk=self.shop.pk).update(user=self.bob)
        self.bob.app_permissions.add(self.imap)
        expected = ("jonas-shop@example.com", self.bob.__dict__["password"], "bob@example.com")
        self.assertEqual(expected, self.credentials("jonas-shop@example.com"))
        self.assertEqual(expected, self.credentials("jonas-shop@example.com", "mail.imap"))

    def test_reserved_namespace_subusers_get_a_row_without_mailbox(self) -> None:
        reserved = self.make_reserved("ci")
        ci_sub = self.make_subuser(reserved, "reg-1")
        svc = models.MNServiceUser.objects.create(user=ci_sub, username="svc-ci")
        svc.set_password("x")
        svc.save()
        ci_sub.refresh_from_db()
        svc.refresh_from_db()
        for login, password in [("ci-reg-1@example.com", ci_sub.__dict__["password"]),
                                ("svc-ci", svc.__dict__["password"])]:
            self.assertEqual((login, password, None), self.credentials(login))
            self.assertIsNone(self.credentials(login, "mail.imap"))
        ci_sub.app_permissions.add(self.imap)
        for login in ["ci-reg-1@example.com", "svc-ci"]:
            self.assertEqual(self.credentials(login), self.credentials(login, "mail.imap"))

    def test_user_without_delivery_mailbox_gets_a_row_without_mailbox(self) -> None:
        self.bob.app_permissions.add(self.imap)
        models.MNUser.objects.filter(pk=self.bob.pk).update(delivery_mailbox=None)
        expected = ("bob@example.com", self.bob.__dict__["password"], None)
        self.assertEqual(expected, self.credentials("bob@example.com"))
        self.assertEqual(expected, self.credentials("bob@example.com", "mail.imap"))

    def test_iterate_users_excludes_subusers(self) -> None:
        self.make_subuser(self.make_reserved("ci"), "reg-1")
        self.assertEqual(["bob@example.com", "jonas@example.com"], self.iterate_users())

    def test_mail_routing(self) -> None:
        self.assertEqual(["jonas@example.com"], self.resolve("jonas-failsafe@example.com"))
        self.assertEqual(["jonas@example.com"], self.resolve("jonas-shop@example.com"))
        self.assertEqual(["jonas@example.com"], self.resolve("jonas-anything@example.com"))
        self.assertEqual([], self.resolve("jonas-leaked@example.com"))
        self.make_subuser(self.make_reserved("ci"), "reg-1")
        self.assertEqual([], self.resolve("ci@example.com"))
        self.assertEqual([], self.resolve("ci-reg-1@example.com"))
        self.assertEqual([], self.resolve("ci-other@example.com"))


class NamespacesCommandTests(NamespaceFixtureMixin, TestCase):
    def setUp(self) -> None:
        self.create_fixtures()
        self.sub = self.make_subuser(self.owner_alias, "failsafe")

    def run_check(self, *args: str) -> Tuple[int, str, str]:
        out, err = StringIO(), StringIO()
        code = 0
        with redirect_stdout(out), redirect_stderr(err):
            try:
                call_command("namespaces", "check", *args, stdout=out, stderr=err)
            except SystemExit as exc:
                code = int(exc.code or 0)
        return code, out.getvalue(), err.getvalue()

    def test_check_passes_on_clean_data(self) -> None:
        code, _, err = self.run_check()
        self.assertEqual(0, code, err)

    def test_check_reports_drift(self) -> None:
        shop = self.make_owner_alias("shop")
        models.EmailAlias.objects.filter(pk=shop.pk).update(user=self.bob)
        models.EmailAlias.objects.create(mailprefix="x+y", domain=self.domain, user=self.bob)
        models.MNUser.objects.filter(pk=self.sub.pk).update(namespace_alias=self.info_alias)
        code, _, err = self.run_check()
        self.assertEqual(1, code)
        self.assertIn("alias jonas-shop@example.com", err)
        self.assertIn("alias x+y@example.com", err)
        self.assertIn("user jonas-failsafe@example.com", err)

    def test_user_command_sets_namespace(self) -> None:
        user = models.MNUser.objects.create_user(identifier="newsub", fullname="New", password="x")
        call_command("user", "edit", "newsub", "--set-namespace", "jonas@example.com")
        user.refresh_from_db()
        self.assertEqual(self.owner_alias, user.namespace_alias)
        call_command("emailalias", "create", "jonas-newsub@example.com", "-u", "newsub")
        call_command("user", "set-delivery-mailbox", "newsub", "jonas-newsub@example.com")
        user.refresh_from_db()
        self.assertEqual(user, authenticate(username="jonas-newsub@example.com", password="x"))

        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            call_command("user", "edit", "newsub", "--unset-namespace")
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            call_command("user", "edit", "bob", "--set-namespace", "jonas@example.com")
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            call_command("emailalias", "create", "jonas-bob@example.com", "-u", "bob")


class EmailAliasRemoveCommandTests(NamespaceFixtureMixin, TestCase):
    def setUp(self) -> None:
        self.create_fixtures()
        self.sub = self.make_subuser(self.info_alias, "x")
        models.MNServiceUser.objects.create(user=self.sub, username="svc-info-x")
        self.news = self.make_owner_alias("news", base=self.info_alias)

    def remove(self, confirm: Any) -> Tuple[str, str]:
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), mock.patch("mailauth.management.commands.emailalias.ask_for_confirmation",
                                              side_effect=confirm):
            try:
                call_command("emailalias", "remove", "info@example.com", stderr=err)
            except SystemExit:
                pass
        return out.getvalue(), err.getvalue()

    def test_lists_everything_that_is_deleted(self) -> None:
        dependents = ["login info-x@example.com", "service user svc-info-x", "alias info-news@example.com",
                      "alias info-x@example.com"]
        out, _ = self.remove(lambda *args, **kwargs: False)
        for dependent in dependents:
            self.assertIn("  - %s\n" % dependent, out)
        self.assertTrue(models.EmailAlias.objects.filter(pk=self.info_alias.pk).exists())

        _, err = self.remove(lambda *args, **kwargs: True)
        self.assertIn("Deleted 1 alias(es).", err)
        self.assertIn("Also deleted: %s" % ", ".join(dependents), err)
        self.assertFalse(models.EmailAlias.objects.filter(pk__in=[self.info_alias.pk, self.news.pk]).exists())
        self.assertFalse(models.MNUser.objects.filter(pk=self.sub.pk).exists())

    def test_deletes_nothing_if_the_list_changed_before_the_confirmation(self) -> None:
        def confirm(*args: Any, **kwargs: Any) -> bool:
            self.make_subuser(self.info_alias, "late")
            return True

        _, err = self.remove(confirm)
        self.assertIn("Nothing was deleted", err)
        self.assertEqual(2, models.MNUser.objects.filter(namespace_alias=self.info_alias).count())


class IdentityClaimsTests(NamespaceFixtureMixin, TestCase):
    def test_id_token_claims(self) -> None:
        self.create_fixtures()
        group = models.MNGroup.objects.create(name="staff")
        group.group_permissions.add(self.make_permission("perm.group"))
        self.owner.app_groups.add(group)
        self.owner.app_permissions.add(self.make_permission("perm.direct"))

        request = mock.Mock(user=self.owner)
        request.client.domain = self.domain
        claims = ClientPermissionValidator().get_additional_claims(request)  # type: Dict[str, Any]
        self.assertEqual(3605, claims.pop("exp") - claims.pop("nbf"))
        self.assertEqual({"perm.direct", "perm.group"}, set(claims.pop("scopes")))
        self.assertEqual({
            "sub": str(self.owner.pk),
            "email": "jonas@example.com",
            "username": "jonas@example.com",
            "groups": ["staff"],
            "email_verified": True,
            "iss": "example.com",
            "aud": "net.maurus.authclient",
        }, claims)
