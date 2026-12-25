from typing import Any, List, Tuple

from django.core.management import call_command
from django.db import connection
from django.test import TestCase

from mailauth import models
from mailauth.tests.test_namespaces import NamespaceFixtureMixin


class SPAPIServiceUserTests(TestCase):
    def setUp(self) -> None:
        self.domain = models.Domain.objects.create(name="example.com")
        self.user = models.MNUser.objects.create_user(
            identifier="alice",
            fullname="Alice Example",
            password="secret",
        )
        self.alias = models.EmailAlias.objects.create(
            mailprefix="alice",
            domain=self.domain,
            user=self.user,
        )
        self.user.delivery_mailbox = self.alias
        self.user.save()

        self.service_user = models.MNServiceUser.objects.create(
            user=self.user,
            username="svc-alice",
            description="IMAP bridge",
        )
        self.service_user.set_password("svc-secret")
        self.service_user.save()

    def test_get_credentials_supports_service_usernames(self) -> None:
        call_command("spapi", "install")

        with connection.cursor() as cursor:
            cursor.execute("SELECT username, password, primary_alias FROM authserver_get_credentials(%s)", ["svc-alice"])
            row = cursor.fetchone()

        self.assertIsNotNone(row)
        self.assertEqual("svc-alice", row[0])
        self.assertEqual(self.service_user.__dict__["password"], row[1])
        self.assertEqual("alice@example.com", row[2])

    def test_get_credentials_with_permission_supports_direct_permissions(self) -> None:
        permission = models.MNApplicationPermission.objects.create(
            name="IMAP Access",
            permission_name="mail.imap",
        )
        self.user.app_permissions.add(permission)  # type: ignore
        call_command("spapi", "install")

        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT username, password, primary_alias FROM authserver_get_credentials(%s, %s)",
                ["alice@example.com", "mail.imap"],
            )
            row = cursor.fetchone()

        self.assertIsNotNone(row)
        self.assertEqual("alice@example.com", row[0])
        self.assertEqual(self.user.__dict__["password"], row[1])
        self.assertEqual("alice@example.com", row[2])

    def test_get_credentials_with_permission_supports_group_permissions(self) -> None:
        permission = models.MNApplicationPermission.objects.create(
            name="SMTP Access",
            permission_name="mail.smtp",
        )
        group = models.MNGroup.objects.create(name="Mail Services")
        group.group_permissions.add(permission)  # type: ignore
        self.user.app_groups.add(group)  # type: ignore
        call_command("spapi", "install")

        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT username, password, primary_alias FROM authserver_get_credentials(%s, %s)",
                ["svc-alice", "mail.smtp"],
            )
            row = cursor.fetchone()

        self.assertIsNotNone(row)
        self.assertEqual("svc-alice", row[0])
        self.assertEqual(self.service_user.__dict__["password"], row[1])
        self.assertEqual("alice@example.com", row[2])

    def test_get_credentials_with_permission_filters_unauthorized_users(self) -> None:
        models.MNApplicationPermission.objects.create(
            name="SMTP Access",
            permission_name="mail.smtp",
        )
        call_command("spapi", "install")

        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT username, password, primary_alias FROM authserver_get_credentials(%s, %s)",
                ["alice@example.com", "mail.smtp"],
            )
            row = cursor.fetchone()

        self.assertIsNone(row)

    def test_get_credentials_rejects_inactive_users(self) -> None:
        self.user.is_active = False
        self.user.save()
        call_command("spapi", "install")

        for email in ["alice@example.com", "svc-alice"]:
            with self.subTest(email=email):
                with connection.cursor() as cursor:
                    cursor.execute(
                        "SELECT username, password, primary_alias FROM authserver_get_credentials(%s)",
                        [email],
                    )
                    row = cursor.fetchone()
                self.assertIsNone(row)

    def test_get_credentials_returns_users_without_delivery_mailbox(self) -> None:
        # whether a row without a mailbox is usable is up to the caller
        permission = models.MNApplicationPermission.objects.create(name="IMAP Access", permission_name="mail.imap")
        self.user.app_permissions.add(permission)  # type: ignore
        self.user.delivery_mailbox = None
        self.user.save()
        call_command("spapi", "install")

        for args in [["alice@example.com"], ["alice@example.com", "mail.imap"], ["svc-alice"],
                     ["svc-alice", "mail.imap"]]:
            with self.subTest(args=args):
                with connection.cursor() as cursor:
                    cursor.execute(
                        "SELECT username, password, primary_alias FROM authserver_get_credentials(%s)" % (
                            ", ".join(["%s"] * len(args))),
                        args,
                    )
                    row = cursor.fetchone()
                self.assertIsNotNone(row)
                self.assertEqual(args[0], row[0])
                self.assertIsNone(row[2])


class SPAPIIgnoresCaseTests(TestCase):
    def setUp(self) -> None:
        self.domain = models.Domain.objects.create(name="example.com")
        self.permission = models.MNApplicationPermission.objects.create(name="IMAP", permission_name="mail.imap")
        self.make_user("alice", "alice")
        self.make_user("bob", "Bob")
        call_command("spapi", "install")

    def make_user(self, identifier: str, mailprefix: str) -> None:
        user = models.MNUser.objects.create_user(identifier=identifier, fullname=identifier, password="secret")
        user.delivery_mailbox = models.EmailAlias.objects.create(mailprefix=mailprefix, domain=self.domain, user=user)
        user.save()
        user.app_permissions.add(self.permission)  # type: ignore

    def query(self, sql: str, *params: object) -> List[Tuple[Any, ...]]:
        with connection.cursor() as cursor:
            cursor.execute(sql, params)
            return cursor.fetchall()

    def test_get_credentials(self) -> None:
        for login, mailbox in [("Alice@example.com", "alice@example.com"), ("bob@example.com", "Bob@example.com")]:
            with self.subTest(login=login):
                expected = [(login, mailbox)]
                self.assertEqual(expected, self.query(
                    "SELECT username, primary_alias FROM authserver_get_credentials(%s)", login))
                self.assertEqual(expected, self.query(
                    "SELECT username, primary_alias FROM authserver_get_credentials(%s, %s)", login, "mail.imap"))

    def test_resolve_alias(self) -> None:
        for address, mailbox in [("Alice@example.com", "alice@example.com"), ("bob@example.com", "Bob@example.com"),
                                 ("ALICE-shop@example.com", "alice@example.com")]:
            with self.subTest(address=address):
                self.assertEqual([(mailbox,)], self.query("SELECT * FROM authserver_resolve_alias(%s)", address))

    def test_primary_address_is_delivered_instead_of_resolving_to_itself(self) -> None:
        for address in ["Alice@example.com", "bob@example.com", "Bob@example.com"]:
            with self.subTest(address=address):
                self.assertEqual([("virtmail",)],
                                 self.query("SELECT * FROM authserver_resolve_alias(%s, TRUE)", address))

    def test_blocked_alias_stays_blocked(self) -> None:
        models.EmailAlias.objects.create(mailprefix="Alice-Leaked", domain=self.domain,
                                         user=models.MNUser.objects.get(identifier="alice"), blacklisted=True)
        self.assertEqual([], self.query("SELECT * FROM authserver_resolve_alias(%s)", "alice-leaked@example.com"))


class SPAPILoginLookupTests(NamespaceFixtureMixin, TestCase):
    def setUp(self) -> None:
        self.create_fixtures()
        call_command("spapi", "install")

    def test_missing_permission_name_returns_nothing(self) -> None:
        with connection.cursor() as cursor:
            cursor.execute("SELECT * FROM authserver_get_credentials(%s)", ["jonas@example.com"])
            self.assertIsNotNone(cursor.fetchone())
            cursor.execute("SELECT * FROM authserver_get_credentials(%s, NULL)", ["jonas@example.com"])
            self.assertIsNone(cursor.fetchone())

    def test_only_the_api_functions_can_look_up_logins(self) -> None:
        with connection.cursor() as cursor:
            cursor.execute("CREATE ROLE spapi_test_mail")
            cursor.execute("GRANT USAGE ON SCHEMA public TO spapi_test_mail")
            call_command("spapi", "grant", "spapi_test_mail")
            cursor.execute("SELECT has_function_privilege('spapi_test_mail', 'authserver_find_login(varchar)', "
                           "'execute')")
            self.assertFalse(cursor.fetchone()[0])
            cursor.execute("SET ROLE spapi_test_mail")
            cursor.execute("SELECT primary_alias FROM authserver_get_credentials(%s)", ["jonas@example.com"])
            self.assertEqual("jonas@example.com", cursor.fetchone()[0])
            cursor.execute("RESET ROLE")
