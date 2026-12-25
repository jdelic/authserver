from io import StringIO

from django.core.management import call_command
from django.db import connection
from django.test import TestCase

from mailauth import models
from mailauth.management.commands.spapi import Command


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


class SPAPIInstallTests(TestCase):
    """
    Uses predefined PostgreSQL roles, because the test user may not be allowed to create roles.
    """
    def run_spapi(self, *args: str) -> str:
        err = StringIO()
        call_command("spapi", *args, stderr=err)
        return err.getvalue()

    def can_execute(self, role: str, function: str = "authserver_get_credentials(varchar)") -> bool:
        with connection.cursor() as cursor:
            cursor.execute("SELECT has_function_privilege(%s, %s, 'execute')", [role, function])
            return bool(cursor.fetchone()[0])

    def test_only_granted_users_can_execute_the_functions(self) -> None:
        self.assertIn("No database user has been granted access", self.run_spapi("install"))
        self.assertFalse(self.can_execute("pg_monitor"))

        self.run_spapi("grant", "pg_monitor")
        # reinstalling keeps the grants
        self.assertIn("with access to the stored procedure API: pg_monitor", self.run_spapi("install"))
        for function in Command.spapi_signatures:
            self.assertTrue(self.can_execute("pg_monitor", function), function)
            self.assertFalse(self.can_execute("pg_signal_backend", function), function)
        # only used by the other functions
        self.assertFalse(self.can_execute("pg_monitor", "authserver_get_alias(varchar, varchar)"))
        self.assertNotIn("every database user", self.run_spapi("check", "--grant", "pg_monitor"))

    def test_check_reports_access_that_install_removes(self) -> None:
        self.run_spapi("install")
        with connection.cursor() as cursor:
            for function in Command.spapi_signatures:
                cursor.execute("GRANT EXECUTE ON FUNCTION %s TO PUBLIC" % function)
        self.assertIn("run 'spapi grant pg_monitor' first", self.run_spapi("check", "--grant", "pg_monitor"))

        self.run_spapi("grant", "pg_monitor")
        self.assertNotIn("every database user", self.run_spapi("check", "--grant", "pg_monitor"))
        self.run_spapi("install")
        self.assertTrue(self.can_execute("pg_monitor"))
        self.assertFalse(self.can_execute("pg_signal_backend"))

    def test_functions_have_a_fixed_search_path(self) -> None:
        self.run_spapi("install")
        with connection.cursor() as cursor:
            cursor.execute("SELECT proname, proconfig FROM pg_proc WHERE starts_with(proname, 'authserver_')")
            functions = cursor.fetchall()
            self.assertGreater(len(functions), len(Command.spapi_signatures))
            for name, config in functions:
                self.assertEqual(["search_path=public, pg_temp"], config, name)

            models.Domain.objects.create(name="example.com")
            cursor.execute("CREATE TEMP TABLE mailauth_domain (name varchar)")
            cursor.execute("SELECT authserver_check_domain('example.com')")
            self.assertEqual("example.com", cursor.fetchone()[0])
