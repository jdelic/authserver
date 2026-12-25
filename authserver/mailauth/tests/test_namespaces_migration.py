from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from typing import Any, Dict, List, Optional, Tuple

from django.contrib.auth import authenticate
from django.contrib.auth.hashers import make_password
from django.core.management import call_command
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.db.migrations.loader import MigrationLoader
from django.test import TransactionTestCase

from mailauth.tests.test_namespaces import FastHasherMixin


MIGRATE_FROM = [("mailauth", "0030_alter_mnapplication_allowed_origins_and_more")]
# the tests check the result with the current models, so they need the current schema
MIGRATE_TO = MigrationLoader(None).graph.leaf_nodes("mailauth")


class NamespaceMigrationTests(FastHasherMixin, TransactionTestCase):
    def setUp(self) -> None:
        executor = MigrationExecutor(connection)
        executor.migrate(MIGRATE_FROM)
        self.apps = executor.loader.project_state(MIGRATE_FROM).apps
        self.Domain = self.apps.get_model("mailauth", "Domain")
        self.EmailAlias = self.apps.get_model("mailauth", "EmailAlias")
        self.MNUser = self.apps.get_model("mailauth", "MNUser")
        self.MailingList = self.apps.get_model("mailauth", "MailingList")
        self.domain = self.Domain.objects.create(name="example.com")
        self.password = make_password("secret")

    def tearDown(self) -> None:
        # remove whatever blocked the migration, then bring the schema back to the latest state
        self.MNUser.objects.update(delivery_mailbox=None)
        self.EmailAlias.objects.all().delete()
        self.MNUser.objects.all().delete()
        executor = MigrationExecutor(connection)
        executor.loader.build_graph()
        executor.migrate(executor.loader.graph.leaf_nodes())

    def migrate(self, targets: List[Tuple[str, str]]) -> None:
        executor = MigrationExecutor(connection)
        with redirect_stdout(StringIO()):
            executor.migrate(targets)

    def user(self, identifier: str, *aliases: str, delivery: Optional[str] = None, **kwargs: Any) -> Any:
        user = self.MNUser.objects.create(identifier=identifier, fullname=identifier, password=self.password,
                                          **kwargs)
        created = {}
        for prefix in aliases:
            created[prefix] = self.EmailAlias.objects.create(mailprefix=prefix, domain=self.domain, user=user)
        if delivery is None and aliases:
            delivery = aliases[0]
        if delivery is not None:
            user.delivery_mailbox = created[delivery]
            user.save()
        return user

    def schema_has_namespaces(self) -> Tuple[bool, bool]:
        with connection.cursor() as cursor:
            columns = [c.name for c in connection.introspection.get_table_description(cursor, "mailauth_mnuser")]
            constraints = connection.introspection.get_constraints(cursor, "mailauth_emailalias")
        return "namespace_alias_id" in columns, "emailalias_user_list_or_reserved" in constraints

    def resolve_all(self, addresses: List[str]) -> Dict[str, List[str]]:
        call_command("spapi", "install")
        result = {}
        with connection.cursor() as cursor:
            for address in addresses:
                cursor.execute("SELECT * FROM authserver_resolve_alias(%s)", [address])
                result[address] = sorted(r[0] for r in cursor.fetchall())
        return result

    def run_pre_upgrade_check(self) -> Tuple[int, str, str]:
        out, err = StringIO(), StringIO()
        code = 0
        with redirect_stdout(out), redirect_stderr(err):
            try:
                call_command("namespaces", "check", "--pre-upgrade", stdout=out, stderr=err)
            except SystemExit as exc:
                code = int(exc.code or 0)
        return code, out.getvalue(), err.getvalue()

    def test_migration_links_subusers_and_creates_reserved_aliases(self) -> None:
        jonas = self.user("jonas", "jonas", "jonas-shop", "jonas-leaked")
        self.EmailAlias.objects.filter(mailprefix="jonas-leaked").update(blacklisted=True)
        self.user("bob", "bob")
        ci1 = self.user("ci-reg-1", "ci-reg-1")
        ci2 = self.user("ci-reg-2", "ci-reg-2")
        nomad = self.user("nomad-deploy", "nomad-deploy")
        failsafe = self.user("jonas-failsafe", "jonas-failsafe")
        self.EmailAlias.objects.create(mailprefix="blocked", domain=self.domain, blacklisted=True)
        perm = self.apps.get_model("mailauth", "MNApplicationPermission").objects.create(
            name="IMAP", permission_name="mail.imap")
        failsafe.app_permissions.add(perm)
        jonas.app_permissions.add(perm)

        addresses = ["jonas@example.com", "jonas-shop@example.com", "jonas-leaked@example.com",
                     "jonas-failsafe@example.com", "jonas-other@example.com", "bob@example.com",
                     "ci-reg-1@example.com", "ci-reg-2@example.com", "ci@example.com", "ci-other@example.com",
                     "nomad-deploy@example.com", "blocked@example.com", "blocked-x@example.com"]
        routing_before = self.resolve_all(addresses)

        code, out, err = self.run_pre_upgrade_check()
        self.assertEqual(0, code, err)
        self.assertIn("Create reserved alias ci@example.com", out)
        self.assertIn("Link sub-user jonas-failsafe@example.com (user jonas-failsafe) to namespace jonas@example.com "
                      "(its mail credentials will open the mailbox of jonas)", out)
        self.assertIn("jonas can reset its password, change its permissions, deactivate and delete it", out)

        migration_out = StringIO()
        with redirect_stdout(migration_out):
            MigrationExecutor(connection).migrate(MIGRATE_TO)
        self.assertIn("Create reserved alias nomad@example.com", migration_out.getvalue())

        from mailauth import models
        ci = models.EmailAlias.objects.get(mailprefix="ci", domain__name="example.com")
        self.assertTrue(ci.is_reserved)
        self.assertTrue(ci.blacklisted)
        self.assertEqual({ci1.pk, ci2.pk}, set(ci.namespace_members.values_list("pk", flat=True)))
        nomad_base = models.EmailAlias.objects.get(mailprefix="nomad")
        self.assertEqual([nomad.pk], list(nomad_base.namespace_members.values_list("pk", flat=True)))
        self.assertEqual("jonas", models.EmailAlias.objects.get(namespace_members=failsafe.pk).mailprefix)
        self.assertIsNone(models.MNUser.objects.get(pk=jonas.pk).namespace_alias)
        self.assertEqual(jonas.pk, models.EmailAlias.objects.get(mailprefix="jonas-shop").user_id)
        self.assertTrue(models.EmailAlias.objects.get(mailprefix="blocked").is_reserved)
        self.assertEqual((True, True), self.schema_has_namespaces())

        # mail routing is unchanged
        self.assertEqual(routing_before, self.resolve_all(addresses))

        # logins
        for login, user in [("jonas@example.com", jonas), ("ci-reg-1@example.com", ci1),
                            ("nomad-deploy@example.com", nomad), ("jonas-failsafe@example.com", failsafe)]:
            self.assertEqual(user.pk, getattr(authenticate(username=login, password="secret"), "pk", None))
        self.assertEqual(jonas.pk, getattr(authenticate(username="jonas-shop@example.com", password="secret"), "pk",
                                           None))

        with connection.cursor() as cursor:
            cursor.execute("SELECT * FROM authserver_get_credentials(%s)", ["jonas@example.com"])
            self.assertEqual("jonas@example.com", cursor.fetchone()[2])
            cursor.execute("SELECT * FROM authserver_get_credentials(%s, %s)", ["jonas@example.com", "mail.imap"])
            self.assertEqual("jonas@example.com", cursor.fetchone()[2])
            # linked sub-users get the owner's mailbox, sub-users of reserved aliases no mailbox
            cursor.execute("SELECT * FROM authserver_get_credentials(%s)", ["jonas-failsafe@example.com"])
            self.assertEqual("jonas@example.com", cursor.fetchone()[2])
            cursor.execute("SELECT * FROM authserver_get_credentials(%s)", ["ci-reg-1@example.com"])
            self.assertIsNone(cursor.fetchone()[2])
            cursor.execute("SELECT * FROM authserver_get_credentials(%s, %s)",
                           ["jonas-failsafe@example.com", "mail.imap"])
            self.assertEqual("jonas@example.com", cursor.fetchone()[2])
            cursor.execute("SELECT * FROM authserver_get_credentials(%s, %s)", ["ci-reg-1@example.com", "mail.imap"])
            self.assertIsNone(cursor.fetchone())

        check_err = StringIO()
        with redirect_stderr(check_err):
            call_command("namespaces", "check", stderr=check_err)
        self.assertIn("follow the namespace rules", check_err.getvalue())

        # reverse
        self.migrate(MIGRATE_FROM)
        self.assertEqual((False, False), self.schema_has_namespaces())
        # reserved aliases are kept, no matter who created them
        self.assertEqual(3, self.EmailAlias.objects.filter(mailprefix__in=["ci", "nomad", "blocked"],
                                                           blacklisted=True, user=None).count())
        self.assertEqual(
            {"ci-reg-1", "ci-reg-2", "nomad-deploy", "jonas-failsafe", "jonas", "bob"},
            set(self.MNUser.objects.values_list("identifier", flat=True)),
        )
        self.assertEqual(routing_before, self.resolve_all(addresses))

    def test_links_subusers_to_an_existing_reserved_alias(self) -> None:
        existing = self.EmailAlias.objects.create(mailprefix="ci", domain=self.domain, blacklisted=True)
        ci1 = self.user("ci-reg-1", "ci-reg-1")

        code, out, err = self.run_pre_upgrade_check()
        self.assertEqual(0, code, err)
        self.assertIn("Link sub-user ci-reg-1@example.com (user ci-reg-1) to reserved namespace ci@example.com "
                      "(its mail credentials will have no mailbox)", out)

        self.migrate(MIGRATE_TO)
        from mailauth import models
        base = models.EmailAlias.objects.get(mailprefix="ci")
        self.assertTrue(base.is_reserved)
        self.assertEqual([ci1.pk], list(base.namespace_members.values_list("pk", flat=True)))

        # the alias existed before, so it survives the way back
        self.migrate(MIGRATE_FROM)
        self.assertTrue(self.EmailAlias.objects.get(pk=existing.pk).blacklisted)

    def assert_blocked(self, *messages: str) -> None:
        code, _, err = self.run_pre_upgrade_check()
        self.assertEqual(1, code)
        with self.assertRaises(RuntimeError) as cm:
            self.migrate(MIGRATE_TO)
        for message in messages:
            self.assertIn(message, err)
            self.assertIn(message, str(cm.exception))
        self.assertEqual((False, False), self.schema_has_namespaces())

    def test_alias_with_user_and_mailing_list_is_blocking(self) -> None:
        self.user("jonas", "jonas")
        mailing_list = self.MailingList.objects.create(name="list", addresses=["a@example.org"])
        self.EmailAlias.objects.update(forward_to=mailing_list)
        self.assert_blocked("jonas@example.com (case h): the alias has both a user (jonas) and a mailing list")

    def test_case_is_compared_like_the_database_does(self) -> None:
        # both are the same letter in upper case, but Python's lower() keeps them apart
        self.user("a", "\u03c3")
        self.user("b", "\u03c2")
        self.assert_blocked("\u03c3@example.com (case g)", "\u03c2@example.com (case g)")

    def test_namespaces_ignore_case(self) -> None:
        self.user("jonas", "jonas")
        failsafe = self.user("failsafe", "Jonas-failsafe")
        ci1 = self.user("ci-reg-1", "ci-reg-1")
        ci2 = self.user("ci-reg-2", "CI-reg-2")

        self.migrate(MIGRATE_TO)
        from mailauth import models
        self.assertEqual([failsafe.pk], list(models.EmailAlias.objects.get(mailprefix="jonas")
                                             .namespace_members.values_list("pk", flat=True)))
        self.assertEqual({ci1.pk, ci2.pk}, set(models.EmailAlias.objects.get(mailprefix__iexact="ci")
                                               .namespace_members.values_list("pk", flat=True)))
        with redirect_stderr(StringIO()):
            call_command("namespaces", "check", stderr=StringIO())
        self.migrate(MIGRATE_FROM)

    def test_lists_permissions_and_groups_lost_by_linked_subusers(self) -> None:
        Permission = self.apps.get_model("mailauth", "MNApplicationPermission")
        Group = self.apps.get_model("mailauth", "MNGroup")
        perms = {n: Permission.objects.create(name=n, permission_name=n)
                 for n in ["shared", "direct", "via-group", "owner-only"]}
        lost_group, shared_group = Group.objects.create(name="ops"), Group.objects.create(name="staff")
        lost_group.group_permissions.add(perms["via-group"], perms["shared"])

        jonas = self.user("jonas", "jonas")
        jonas.app_permissions.add(perms["shared"], perms["owner-only"])
        jonas.app_groups.add(shared_group)
        failsafe = self.user("jonas-failsafe", "jonas-failsafe")
        failsafe.app_permissions.add(perms["direct"])
        failsafe.app_groups.add(lost_group, shared_group)
        same = self.user("jonas-same", "jonas-same")
        same.app_permissions.add(perms["shared"])
        ci = self.user("ci-x", "ci-x")
        ci.app_permissions.add(perms["direct"])

        code, out, err = self.run_pre_upgrade_check()
        self.assertEqual(0, code, err)
        self.assertEqual([
            "  - loses permission direct (id %s)" % perms["direct"].pk,
            "  - loses permission via-group (id %s)" % perms["via-group"].pk,
            "  - loses group ops (id %s)" % lost_group.pk,
            "  - keeps all its permissions and groups",
        ], [line for line in out.splitlines() if " loses " in line or " keeps " in line])

        migration_out = StringIO()
        with redirect_stdout(migration_out):
            MigrationExecutor(connection).migrate(MIGRATE_TO)
        self.assertIn("loses permission via-group (id %s)" % perms["via-group"].pk, migration_out.getvalue())

        # the prediction matches what the code does after the migration
        from mailauth import models
        user = models.MNUser.objects.get(pk=failsafe.pk)
        self.assertEqual({"direct", "via-group"},
                         {p.permission_name for p in user.get_ineffective_app_permissions()})
        self.assertEqual(["ops"], [g.name for g in user.get_ineffective_app_groups()])
        self.migrate(MIGRATE_FROM)

    def test_blocking_rows_make_the_migration_fail_without_changes(self) -> None:
        mlist = self.MailingList.objects.create(name="list", addresses=["a@example.org"])

        def staff_in_reserved_group() -> None:
            self.user("ci-reg-1", "ci-reg-1")
            self.user("ci-reg-2", "ci-reg-2", is_staff=True)

        def owner_alias_as_delivery() -> None:
            self.user("jonas", "jonas", "jonas-main", delivery="jonas-main")

        def dashext_mailing_list() -> None:
            self.user("jonas", "jonas")
            self.EmailAlias.objects.create(mailprefix="jonas-list", domain=self.domain, forward_to=mlist)

        def plus_alias() -> None:
            self.user("jonas", "jonas", "jonas+x")

        def orphan_not_blacklisted() -> None:
            self.EmailAlias.objects.create(mailprefix="orphan", domain=self.domain)

        def other_users_alias_not_delivery() -> None:
            self.user("jonas", "jonas")
            self.user("mallory", "mallory", "jonas-mallory")

        def other_users_alias_with_two_aliases() -> None:
            self.user("jonas", "jonas")
            self.user("mallory", "jonas-mallory", "mallory")

        def aliases_differ_only_in_case() -> None:
            self.user("jonas", "jonas")
            self.user("mallory", "Jonas")

        cases = [
            (aliases_differ_only_in_case, "Jonas@example.com (case g)", "rename"),
            (staff_in_reserved_group, "ci-reg-2@example.com (case a)", "remove staff/superuser status"),
            (owner_alias_as_delivery, "jonas-main@example.com (case c)", "set the user's delivery mailbox to "
                                                                         "jonas@example.com"),
            (dashext_mailing_list, "jonas-list@example.com (case d)", "delete the alias"),
            (plus_alias, "jonas+x@example.com (case e)", "rename it without '+'"),
            (orphan_not_blacklisted, "orphan@example.com (case f)", "set 'Block email'"),
            (other_users_alias_not_delivery, "jonas-mallory@example.com (case b)", "give the alias to jonas"),
            (other_users_alias_with_two_aliases, "jonas-mallory@example.com (case b)",
             "move mallory's other aliases"),
        ]
        for make_fixture, row, fix in cases:
            with self.subTest(case=make_fixture.__name__):
                make_fixture()
                code, _, err = self.run_pre_upgrade_check()
                self.assertEqual(1, code)
                self.assertIn(row, err)

                with self.assertRaises(RuntimeError) as cm:
                    self.migrate(MIGRATE_TO)
                self.assertIn(row, str(cm.exception))
                self.assertIn(fix, str(cm.exception))
                self.assertEqual((False, False), self.schema_has_namespaces())
                self.assertFalse(self.EmailAlias.objects.filter(mailprefix="ci").exists())

                self.MNUser.objects.update(delivery_mailbox=None)
                self.EmailAlias.objects.all().delete()
                self.MNUser.objects.all().delete()
