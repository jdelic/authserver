import importlib
import sys
from typing import Any, List, Tuple

from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandParser
from django.db import connection

from mailauth import namespaces


# the namespaces migration's analysis, so the pre-upgrade check and the migration always agree
_namespace_migration = importlib.import_module("mailauth.migrations.0031_namespaces")


class Command(BaseCommand):
    help = "Checks email aliases and users against the dashext namespace rules."
    # --pre-upgrade must run before the namespaces migration has been applied
    requires_migrations_checks = False

    def add_arguments(self, parser: CommandParser) -> None:
        class SubCommandParser(CommandParser):
            def __init__(self, **kwargs: Any) -> None:
                super().__init__(**kwargs)

        subparsers = parser.add_subparsers(dest="scmd", title="subcommands", parser_class=SubCommandParser)
        check_sp = subparsers.add_parser(
            "check",
            help="Report aliases and users that violate the namespace rules (exit status 1 if any do)",
        )
        check_sp.add_argument(
            "--pre-upgrade", dest="pre_upgrade", action="store_true", default=False,
            help="Run before applying the namespaces migration: only reads columns that exist before the migration "
                 "and prints what the migration will do and which rows would make it fail.",
        )

    def _pre_upgrade(self) -> None:
        with connection.cursor() as cur:
            cur.execute("""
                SELECT "alias".id, "alias".mailprefix, "alias".domain_id, "domain".name, "alias".user_id,
                       "alias".forward_to_id, "alias".blacklisted
                FROM mailauth_emailalias AS "alias" JOIN mailauth_domain AS "domain" ON "domain".id="alias".domain_id
            """)
            aliases = [_namespace_migration.AliasRow(*row) for row in cur.fetchall()]
            cur.execute("""
                SELECT uuid, identifier, is_staff, is_superuser, delivery_mailbox_id FROM mailauth_mnuser
            """)
            users = [_namespace_migration.UserRow(*row) for row in cur.fetchall()]
            cur.execute("""
                SELECT mnuser_id FROM mailauth_mnuser_app_permissions
                UNION SELECT mnuser_id FROM mailauth_mnuser_app_groups
            """)
            users_with_permissions = [row[0] for row in cur.fetchall()]

        plan = _namespace_migration.analyze(aliases, users)
        summary = _namespace_migration.format_plan(plan, users, users_with_permissions)
        if summary:
            self.stdout.write("The namespaces migration will:\n%s\n" % summary)
        else:
            self.stdout.write("The namespaces migration has no data to change.\n")

        if plan.blocking:
            self.stderr.write(self.style.ERROR(_namespace_migration.format_blocking(plan.blocking)))
            sys.exit(1)

        self.stderr.write(self.style.SUCCESS("No rows block the namespaces migration."))

    def _check(self) -> None:
        from mailauth.models import EmailAlias, MNUser

        problems = []  # type: List[Tuple[str, str]]

        def collect(name: str, exc: ValidationError) -> None:
            for message in exc.messages:
                problems.append((name, message))

        for alias in EmailAlias.objects.select_related("domain", "user", "forward_to").order_by("domain__name",
                                                                                               "mailprefix"):
            try:
                alias.clean()
            except ValidationError as exc:
                collect("alias %s" % alias.address, exc)

            # rule 9 as checked at login time
            if alias.user is not None and namespaces.is_dashext_prefix(alias.mailprefix) and \
                    alias.user.is_subuser and not namespaces.is_valid_login_alias(alias):
                problems.append(("alias %s" % alias.address,
                                 "sub-user %s can't log in with it (it must be the sub-user's delivery mailbox in "
                                 "its namespace)" % alias.user.identifier))

        for user in MNUser.objects.select_related("delivery_mailbox__domain", "namespace_alias__domain",
                                                  "namespace_alias__user").order_by("identifier"):
            try:
                user.clean()
            except ValidationError as exc:
                collect("user %s" % user.identifier, exc)

            if user.is_subuser and user.delivery_mailbox_id is None:
                problems.append(("user %s" % user.identifier,
                                 "sub-user in the namespace of %s has no delivery mailbox and can't log in" %
                                 user.namespace_alias.address if user.namespace_alias else "?"))

        if problems:
            self.stderr.write(self.style.ERROR("%s namespace rule violation(s) found:" % len(problems)))
            for name, message in problems:
                self.stderr.write("  * %s: %s" % (name, message))
            sys.exit(1)

        self.stderr.write(self.style.SUCCESS("All aliases and users follow the namespace rules."))

    def handle(self, *args: Any, **options: Any) -> None:
        if options["scmd"] == "check":
            if options["pre_upgrade"]:
                self._pre_upgrade()
            else:
                self._check()
        else:
            self.stderr.write("Please specify a command.")
            self.stderr.write("Use django-admin.py namespaces --settings=authserver.settings --help to get help.")
            sys.exit(1)
