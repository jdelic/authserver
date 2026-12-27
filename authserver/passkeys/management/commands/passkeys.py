from typing import Any

from django.core.management.base import BaseCommand, CommandParser
from django.db.models import Count

from passkeys import algorithms
from passkeys.models import WebAuthnCredential


class Command(BaseCommand):
    help = "Shows information about registered passkeys."
    requires_migrations_checks = True

    def add_arguments(self, parser: CommandParser) -> None:
        subparsers = parser.add_subparsers(dest="scmd", title="subcommands", required=True)
        subparsers.add_parser(
            "algorithms",
            help="Count passkeys and users by signature algorithm, to see who is affected before disabling one "
                 "with PASSKEY_DISABLED_ALGORITHMS",
        )

    def _algorithms(self) -> None:
        counts = {
            row["algorithm"]: row for row in WebAuthnCredential.objects.order_by().values("algorithm").annotate(
                passkeys=Count("pk"), users=Count("user", distinct=True)
            )
        }
        known = [int(algorithm.cose) for algorithm in algorithms.ALGORITHMS]

        line = "%-10s %-9s %9s %7s"
        self.stdout.write(line % ("ALGORITHM", "STATUS", "PASSKEYS", "USERS"))
        for cose in known + sorted(set(counts) - set(known)):
            info = algorithms.get_algorithm(cose)
            row = counts.get(cose, {"passkeys": 0, "users": 0})
            self.stdout.write(line % (
                info.name if info else cose, "enabled" if algorithms.is_enabled(cose) else "disabled",
                row["passkeys"], row["users"],
            ))

    def handle(self, *args: Any, **options: Any) -> None:
        if options["scmd"] == "algorithms":
            self._algorithms()
