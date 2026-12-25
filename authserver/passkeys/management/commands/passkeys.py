from collections import defaultdict
from typing import Any, Dict, Set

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

        line = "%-10s %-13s %-9s %9s %7s"
        self.stdout.write(line % ("ALGORITHM", "TYPE", "STATUS", "PASSKEYS", "USERS"))
        for cose in known + sorted(set(counts) - set(known)):
            info = algorithms.get_algorithm(cose)
            row = counts.get(cose, {"passkeys": 0, "users": 0})
            self.stdout.write(line % (
                info.name if info else cose, info.label if info else "Unknown",
                "enabled" if algorithms.is_enabled(cose) else "disabled", row["passkeys"], row["users"],
            ))

        algorithms_by_user = defaultdict(set)  # type: Dict[Any, Set[int]]
        for user_id, cose in WebAuthnCredential.objects.values_list("user_id", "algorithm"):
            algorithms_by_user[user_id].add(cose)
        current = {algorithm.cose for algorithm in algorithms.ALGORITHMS if not algorithm.legacy}
        only_older = sum(1 for used in algorithms_by_user.values() if not used & current)
        self.stdout.write("\nUsers with passkeys: %s, with only older algorithms: %s" %
                          (len(algorithms_by_user), only_older))

    def handle(self, *args: Any, **options: Any) -> None:
        if options["scmd"] == "algorithms":
            self._algorithms()
