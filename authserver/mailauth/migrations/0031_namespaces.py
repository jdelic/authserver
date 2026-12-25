"""
Dashext namespaces and sub-users.

Adds ``MNUser.namespace_alias``, links existing dashext logins to their namespace where that is
unambiguous (creating a missing base alias as a blacklisted *reserved* alias) and adds the
``emailalias_user_list_or_reserved`` and ``emailalias_unique_ignoring_case`` constraints. Every other row that
violates the namespace rules makes the migration fail with a list of the rows and how to fix them. The migration
is atomic: on failure the database is left exactly as before.

``manage.py namespaces check --pre-upgrade`` runs ``analyze()`` from this module against the pre-migration
schema, so the pre-upgrade check and the migration always agree.

This module must not import ``mailauth.namespaces``: it carries its own copy of the prefix parsing logic.
"""
import re
import sys
from collections import Counter, defaultdict
from typing import Any, Dict, List, NamedTuple, Optional, Set, Tuple

import django.db.models.deletion
import django.db.models.functions.text
from django.db import migrations, models


class AliasRow(NamedTuple):
    id: int
    mailprefix: str
    domain_id: int
    domain_name: str
    user_id: Any
    forward_to_id: Optional[int]
    blacklisted: bool
    # UPPER(mailprefix) as computed by the database. Prefixes are compared by this value, because Python and
    # PostgreSQL don't agree on upper/lower case for all characters and the unique index uses UPPER().
    key: str


class UserRow(NamedTuple):
    uuid: Any
    identifier: str
    is_staff: bool
    is_superuser: bool
    delivery_mailbox_id: Optional[int]


class BlockingRow(NamedTuple):
    address: str
    case: str
    problem: str
    fix: str


class ReservedBase(NamedTuple):
    mailprefix: str
    domain_id: int
    domain_name: str
    members: List[AliasRow]


class Grants(NamedTuple):
    permissions: Dict[int, str]  # id -> permission_name, direct and via groups
    groups: Dict[int, str]  # id -> name


class NamespacePlan(NamedTuple):
    reserved_bases: List[ReservedBase]
    links: List[Tuple[AliasRow, AliasRow]]  # (sub-user's alias, existing base alias)
    reserved_kept: List[AliasRow]
    blocking: List[BlockingRow]


_SPLIT_RE = re.compile(r"[-+]")


def _split(mailprefix: str) -> Tuple[str, Optional[str]]:
    parts = _SPLIT_RE.split(mailprefix, maxsplit=1)
    if len(parts) == 1:
        return mailprefix, None
    return parts[0], parts[1]


def _address(alias: AliasRow) -> str:
    return "%s@%s" % (alias.mailprefix, alias.domain_name)


def analyze(aliases: List[AliasRow], users: List[UserRow]) -> NamespacePlan:
    """
    Decides what the migration does with every existing alias. Pure function over plain rows so it can be
    fed from historical models (migration) or raw SQL against the old schema (pre-upgrade check).
    """
    users_by_id = {u.uuid: u for u in users}
    alias_count = Counter(a.user_id for a in aliases if a.user_id is not None)
    # upper/lower case is ignored in mail prefixes
    by_key = {(a.key, a.domain_id): a for a in aliases}
    spellings = defaultdict(list)  # type: Dict[Tuple[str, int], List[AliasRow]]
    for a in aliases:
        spellings[(a.key, a.domain_id)].append(a)

    reserved_kept = []  # type: List[AliasRow]
    links = []  # type: List[Tuple[AliasRow, AliasRow]]
    blocking = []  # type: List[BlockingRow]
    missing_bases = defaultdict(list)  # type: Dict[Tuple[str, int], List[AliasRow]]

    def subuser_candidate_problem(alias: AliasRow, owner_fix: str) -> Optional[Tuple[str, str]]:
        """
        Returns None if the alias's user can become a sub-user, else (problem, fix).
        """
        user = users_by_id.get(alias.user_id)
        if user is None:
            return "it belongs to no user", "delete the alias"
        if user.delivery_mailbox_id != alias.id:
            return ("it is not the delivery mailbox of its user %s" % user.identifier,
                    "%s, or delete it" % owner_fix)
        if alias_count[user.uuid] != 1:
            return ("its user %s owns %s aliases (a sub-user owns exactly one)" % (
                        user.identifier, alias_count[user.uuid]),
                    "move %s's other aliases to another user or delete them" % user.identifier)
        if user.is_staff or user.is_superuser:
            return ("its user %s is a staff user or superuser (sub-users can't be)" % user.identifier,
                    "remove staff/superuser status from %s or use a different, non-staff user" % user.identifier)
        return None

    for alias in sorted(aliases, key=lambda a: (a.domain_name, a.mailprefix)):
        base_prefix, ext = _split(alias.mailprefix)
        base_key = (_split(alias.key)[0], alias.domain_id)
        address = _address(alias)

        duplicates = [a for a in spellings[(alias.key, alias.domain_id)] if a.id != alias.id]
        if duplicates:
            blocking.append(BlockingRow(
                address, "g", "it differs from %s only in upper/lower case" %
                              ", ".join(sorted(_address(a) for a in duplicates)),
                "keep one of them and rename or delete the others (deleting a user's delivery mailbox also deletes "
                "the user)"))
            continue

        if "+" in alias.mailprefix:
            blocking.append(BlockingRow(
                address, "e", "'+' in the mail prefix (mail routing cuts at '+', the alias never receives mail)",
                "delete the alias or rename it without '+'"))
            continue

        if alias.user_id is not None and alias.forward_to_id is not None:
            user = users_by_id.get(alias.user_id)
            blocking.append(BlockingRow(
                address, "h", "the alias has both a user (%s) and a mailing list" % (
                    user.identifier if user else alias.user_id),
                "assign it to either the user or the mailing list"))
            continue

        if ext is None:
            if alias.user_id is None and alias.forward_to_id is None:
                if alias.blacklisted:
                    reserved_kept.append(alias)
                else:
                    blocking.append(BlockingRow(
                        address, "f", "the alias has neither a user nor a mailing list",
                        "assign a user or mailing list, set 'Block email' (it becomes a reserved alias), or "
                        "delete it"))
            continue

        # a dashext alias
        if alias.forward_to_id is not None:
            fix = "delete the alias"
            if alias.blacklisted:
                fix += "; to keep blocking mail to it, re-create it owned by the owner of %s@%s with 'Block " \
                       "email' set" % (base_prefix, alias.domain_name)
            blocking.append(BlockingRow(
                address, "d", "a dashext alias that is a mailing list (mail to it is delivered to the owner of "
                              "%s@%s)" % (base_prefix, alias.domain_name), fix))
            continue

        if alias.user_id is None:
            blocking.append(BlockingRow(
                address, "f", "a dashext alias with neither a user nor a mailing list",
                "delete the alias or assign it to the owner of %s@%s" % (base_prefix, alias.domain_name)))
            continue

        base = by_key.get(base_key)
        if base is None:
            missing_bases[base_key].append(alias)
            continue

        base_address = _address(base)
        if base.user_id is not None and base.user_id == alias.user_id:
            # c: an owner alias
            if users_by_id[alias.user_id].delivery_mailbox_id == alias.id:
                blocking.append(BlockingRow(
                    address, "c", "the delivery mailbox of %s is a dashext alias in its own namespace" %
                                  users_by_id[alias.user_id].identifier,
                    "set the user's delivery mailbox to %s" % base_address))
            continue

        # b: a dashext alias owned by someone other than the base owner
        if base.user_id is not None:
            base_owner = users_by_id[base.user_id].identifier
            owner_fix = "give the alias to %s (it becomes an owner alias in their namespace)" % base_owner
        else:
            base_owner = "a mailing list" if base.forward_to_id is not None else "nobody"
            owner_fix = "move the alias to another address"
        result = subuser_candidate_problem(alias, owner_fix)
        if result is None:
            if base.forward_to_id is not None:
                result = ("its base alias %s is a mailing list" % base_address,
                          "convert %s back to a user alias or delete %s" % (base_address, address))
            elif base.user_id is None and not base.blacklisted:
                result = ("its base alias %s has neither a user nor a mailing list" % base_address,
                          "set 'Block email' on %s (it becomes a reserved alias) or assign it a user" %
                          base_address)

        if result is None:
            links.append((alias, base))
        else:
            blocking.append(BlockingRow(
                address, "b", "it lies in the namespace of %s, which belongs to %s, and can't become a sub-user "
                              "because %s" % (base_address, base_owner, result[0]),
                result[1]))

    reserved_bases = []  # type: List[ReservedBase]
    for (_, domain_id), members in sorted(missing_bases.items(), key=lambda i: (i[1][0].domain_name, i[0][0])):
        base_prefix = _split(members[0].mailprefix)[0].lower()
        owner_fix = "create %s@%s for the user who should own this namespace and give the alias to them" % (
            base_prefix, members[0].domain_name)
        problems = [(m, subuser_candidate_problem(m, owner_fix)) for m in members]
        if all(p is None for _, p in problems):
            reserved_bases.append(ReservedBase(base_prefix, domain_id, members[0].domain_name, members))
        else:
            for member, result in problems:
                blocking.append(BlockingRow(
                    _address(member), "a",
                    "its base alias %s@%s doesn't exist and can't be created as a reserved alias because %s" % (
                        base_prefix, member.domain_name,
                        result[0] if result else "other aliases in the same namespace can't become sub-users"),
                    result[1] if result else "fix the other aliases of this namespace"))

    return NamespacePlan(reserved_bases, links, reserved_kept, blocking)


def format_blocking(blocking: List[BlockingRow]) -> str:
    lines = [
        "The namespaces migration can't be applied: %s alias(es) violate the namespace rules. Nothing has "
        "been changed. Fix these rows with the currently installed version (Django admin or the 'emailalias' "
        "and 'user' management commands) and run the migration again:" % len(blocking),
        "",
    ]
    for row in blocking:
        lines.append("  * %s (case %s): %s.\n    Fix: %s." % (row.address, row.case, row.problem, row.fix))
    return "\n".join(lines)


def load_grants(connection: Any) -> Dict[Any, Grants]:
    """
    The application permissions and groups of all users by user id. Only reads tables and columns that exist
    before the migration.
    """
    grants = defaultdict(lambda: Grants({}, {}))  # type: Dict[Any, Grants]
    with connection.cursor() as cur:
        cur.execute("""
            SELECT "up".mnuser_id, "perm".id, "perm".permission_name
                FROM mailauth_mnuser_app_permissions AS "up"
                JOIN mailauth_mnapplicationpermission AS "perm" ON "perm".id="up".mnapplicationpermission_id
            UNION
            SELECT "ug".mnuser_id, "perm".id, "perm".permission_name
                FROM mailauth_mnuser_app_groups AS "ug"
                JOIN mailauth_mngroup_group_permissions AS "gp" ON "gp".mngroup_id="ug".mngroup_id
                JOIN mailauth_mnapplicationpermission AS "perm" ON "perm".id="gp".mnapplicationpermission_id
        """)
        for user_id, permission_id, permission_name in cur.fetchall():
            grants[user_id].permissions[permission_id] = permission_name
        cur.execute("""
            SELECT "ug".mnuser_id, "group".id, "group".name
                FROM mailauth_mnuser_app_groups AS "ug" JOIN mailauth_mngroup AS "group" ON "group".id="ug".mngroup_id
        """)
        for user_id, group_id, group_name in cur.fetchall():
            grants[user_id].groups[group_id] = group_name
    return grants


def _format_lost_grants(user: Grants, owner: Grants) -> List[str]:
    """
    Sub-users only have permissions and groups that their namespace owner has, too.
    """
    lines = []
    for kind, own, allowed in [("permission", user.permissions, owner.permissions),
                               ("group", user.groups, owner.groups)]:
        for pk, name in sorted(own.items(), key=lambda i: i[1]):
            if pk not in allowed:
                lines.append("  - loses %s %s (id %s)" % (kind, name, pk))
    return lines or ["  - keeps all its permissions and groups"]


def format_plan(plan: NamespacePlan, users: List[UserRow], grants: Dict[Any, Grants]) -> str:
    users_by_id = {u.uuid: u for u in users}
    lines = []

    def describe(alias: AliasRow) -> str:
        return "%s (user %s)" % (_address(alias), users_by_id[alias.user_id].identifier)

    for rb in plan.reserved_bases:
        lines.append("Create reserved alias %s@%s and link sub-users (their mail credentials will have no "
                     "mailbox):" % (rb.mailprefix, rb.domain_name))
        for member in rb.members:
            lines.append("  - %s" % describe(member))
    for alias, base in plan.links:
        if base.user_id is None:
            lines.append("Link sub-user %s to reserved namespace %s (its mail credentials will have no mailbox)" % (
                describe(alias), _address(base)))
            continue
        owner = users_by_id[base.user_id].identifier
        lines.append("Link sub-user %s to namespace %s (its mail credentials will open the mailbox of %s)" % (
            describe(alias), _address(base), owner))
        lines.append("  - can only log in while %s is active" % owner)
        lines.append("  - %s can reset its password, change its permissions, deactivate and delete it" % owner)
        none = Grants({}, {})
        lines += _format_lost_grants(grants.get(alias.user_id, none), grants.get(base.user_id, none))
    for alias in plan.reserved_kept:
        lines.append("Keep %s as a reserved alias" % _address(alias))
    return "\n".join(lines)


def _rows(apps: Any) -> Tuple[List[AliasRow], List[UserRow]]:
    EmailAlias = apps.get_model("mailauth", "EmailAlias")
    MNUser = apps.get_model("mailauth", "MNUser")
    aliases = [
        AliasRow(a["id"], a["mailprefix"], a["domain_id"], a["domain__name"], a["user_id"], a["forward_to_id"],
                 a["blacklisted"], a["key"])
        for a in EmailAlias.objects.annotate(key=django.db.models.functions.text.Upper("mailprefix")).values(
            "id", "mailprefix", "domain_id", "domain__name", "user_id", "forward_to_id", "blacklisted", "key")
    ]
    users = [
        UserRow(u["uuid"], u["identifier"], u["is_staff"], u["is_superuser"], u["delivery_mailbox_id"])
        for u in MNUser.objects.values("uuid", "identifier", "is_staff", "is_superuser", "delivery_mailbox_id")
    ]
    return aliases, users


def forwards(apps: Any, schema_editor: Any) -> None:
    EmailAlias = apps.get_model("mailauth", "EmailAlias")
    MNUser = apps.get_model("mailauth", "MNUser")

    aliases, users = _rows(apps)
    plan = analyze(aliases, users)
    if plan.blocking:
        raise RuntimeError(format_blocking(plan.blocking))

    for rb in plan.reserved_bases:
        base = EmailAlias.objects.create(mailprefix=rb.mailprefix, domain_id=rb.domain_id, user=None,
                                         forward_to=None, blacklisted=True)
        MNUser.objects.filter(uuid__in=[m.user_id for m in rb.members]).update(namespace_alias=base)

    for alias, base_row in plan.links:
        MNUser.objects.filter(uuid=alias.user_id).update(namespace_alias_id=base_row.id)

    summary = format_plan(plan, users, load_grants(schema_editor.connection))
    if summary:
        sys.stdout.write("\n" + summary + "\n")

    # Fire the deferred foreign key checks of the rows written above now. PostgreSQL refuses to ALTER a
    # table with pending trigger events, which would make the following AddConstraint fail.
    schema_editor.execute("SET CONSTRAINTS ALL IMMEDIATE")
    schema_editor.execute("SET CONSTRAINTS ALL DEFERRED")


def backwards(apps: Any, schema_editor: Any) -> None:
    MNUser = apps.get_model("mailauth", "MNUser")

    # Reserved aliases are kept: the ones created by the forward step can't be told apart from the ones that
    # existed before, and they are harmless in the old version (they block an address that nobody receives).
    MNUser.objects.filter(namespace_alias__isnull=False).update(namespace_alias=None)

    schema_editor.execute("SET CONSTRAINTS ALL IMMEDIATE")
    schema_editor.execute("SET CONSTRAINTS ALL DEFERRED")


class Migration(migrations.Migration):
    atomic = True

    dependencies = [
        ('mailauth', '0030_alter_mnapplication_allowed_origins_and_more'),
    ]

    operations = [
        # sub-users are created without a delivery mailbox (their alias needs the sub-user to exist first)
        migrations.AlterField(
            model_name='mnuser',
            name='delivery_mailbox',
            field=models.OneToOneField(blank=True, null=True, on_delete=django.db.models.deletion.CASCADE,
                                       to='mailauth.emailalias'),
        ),
        migrations.AddField(
            model_name='mnuser',
            name='namespace_alias',
            field=models.ForeignKey(
                blank=True, null=True, on_delete=django.db.models.deletion.CASCADE,
                related_name='namespace_members', to='mailauth.emailalias', verbose_name='Namespace',
                help_text="If set, this user is a sub-user (separate login) inside the namespace of this base "
                          "alias. All mail to its address is delivered to the alias's owner, and its mail "
                          "credentials open the owner's mailbox. Deleting the base alias deletes this user."),
        ),
        migrations.RunPython(forwards, backwards),
        migrations.AddConstraint(
            model_name='emailalias',
            constraint=models.CheckConstraint(
                condition=(
                    models.Q(('forward_to__isnull', True), ('user__isnull', False)) |
                    models.Q(('forward_to__isnull', False), ('user__isnull', True)) |
                    models.Q(('blacklisted', True), ('forward_to__isnull', True), ('user__isnull', True))
                ),
                name='emailalias_user_list_or_reserved',
            ),
        ),
        migrations.AddConstraint(
            model_name='emailalias',
            constraint=models.UniqueConstraint(
                django.db.models.functions.text.Upper('mailprefix'), models.F('domain'),
                name='emailalias_unique_ignoring_case',
                violation_error_message='An alias with this mail prefix and domain already exists (upper and lower '
                                        'case are the same).',
            ),
        ),
    ]
