"""
Dashext namespaces.

The owner of a *base alias* ``p@d`` (a mail prefix without ``-`` or ``+``) owns the *namespace*
``p-*@d``. Mail routing (``authserver_resolve_alias`` in the spapi and the Python forwarder) delivers
everything in the namespace to the owner of the base alias. Inside their namespace, owners can hold
*owner aliases* (dashext aliases owned by themselves; labels / block switches, never logins) and create
*sub-users* (separate ``MNUser`` logins whose ``namespace_alias`` is the base alias and whose only alias
is their dashext delivery mailbox).

This module is the single source of truth for prefix parsing and namespace lookups. Migrations must
not import it (they carry their own copy of the parsing logic).
"""
import re
from typing import Optional, Tuple, Union, TYPE_CHECKING

from django.db.models import QuerySet

if TYPE_CHECKING:
    from mailauth.models import Domain, EmailAlias, MNUser


DASHEXT_SEPARATOR = "-"
PLUSEXT_SEPARATOR = "+"
_EXTENSION_SPLIT_RE = re.compile(r"[-+]")


def split_prefix(mailprefix: str) -> Tuple[str, Optional[str]]:
    """
    Splits a mail prefix into its base prefix and its extension, exactly like mail routing does:
    everything up to the first ``-`` or ``+`` is the base.

    >>> split_prefix("jonas-shop")
    ('jonas', 'shop')
    >>> split_prefix("a-b-c")
    ('a', 'b-c')
    >>> split_prefix("jonas")
    ('jonas', None)
    """
    parts = _EXTENSION_SPLIT_RE.split(mailprefix, maxsplit=1)
    if len(parts) == 1:
        return mailprefix, None
    return parts[0], parts[1]


def is_base_prefix(mailprefix: str) -> bool:
    return split_prefix(mailprefix)[1] is None


def is_dashext_prefix(mailprefix: str) -> bool:
    return DASHEXT_SEPARATOR in mailprefix


def _domain_id(domain: Union["Domain", int, None]) -> Optional[int]:
    if domain is None or isinstance(domain, int):
        return domain
    return domain.pk


def find_base_alias(mailprefix: str, domain: Union["Domain", int, None],
                    exclude_pk: Optional[int] = None) -> Optional["EmailAlias"]:
    """
    Returns the base alias whose namespace ``mailprefix`` belongs to on ``domain``, or None if the
    prefix is a base prefix itself or no such base alias exists. Matching is exact (case-sensitive),
    like mail routing.
    """
    from mailauth.models import EmailAlias

    base_prefix, ext = split_prefix(mailprefix)
    domain_id = _domain_id(domain)
    if ext is None or domain_id is None:
        return None

    qs = EmailAlias.objects.select_related("user", "domain").filter(mailprefix=base_prefix, domain_id=domain_id)
    if exclude_pk is not None:
        qs = qs.exclude(pk=exclude_pk)
    return qs.first()


def get_base_alias(alias: "EmailAlias") -> Optional["EmailAlias"]:
    """
    Returns the base alias of a dashext alias (``p@d`` for ``p-x@d``), or None if ``alias`` is a base
    alias itself or its base doesn't exist.
    """
    return find_base_alias(alias.mailprefix, alias.domain_id, exclude_pk=alias.pk)


def is_in_namespace(alias_or_prefix: Union["EmailAlias", str], domain: Union["Domain", int, None],
                    owner: "MNUser") -> bool:
    """
    Returns True if the dashext address ``alias_or_prefix@domain`` lies in one of ``owner``'s namespaces,
    i.e. its base alias exists and is owned by ``owner``.
    """
    from mailauth.models import EmailAlias

    if isinstance(alias_or_prefix, EmailAlias):
        mailprefix = alias_or_prefix.mailprefix
        if domain is None:
            domain = alias_or_prefix.domain_id
    else:
        mailprefix = alias_or_prefix

    base = find_base_alias(mailprefix, domain)
    return base is not None and base.user_id is not None and base.user_id == owner.pk


def owner_base_aliases(owner: "MNUser") -> "QuerySet[EmailAlias]":
    """
    All base aliases owned by ``owner``, i.e. all namespaces of ``owner``.
    """
    from mailauth.models import EmailAlias

    return (
        EmailAlias.objects.filter(user=owner)
        .exclude(mailprefix__contains=DASHEXT_SEPARATOR)
        .exclude(mailprefix__contains=PLUSEXT_SEPARATOR)
        .select_related("domain")
        .order_by("domain__name", "mailprefix")
    )


def namespace_aliases(base: "EmailAlias") -> "QuerySet[EmailAlias]":
    """
    All dashext aliases in the namespace of ``base`` (owner aliases and sub-user aliases).
    """
    from mailauth.models import EmailAlias

    return EmailAlias.objects.filter(
        domain_id=base.domain_id,
        mailprefix__startswith=base.mailprefix + DASHEXT_SEPARATOR,
    )


def is_valid_login_alias(alias: "EmailAlias") -> bool:
    """
    Rule 9: Returns True if ``alias`` may be used as a login name.

    * A base alias owned by a main user is a valid login.
    * A dashext alias is a valid login only if it is the delivery mailbox of a sub-user whose
      ``namespace_alias`` is the alias's base alias.
    * Aliases without a user (mailing lists, reserved aliases), aliases with ``+`` and owner aliases are
      never logins. A sub-user can't log in with any alias other than its delivery mailbox.
    """
    user = alias.user
    if user is None:
        return False

    base_prefix, ext = split_prefix(alias.mailprefix)
    if PLUSEXT_SEPARATOR in alias.mailprefix:
        return False

    if user.namespace_alias_id is None:
        # main users log in with base aliases only
        return ext is None

    if ext is None or user.delivery_mailbox_id != alias.pk:
        return False

    ns = user.namespace_alias
    return ns is not None and ns.domain_id == alias.domain_id and ns.mailprefix == base_prefix
