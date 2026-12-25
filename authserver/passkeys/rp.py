from dataclasses import dataclass
from typing import cast

from django.http import HttpRequest
from django.http.request import split_domain_port

from mailauth.models import Domain, EmailAlias, MNUser


# the alias (or passkey account name) the user logged in with
LOGIN_ALIAS_SESSION_KEY = "authserver_login_alias"


class PasskeysUnavailable(Exception):
    pass


@dataclass(frozen=True)
class RelyingParty:
    domain: Domain
    expected_origin: str

    @property
    def rp_id(self) -> str:
        return self.domain.name

    @property
    def rp_name(self) -> str:
        return self.domain.passkey_rp_name or self.domain.name


def resolve_rp(request: HttpRequest) -> RelyingParty:
    """
    :raises PasskeysUnavailable: if passkeys can't be used on the requested host
    """
    if not request.is_secure():
        raise PasskeysUnavailable()

    host = request.get_host().lower()
    try:
        domain = Domain.objects.find_passkey_domain(split_domain_port(host)[0])
    except Domain.DoesNotExist as e:
        raise PasskeysUnavailable() from e
    # some proxies add the default port, but browsers never include it in the origin
    return RelyingParty(domain=domain, expected_origin=f"https://{host.removesuffix(':443')}")


def get_login_alias(request: HttpRequest) -> str:
    """
    The account name for new passkeys: the alias the user is logged in with, if it still belongs to them.
    """
    user = cast(MNUser, request.user)
    mailprefix, _, domain = request.session.get(LOGIN_ALIAS_SESSION_KEY, "").rpartition("@")
    if mailprefix:
        alias = EmailAlias.objects.select_related("domain").filter(
            user=user, mailprefix__iexact=mailprefix, domain__name__iexact=domain
        ).first()
        if alias is not None:
            return alias.address
    if user.delivery_mailbox is not None:
        return user.delivery_mailbox.address
    return user.identifier
