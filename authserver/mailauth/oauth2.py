import hashlib
import logging
from datetime import timedelta

from django.db.models import F
from django.utils import timezone
from oauth2_provider.models import RefreshToken
from oauth2_provider.oauth2_validators import OAuth2Validator
from oauth2_provider.settings import oauth2_settings
from typing import Any, Dict, List, Union

from mailauth.models import MNApplication, MNUser
from mailauth.permissions import find_missing_permissions, format_permissions
from mailauth.utils import AuthenticatedHttpRequest


_log = logging.getLogger(__name__)


def check_pkce_required(client_id: str) -> bool:
    """
    Checks if PKCE is enforced for a client
    :param client_id:
    :return: True or False
    """
    try:
        client = MNApplication.objects.get(client_id=client_id)
    except MNApplication.DoesNotExist:
        return True

    return client.pkce_enforced


class ClientPermissionValidator(OAuth2Validator):
    oidc_claim_scope = OAuth2Validator.oidc_claim_scope
    oidc_claim_scope.update({
        "username": "profile",
        "groups": "profile",
    })

    # oauthlib calls these for prompt=none, but it doesn't know the user. ScopeValidationAuthView returns the
    # login_required, consent_required and access_denied errors instead.
    def validate_silent_login(self, request: Any) -> bool:
        return True

    def validate_silent_authorization(self, request: Any) -> bool:
        return True

    def validate_user(self, username: str, password: str, client: MNApplication, request: Any,
                      *args: Any, **kwargs: Any) -> bool:
        if not super().validate_user(username, password, client, request, *args, **kwargs):
            return False
        missing_permissions = find_missing_permissions(client, request.user)
        if missing_permissions:
            _log.info(
                "Rejecting password grant for client %s (%s): missing permissions for user %s: %s",
                client.name, client.client_id, request.user.identifier, format_permissions(missing_permissions),
            )
            return False
        return True

    def validate_refresh_token(self, refresh_token: str, client: MNApplication,
                               request: AuthenticatedHttpRequest, *args: Any, **kwargs: Any) -> bool:
        res = super().validate_refresh_token(refresh_token, client, request, *args, **kwargs)
        if res and not request.user.is_login_allowed:
            _log.warning(
                "Rejecting refresh token for client %s (%s): user %s (or its namespace owner) is deactivated",
                client.name, client.client_id, request.user.identifier,
            )
            return False
        if res:
            # our base validated the refresh token, let's check if the client or user permissions
            # changed
            missing_permissions = find_missing_permissions(client, request.user)
            if missing_permissions:
                _log.info(
                    "Rejecting refresh token for client %s (%s): missing permissions for user %s: %s",
                    client.name, client.client_id, request.user.identifier, format_permissions(missing_permissions),
                )
                return False
            return True
        else:
            # since django-oauth-toolkit 3.4.0 refresh tokens are looked up by SHA-256 checksum
            # (uniqueness is on (token_checksum, revoked)), so mirror the base validator's query:
            # prefer the unrevoked row, otherwise the most recently revoked one
            token_checksum = hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()
            rt = (
                RefreshToken.objects.filter(token_checksum=token_checksum)
                .order_by(F("revoked").desc(nulls_first=True))
                .first()
            )
            if not rt:
                _log.warning(
                    "Rejecting refresh token for client %s (%s): token not found (prefix=%s)",
                    client.name, client.client_id, refresh_token[:8],
                )
            elif rt.application_id != client.id:
                _log.warning(
                    "Rejecting refresh token for client %s (%s): token belongs to client_id=%s (prefix=%s)",
                    client.name, client.client_id, rt.application.client_id, refresh_token[:8],
                )
            elif rt.revoked is not None and rt.revoked <= timezone.now() - timedelta(
                seconds=oauth2_settings.REFRESH_TOKEN_GRACE_PERIOD_SECONDS
            ):
                _log.warning(
                    "Rejecting refresh token for client %s (%s): token revoked at %s (prefix=%s)",
                    client.name, client.client_id, rt.revoked.isoformat(), refresh_token[:8],
                )
            else:
                _log.warning(
                    "Rejecting refresh token for client %s (%s): failed base validator checks (prefix=%s)",
                    client.name, client.client_id, refresh_token[:8],
                )
            return False

    def get_additional_claims(self, request) -> Dict[str, Union[str, List]]:
        claims = request.user.get_identity_claims()
        _log.debug("Adding id_token claims (%s groups)", len(claims["groups"]))
        claims.update({
            "username": claims["email"],
            "iss": request.client.domain.name,
            "aud": "net.maurus.authclient",
        })
        return claims

    def get_userinfo_claims(self, request):
        cl = super().get_userinfo_claims(request)
        cl.update({
            "user_id": request.user.delivery_mailbox.address,
        })
        _log.debug("Userinfo claims %s", cl)
        return cl
