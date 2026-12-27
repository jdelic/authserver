import logging
from typing import Any, Dict, Optional

from django.http import HttpRequest
from django.utils import timezone
from webauthn import verify_authentication_response
from webauthn.helpers import parse_authentication_credential_json
from webauthn.helpers.exceptions import WebAuthnException

from mailauth.auth import MNUserAuthenticationBackend
from mailauth.models import MNUser
from passkeys.models import WebAuthnCredential
from passkeys.rp import RelyingParty


_log = logging.getLogger(__name__)


class PasskeyBackend(MNUserAuthenticationBackend):
    def authenticate(self, request: HttpRequest, *, passkey_response: Dict[str, Any],  # type: ignore[override]
                     passkey_challenge: bytes, passkey_rp: RelyingParty) -> Optional[MNUser]:
        # Django skips backends that don't accept the given credentials, so password logins never get here

        try:
            response = parse_authentication_credential_json(passkey_response)
        except (WebAuthnException, ValueError):
            _log.info("Rejected a malformed passkey login")
            return None

        passkey = (
            WebAuthnCredential.objects.select_related("user__namespace_alias__user")
            .filter(credential_id=response.raw_id).first()
        )
        if passkey is None:
            _log.info("Rejected login with an unknown passkey on %s", passkey_rp.rp_id)
            return None

        user = passkey.user
        reason = None
        if passkey.rp_id != passkey_rp.rp_id:
            reason = "it belongs to %s, not %s" % (passkey.rp_id, passkey_rp.rp_id)
        elif not passkey.is_algorithm_enabled:
            reason = "its algorithm %s is disabled" % passkey.algorithm_name
        elif user.is_staff:
            reason = "staff users can't use passkeys"
        elif not user.is_login_allowed:
            reason = "the user (or its namespace owner) is deactivated"
        elif response.response.user_handle and response.response.user_handle != bytes(user.webauthn_user_handle or b""):
            reason = "the user handle doesn't match"
        if reason is not None:
            _log.info("Rejected passkey %s of %s: %s", passkey.pk, user.identifier, reason)
            return None

        try:
            verified = verify_authentication_response(
                credential=response,
                expected_challenge=passkey_challenge,
                expected_rp_id=passkey_rp.rp_id,
                expected_origin=passkey_rp.expected_origin,
                credential_public_key=bytes(passkey.public_key),
                credential_current_sign_count=passkey.sign_count,
                require_user_verification=True,
            )
        except (WebAuthnException, ValueError) as e:
            # includes signature counters that didn't increase, which can mean that the authenticator was cloned
            _log.warning("Rejected passkey %s of %s: %s", passkey.pk, user.identifier, e)
            return None

        # sign_count is part of the filter so that overlapping logins can't lower the counter
        updated = WebAuthnCredential.objects.filter(pk=passkey.pk, sign_count=passkey.sign_count).update(
            sign_count=verified.new_sign_count,
            backup_state=verified.credential_backed_up,
            last_used_at=timezone.now(),
        )
        if not updated:
            _log.info("Rejected passkey %s of %s: it was used or deleted in the meantime", passkey.pk, user.identifier)
            return None

        _log.info("User %s logged in with passkey %s", user.identifier, passkey.pk)
        user.passkey_login_name = passkey.user_name  # type: ignore[attr-defined]
        return user

    def get_user(self, user_id: str) -> Optional[MNUser]:
        user = super().get_user(user_id)
        # end passkey sessions of users who became staff
        return user if user is not None and not user.is_staff else None
