import json
import logging
import secrets
import time
from typing import Any, Dict, Optional, cast

from django.contrib import messages
from django.contrib.auth import authenticate, hashers, login
from django.contrib.sessions.models import Session
from django.db import IntegrityError, transaction
from django.db.models import QuerySet
from django.http import Http404, HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect
from django.utils import timezone
from django.views import View
from django_ratelimit.core import get_usage, is_ratelimited
from webauthn import base64url_to_bytes, generate_authentication_options, generate_registration_options, \
    verify_registration_response
from webauthn.helpers import bytes_to_base64url, options_to_json_dict, parse_client_data_json, \
    parse_registration_credential_json
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import AttestationConveyancePreference, AuthenticatorSelectionCriteria, \
    AuthenticatorTransport, PublicKeyCredentialDescriptor, ResidentKeyRequirement, UserVerificationRequirement

from authserver.selfservice_views import DASHBOARD_TAB_PASSKEYS, DASHBOARD_TAB_SUBUSERS, ConfirmationMixin, \
    SelfServiceAccessMixin, get_dashboard_url, get_login_redirect_url, mark_session_as_user_login
from mailauth.models import MNUser
from passkeys import algorithms
from passkeys.models import WebAuthnCredential
from passkeys.rp import PasskeysUnavailable, RelyingParty, get_login_alias, resolve_rp


_log = logging.getLogger(__name__)

REGISTRATION_STATE_KEY = "passkeys_registration_state"
# followed by the challenge
AUTHENTICATION_STATE_KEY_PREFIX = "passkeys_authentication_state:"
STATE_MAX_AGE_SECONDS = 300
# Every open login page has its own challenge. This limits the size of the session.
MAX_AUTHENTICATION_STATES = 20
NAME_MAX_LENGTH = cast(int, WebAuthnCredential._meta.get_field("name").max_length)


def clean_name(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return "".join(character for character in value if character.isprintable()).strip()[:NAME_MAX_LENGTH]


class PasskeyError(Exception):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status = status


class PasskeyProtocolView(View):
    """
    A step of the WebAuthn protocol: JSON in, JSON out. Only exists on hosts where passkeys are available.
    """
    http_method_names = ["post"]
    ratelimit_key = "ip"
    ratelimit_rate = ""

    def post(self, request: HttpRequest) -> HttpResponse:
        try:
            rp = resolve_rp(request)
        except PasskeysUnavailable as e:
            raise Http404() from e

        try:
            if is_ratelimited(request, group=type(self).__name__, key=self.ratelimit_key, rate=self.ratelimit_rate,
                              increment=True):
                raise PasskeyError("Too many attempts. Please try again later.", status=429)
            return JsonResponse(self.handle(request, rp, self.parse_body(request)))
        except PasskeyError as e:
            return JsonResponse({"error": e.message}, status=e.status)

    def parse_body(self, request: HttpRequest) -> Dict[str, Any]:
        try:
            body = json.loads(request.body or b"{}")
        except ValueError as e:
            raise PasskeyError("Invalid request.") from e
        if not isinstance(body, dict):
            raise PasskeyError("Invalid request.")
        return body

    def store_state(self, request: HttpRequest, key: str, rp: RelyingParty, challenge: bytes, **extra: Any) -> None:
        request.session[key] = self.create_state(rp, challenge, **extra)

    def create_state(self, rp: RelyingParty, challenge: bytes, **extra: Any) -> Dict[str, Any]:
        return {
            "challenge": bytes_to_base64url(challenge),
            "rp_id": rp.rp_id,
            "created": int(time.time()),
            **extra,
        }

    def pop_state(self, request: HttpRequest, key: str, rp: RelyingParty) -> Dict[str, Any]:
        with transaction.atomic():
            # request.session may be outdated. The lock makes overlapping requests wait, so only one gets the state.
            session = Session.objects.select_for_update().filter(session_key=request.session.session_key).first()
            data = session.get_decoded() if session is not None else {}
            state = data.pop(key, None)
            if session is not None and state is not None:
                session.session_data = Session.objects.encode(data)
                session.save(update_fields=["session_data"])
                request.session.pop(key, None)
        if state is None or state["rp_id"] != rp.rp_id or time.time() - state["created"] > STATE_MAX_AGE_SECONDS:
            raise PasskeyError("This request has expired. Please try again.")
        return cast(Dict[str, Any], state)

    def handle(self, request: HttpRequest, rp: RelyingParty, body: Dict[str, Any]) -> Dict[str, Any]:
        raise NotImplementedError


class PasskeyRegistrationView(SelfServiceAccessMixin, PasskeyProtocolView):
    subuser_allowed = True
    ratelimit_key = "user"

    def get_passkeys(self, user: MNUser, rp: RelyingParty) -> QuerySet[WebAuthnCredential]:
        return WebAuthnCredential.objects.filter(user=user, rp_id=rp.rp_id)

    def check_limit(self, user: MNUser, rp: RelyingParty, count: int) -> None:
        limit = user.max_passkeys_per_domain
        if count >= limit:
            raise PasskeyError(f"You have reached the maximum of {limit} passkey{'s' if limit != 1 else ''} for "
                               f"{rp.rp_id}. Remove one or contact an administrator.")


class PasskeyRegistrationOptionsView(PasskeyRegistrationView):
    ratelimit_rate = "60/h"
    wrong_password_rate = "10/h"

    def is_wrong_password_limit_reached(self, request: HttpRequest, increment: bool) -> bool:
        # not is_ratelimited(), because that's only true once the limit is exceeded
        usage = get_usage(request, group=f"{type(self).__name__}-password", key=self.ratelimit_key,
                          rate=self.wrong_password_rate, increment=increment)
        return usage is not None and usage["count"] >= usage["limit"]

    def check_password(self, request: HttpRequest, password: Any) -> None:
        # Without this, whoever takes over a session could add a passkey and keep access. Only wrong passwords
        # count, so registering several passkeys in a row works.
        if self.is_wrong_password_limit_reached(request, increment=False):
            raise PasskeyError("Too many wrong passwords. Please try again later.", status=429)
        if not isinstance(password, str) or not hashers.check_password(password, cast(MNUser, request.user).password):
            self.is_wrong_password_limit_reached(request, increment=True)
            raise PasskeyError("The password is not correct.", status=403)

    def handle(self, request: HttpRequest, rp: RelyingParty, body: Dict[str, Any]) -> Dict[str, Any]:
        user = cast(MNUser, request.user)
        self.check_password(request, body.get("password"))

        passkeys = list(self.get_passkeys(user, rp))
        self.check_limit(user, rp, len(passkeys))

        # only saved once a passkey was registered
        user_handle = bytes(user.webauthn_user_handle or secrets.token_bytes(32))
        user_name = get_login_alias(request)
        options = generate_registration_options(
            rp_id=rp.rp_id,
            rp_name=rp.rp_name,
            user_id=user_handle,
            user_name=user_name,
            user_display_name=user.fullname or user_name,
            attestation=AttestationConveyancePreference.NONE,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
            # The authenticator would overwrite an existing passkey for the same account, so it must refuse to register
            # a second one.
            exclude_credentials=[
                PublicKeyCredentialDescriptor(
                    id=bytes(passkey.credential_id),
                    transports=[AuthenticatorTransport(transport) for transport in passkey.transports],
                )
                for passkey in passkeys
            ],
            supported_pub_key_algs=algorithms.get_enabled_cose_ids(),
            timeout=STATE_MAX_AGE_SECONDS * 1000,
        )
        self.store_state(
            request, REGISTRATION_STATE_KEY, rp, options.challenge,
            user_handle=bytes_to_base64url(user_handle),
            user_name=user_name,
        )
        return options_to_json_dict(options)


class PasskeyRegistrationVerifyView(PasskeyRegistrationView):
    ratelimit_rate = "60/h"

    def handle(self, request: HttpRequest, rp: RelyingParty, body: Dict[str, Any]) -> Dict[str, Any]:
        state = self.pop_state(request, REGISTRATION_STATE_KEY, rp)
        try:
            response = parse_registration_credential_json(body.get("credential") or {})
            verified = verify_registration_response(
                credential=response,
                expected_challenge=base64url_to_bytes(state["challenge"]),
                expected_rp_id=rp.rp_id,
                expected_origin=rp.expected_origin,
                require_user_verification=True,
                supported_pub_key_algs=algorithms.get_enabled_cose_ids(),
            )
            algorithm = algorithms.identify_public_key(verified.credential_public_key)
        except (WebAuthnException, algorithms.InvalidPasskeyKey, ValueError) as e:
            _log.warning("Rejected passkey registration of %s: %s", request.user, e)
            raise PasskeyError("This passkey could not be registered.") from e

        name = clean_name(body.get("name"))
        user_handle = base64url_to_bytes(state["user_handle"])
        try:
            with transaction.atomic():
                # the lock makes parallel registrations wait, so they can't exceed the limit
                user = MNUser.objects.select_for_update().get(pk=cast(MNUser, request.user).uuid)
                self.check_limit(user, rp, self.get_passkeys(user, rp).count())

                if user.webauthn_user_handle is None:
                    user.webauthn_user_handle = user_handle
                    user.save(update_fields=["webauthn_user_handle"])
                elif bytes(user.webauthn_user_handle) != user_handle:
                    raise PasskeyError("Another passkey was registered at the same time. Please try again.", status=409)

                passkey = WebAuthnCredential.objects.create(
                    user=user,
                    rp_id=rp.rp_id,
                    credential_id=verified.credential_id,
                    public_key=verified.credential_public_key,
                    algorithm=int(algorithm.cose),
                    sign_count=verified.sign_count,
                    transports=[transport.value for transport in response.response.transports or []],
                    aaguid=verified.aaguid,
                    backup_eligible=verified.credential_device_type == "multi_device",
                    backup_state=verified.credential_backed_up,
                    name=name or f"Passkey {timezone.localdate():%Y-%m-%d}",
                    user_name=state["user_name"],
                )
        except IntegrityError as e:
            _log.warning("Could not save a passkey of %s: %s", request.user, e)
            raise PasskeyError("This passkey is already registered.") from e

        _log.info("User %s registered passkey %s (%s, %s)", user.identifier, passkey.pk, rp.rp_id, algorithm.name)
        messages.success(request, f"Added passkey {passkey.name}.")
        return {"redirect": get_dashboard_url(DASHBOARD_TAB_PASSKEYS)}


class PasskeyLoginOptionsView(PasskeyProtocolView):
    ratelimit_rate = "30/m"

    def handle(self, request: HttpRequest, rp: RelyingParty, body: Dict[str, Any]) -> Dict[str, Any]:
        options = generate_authentication_options(
            rp_id=rp.rp_id,
            # the user picks a passkey, so nothing here reveals which accounts exist
            allow_credentials=[],
            user_verification=UserVerificationRequirement.REQUIRED,
            timeout=STATE_MAX_AGE_SECONDS * 1000,
        )
        self.add_state(request, self.create_state(rp, options.challenge))
        return options_to_json_dict(options)

    def add_state(self, request: HttpRequest, state: Dict[str, Any]) -> None:
        """
        Login pages request a challenge when they're opened, so keep those of the other tabs.
        """
        # makes sure that session_key is None if the session has expired
        request.session.keys()
        with transaction.atomic():
            # saving request.session could bring back a challenge that an overlapping request has just used
            session = Session.objects.select_for_update().filter(session_key=request.session.session_key).first()
            if session is None:
                request.session[AUTHENTICATION_STATE_KEY_PREFIX + state["challenge"]] = state
                return
            data = session.get_decoded()
            # sessions keep the order in which keys were added
            keys = [key for key in data if key.startswith(AUTHENTICATION_STATE_KEY_PREFIX)]
            for index, key in enumerate(reversed(keys), start=1):
                if index >= MAX_AUTHENTICATION_STATES or time.time() - data[key]["created"] > STATE_MAX_AGE_SECONDS:
                    del data[key]
            data[AUTHENTICATION_STATE_KEY_PREFIX + state["challenge"]] = state
            session.session_data = Session.objects.encode(data)
            session.save(update_fields=["session_data"])


class PasskeyLoginVerifyView(PasskeyProtocolView):
    ratelimit_rate = "20/m"
    login_error = "This passkey could not be used to sign in."

    def get_challenge(self, credential: Any) -> str:
        """
        The challenge that the response claims to answer. It only selects the stored one, which is then verified.
        """
        try:
            client_data = parse_client_data_json(base64url_to_bytes(credential["response"]["clientDataJSON"]))
        except (WebAuthnException, KeyError, TypeError, ValueError, AttributeError) as e:
            raise PasskeyError(self.login_error, status=401) from e
        return bytes_to_base64url(client_data.challenge)

    def handle(self, request: HttpRequest, rp: RelyingParty, body: Dict[str, Any]) -> Dict[str, Any]:
        credential = body.get("credential") or {}
        state = self.pop_state(request, AUTHENTICATION_STATE_KEY_PREFIX + self.get_challenge(credential), rp)
        user = authenticate(
            request,
            passkey_response=credential,
            passkey_challenge=base64url_to_bytes(state["challenge"]),
            passkey_rp=rp,
        )
        if user is None:
            # the reason is only logged
            raise PasskeyError(self.login_error, status=401)

        login(request, user)
        mark_session_as_user_login(request, user.passkey_login_name)
        next_url = body.get("next")
        return {"redirect": get_login_redirect_url(request, next_url if isinstance(next_url, str) else "")}


class PasskeyRenameView(SelfServiceAccessMixin, View):
    subuser_allowed = True

    def post(self, request: HttpRequest, passkey_id: int) -> HttpResponse:
        passkey = get_object_or_404(WebAuthnCredential, pk=passkey_id, user=request.user)
        name = clean_name(request.POST.get("name"))
        if name:
            passkey.name = name
            passkey.save(update_fields=["name"])
            messages.success(request, f"Renamed passkey to {name}.")
        else:
            messages.error(request, "Enter a name for the passkey.")
        return redirect(get_dashboard_url(DASHBOARD_TAB_PASSKEYS))


class PasskeyDeleteView(ConfirmationMixin, SelfServiceAccessMixin, View):
    subuser_allowed = True

    def get_passkey(self, request: HttpRequest, passkey_id: int) -> WebAuthnCredential:
        return get_object_or_404(WebAuthnCredential, pk=passkey_id, user=request.user)

    def get(self, request: HttpRequest, passkey_id: int) -> HttpResponse:
        passkey = self.get_passkey(request, passkey_id)
        return self.render_confirmation(
            request, f"Delete passkey {passkey.name}?",
            f"You won't be able to sign in to {passkey.rp_id} with this passkey anymore.",
            "Delete passkey", DASHBOARD_TAB_PASSKEYS,
        )

    def post(self, request: HttpRequest, passkey_id: int) -> HttpResponse:
        passkey = self.get_passkey(request, passkey_id)
        passkey.delete()
        messages.success(request, f"Deleted passkey {passkey.name}.")
        return redirect(get_dashboard_url(DASHBOARD_TAB_PASSKEYS))


class SubUserPasskeyDeleteView(ConfirmationMixin, SelfServiceAccessMixin, View):
    def get_passkey(self, request: HttpRequest, user_id: Any, passkey_id: int) -> WebAuthnCredential:
        return get_object_or_404(
            WebAuthnCredential.objects.select_related("user"),
            pk=passkey_id, user_id=user_id, user__namespace_alias__user=request.user,
        )

    def get(self, request: HttpRequest, user_id: Any, passkey_id: int) -> HttpResponse:
        passkey = self.get_passkey(request, user_id, passkey_id)
        return self.render_confirmation(
            request, f"Delete passkey {passkey.name}?",
            f"{passkey.user.identifier} won't be able to sign in to {passkey.rp_id} with this passkey anymore.",
            "Delete passkey", DASHBOARD_TAB_SUBUSERS,
        )

    def post(self, request: HttpRequest, user_id: Any, passkey_id: int) -> HttpResponse:
        passkey = self.get_passkey(request, user_id, passkey_id)
        passkey.delete()
        _log.info("Passkey of %s was deleted by the namespace owner %s", passkey.user.identifier, request.user)
        messages.success(request, f"Deleted passkey {passkey.name} of {passkey.user.identifier}.")
        return redirect(get_dashboard_url(DASHBOARD_TAB_SUBUSERS))
