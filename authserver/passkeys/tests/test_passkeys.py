import json
import time
from http.cookies import SimpleCookie
from io import StringIO
from typing import Any, Dict, List, Optional, cast
from unittest.mock import patch
from uuid import UUID

from django.contrib.auth import SESSION_KEY
from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured
from django.core.management import call_command
from django.db import connection
from django.test import Client, RequestFactory, SimpleTestCase, TestCase
from django.test.utils import CaptureQueriesContext, override_settings
from django.urls import reverse
from webauthn import verify_authentication_response
from webauthn.helpers import base64url_to_bytes

from authserver.selfservice_views import SERVICE_USER_SESSION_KEY, SERVICE_USER_USERNAME_SESSION_KEY
from mailauth.models import Domain, MNUser
from mailauth.tests.test_namespaces import NamespaceFixtureMixin
from passkeys import algorithms
from passkeys.models import WebAuthnCredential
from passkeys.rp import LOGIN_ALIAS_SESSION_KEY, PasskeysUnavailable, resolve_rp
from passkeys.tests.softauthn import COSE_IDS, FLAG_USER_PRESENT, FLAG_USER_VERIFIED, SoftAuthenticator
from passkeys.views import AUTHENTICATION_STATE_KEY_PREFIX, MAX_AUTHENTICATION_STATES, PasskeyLoginOptionsView, \
    PasskeyLoginVerifyView


HOST = "auth.example.com"


@override_settings(ALLOWED_HOSTS=[".example.com", ".example.org"])
class PasskeyTestCase(NamespaceFixtureMixin, TestCase):
    def setUp(self) -> None:
        self.create_fixtures()
        Domain.objects.filter(pk=self.domain.pk).update(passkeys_enabled=True, passkeys_subdomains=True)
        self.domain.refresh_from_db()
        # rate limits
        cache.clear()

    def post(self, name: str, body: Dict[str, Any], host: str = HOST, secure: bool = True) -> Any:
        return self.client.post(reverse(name), json.dumps(body), content_type="application/json", secure=secure,
                                headers={"host": host})

    def password_login(self, username: str = "jonas@example.com", password: str = "secret", host: str = HOST) -> None:
        # the login page only redirects users who are already logged in
        self.logout()
        response = self.client.post(reverse("authserver-login"), {"username": username, "password": password},
                                    secure=True, headers={"host": host})
        self.assertEqual(302, response.status_code)

    def logout(self) -> None:
        self.client.logout()

    def registration_options(self, password: str = "secret", host: str = HOST) -> Any:
        return self.post("passkey-register-options", {"password": password}, host=host)

    def register(self, authenticator: Optional[SoftAuthenticator] = None, password: str = "secret", name: str = "",
                 host: str = HOST) -> WebAuthnCredential:
        authenticator = authenticator or SoftAuthenticator(f"https://{host}")
        options = self.registration_options(password, host)
        self.assertEqual(200, options.status_code, options.content)
        response = self.post("passkey-register-verify",
                             {"credential": authenticator.register(options.json()), "name": name}, host=host)
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual({"redirect": "/dashboard/?tab=passkeys"}, response.json())
        return WebAuthnCredential.objects.get(credential_id=authenticator.credential_id)

    def passkey_login(self, authenticator: SoftAuthenticator, next_url: str = "", host: str = HOST) -> Any:
        options = self.post("passkey-login-options", {}, host=host)
        self.assertEqual(200, options.status_code)
        return self.post("passkey-login-verify",
                         {"credential": authenticator.authenticate(options.json()), "next": next_url}, host=host)

    def assertLoginRejected(self, response: Any) -> None:
        self.assertEqual(401, response.status_code)
        self.assertEqual({"error": "This passkey could not be used to sign in."}, response.json())
        self.assertNotIn(SESSION_KEY, self.client.session)

    def get_dashboard(self, host: str = HOST, secure: bool = True, tab: str = "passkeys") -> Any:
        return self.client.get(reverse("selfservice-dashboard"), {"tab": tab}, secure=secure, headers={"host": host})


class RegistrationTests(PasskeyTestCase):
    def test_registers_a_passkey(self) -> None:
        self.password_login("info@example.com")
        options = self.registration_options().json()
        self.assertEqual({"id": "example.com", "name": "example.com"}, options["rp"])
        self.assertEqual("info@example.com", options["user"]["name"])
        self.assertEqual("Jonas", options["user"]["displayName"])
        self.assertEqual("none", options["attestation"])
        self.assertEqual("required", options["authenticatorSelection"]["residentKey"])
        self.assertEqual("required", options["authenticatorSelection"]["userVerification"])
        self.assertEqual([], options["excludeCredentials"])

        passkey = self.register(SoftAuthenticator(f"https://{HOST}", synced=True), name=" Phone\x00 ")
        self.assertEqual(self.owner, passkey.user)
        self.assertEqual("example.com", passkey.rp_id)
        self.assertEqual("Phone", passkey.name)
        self.assertEqual("info@example.com", passkey.user_name)
        self.assertEqual(["internal", "hybrid"], passkey.transports)
        self.assertTrue(passkey.backup_eligible)
        self.assertTrue(passkey.backup_state)

        passkey = self.register()
        self.assertRegex(passkey.name, r"^Passkey \d{4}-\d\d-\d\d$")
        self.assertFalse(passkey.backup_eligible)

    def test_uses_the_configured_site_name(self) -> None:
        Domain.objects.filter(pk=self.domain.pk).update(passkey_rp_name="Example Mail")
        self.password_login()
        self.assertEqual({"id": "example.com", "name": "Example Mail"}, self.registration_options().json()["rp"])

    def test_account_name_falls_back_to_the_delivery_mailbox(self) -> None:
        self.client.force_login(self.owner)
        self.assertEqual("jonas@example.com", self.registration_options().json()["user"]["name"])

        self.password_login("info@example.com")
        self.info_alias.user = self.bob
        self.info_alias.save()
        self.assertEqual("jonas@example.com", self.registration_options().json()["user"]["name"])

    def test_user_handle_is_random_and_stable(self) -> None:
        self.password_login()
        self.registration_options()
        self.owner.refresh_from_db()
        self.assertIsNone(self.owner.webauthn_user_handle)

        first, second = SoftAuthenticator(f"https://{HOST}"), SoftAuthenticator(f"https://{HOST}")
        self.register(first)
        self.register(second)
        self.owner.refresh_from_db()
        handle = bytes(cast(bytes, self.owner.webauthn_user_handle))
        self.assertEqual(32, len(handle))
        self.assertEqual({handle}, {first.user_handle, second.user_handle})
        self.assertNotIn(self.owner.uuid.bytes, handle)
        # the stored password must survive saving the handle
        self.assertTrue(self.client.login(username="jonas@example.com", password="secret"))

        self.password_login("bob@example.com")
        other = SoftAuthenticator(f"https://{HOST}")
        self.register(other)
        self.assertNotEqual(handle, other.user_handle)

    def test_parallel_first_registrations_keep_one_user_handle(self) -> None:
        self.password_login()
        authenticator = SoftAuthenticator(f"https://{HOST}")
        credential = authenticator.register(self.registration_options().json())
        MNUser.objects.filter(pk=self.owner.pk).update(webauthn_user_handle=b"x" * 32)
        self.assertEqual(409, self.post("passkey-register-verify", {"credential": credential}).status_code)
        self.assertFalse(WebAuthnCredential.objects.exists())

    def test_requires_the_password(self) -> None:
        self.password_login()
        for password in ["wrong", "", None, 5]:
            with self.subTest(password=password):
                response = self.registration_options(cast(str, password))
                self.assertEqual(403, response.status_code)
                self.assertEqual({"error": "The password is not correct."}, response.json())
        # a challenge is only issued with the right password
        self.assertEqual(400, self.post("passkey-register-verify", {"credential": {}}).status_code)

        for _ in range(6):
            self.assertEqual(403, self.registration_options("wrong").status_code)
        self.assertEqual(429, self.registration_options().status_code)

    def test_only_for_users_who_can_have_passkeys(self) -> None:
        for name in ["passkey-register-options", "passkey-register-verify"]:
            with self.subTest(view=name):
                response = self.post(name, {"password": "secret"})
                self.assertEqual(302, response.status_code)
                self.assertTrue(response["Location"].startswith("/action/login/"))

        self.owner.is_staff = True
        self.owner.save(update_fields=["is_staff"])
        self.client.force_login(self.owner)
        self.assertEqual("/admin/", self.registration_options()["Location"])

        self.client.force_login(self.bob)
        session = self.client.session
        session[SERVICE_USER_SESSION_KEY] = True
        session.save()
        self.assertEqual("/", self.registration_options()["Location"])
        self.assertNotIn(SESSION_KEY, self.client.session)

    def test_limit_applies_per_domain(self) -> None:
        Domain.objects.create(name="example.org", passkeys_enabled=True)
        self.password_login()
        for _ in range(5):
            self.register()
        response = self.registration_options()
        self.assertEqual(400, response.status_code)
        self.assertIn("maximum of 5 passkeys for example.com", response.json()["error"])

        self.password_login(host="example.org")
        self.register(host="example.org")

        self.owner.max_passkeys_per_domain = 6
        self.owner.save(update_fields=["max_passkeys_per_domain"])
        credential = SoftAuthenticator(f"https://{HOST}").register(self.registration_options().json())
        # the limit is checked again when the passkey is saved
        MNUser.objects.filter(pk=self.owner.pk).update(max_passkeys_per_domain=5)
        self.assertEqual(400, self.post("passkey-register-verify", {"credential": credential}).status_code)
        self.assertEqual(6, WebAuthnCredential.objects.count())

    def test_limit_zero_keeps_existing_passkeys(self) -> None:
        authenticator = SoftAuthenticator(f"https://{HOST}")
        self.password_login()
        self.register(authenticator)
        MNUser.objects.filter(pk=self.owner.pk).update(max_passkeys_per_domain=0)
        self.assertEqual(400, self.registration_options().status_code)
        self.logout()
        self.assertEqual(200, self.passkey_login(authenticator).status_code)

    def test_excludes_only_own_passkeys_for_this_domain(self) -> None:
        Domain.objects.create(name="example.org", passkeys_enabled=True)
        self.password_login("bob@example.com")
        self.register()
        self.password_login(host="example.org")
        self.register(host="example.org")
        self.password_login()
        passkey = self.register()
        excluded = self.registration_options().json()["excludeCredentials"]
        self.assertEqual([bytes(passkey.credential_id)], [base64url_to_bytes(entry["id"]) for entry in excluded])
        self.assertEqual(["internal", "hybrid"], excluded[0]["transports"])

    def test_rejects_invalid_responses(self) -> None:
        self.password_login()
        unverified = SoftAuthenticator(f"https://{HOST}")
        unverified.flags = FLAG_USER_PRESENT
        for authenticator in [unverified, SoftAuthenticator("https://webmail.example.com"),
                              SoftAuthenticator(f"http://{HOST}")]:
            credential = authenticator.register(self.registration_options().json())
            self.assertEqual(400, self.post("passkey-register-verify", {"credential": credential}).status_code)

        invalid: List[Any] = [
            None, "x", [], {"id": 1},
            {"id": "a", "rawId": "a", "type": "public-key",
             "response": {"clientDataJSON": "a", "attestationObject": "a"}},
        ]
        for credential in invalid:
            with self.subTest(credential=credential):
                self.registration_options()
                self.assertEqual(400, self.post("passkey-register-verify", {"credential": credential}).status_code)

        # the challenge can only be used once
        credential = SoftAuthenticator(f"https://{HOST}").register(self.registration_options().json())
        self.assertEqual(200, self.post("passkey-register-verify", {"credential": credential}).status_code)
        self.assertEqual(400, self.post("passkey-register-verify", {"credential": credential}).status_code)
        self.assertEqual(1, WebAuthnCredential.objects.count())

    def test_rejects_a_known_credential_id(self) -> None:
        authenticator = SoftAuthenticator(f"https://{HOST}")
        self.password_login("bob@example.com")
        self.register(authenticator)
        self.password_login()
        credential = authenticator.register(self.registration_options().json())
        response = self.post("passkey-register-verify", {"credential": credential})
        self.assertEqual({"error": "This passkey is already registered."}, response.json())
        self.owner.refresh_from_db()
        self.assertIsNone(self.owner.webauthn_user_handle)


class LoginTests(PasskeyTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.authenticator = SoftAuthenticator(f"https://{HOST}")
        self.password_login("info@example.com")
        self.passkey = self.register(self.authenticator)
        self.logout()

    def test_logs_in(self) -> None:
        options = self.post("passkey-login-options", {}).json()
        self.assertEqual([], options["allowCredentials"])
        self.assertEqual("required", options["userVerification"])
        self.assertEqual("example.com", options["rpId"])

        session = self.client.session
        session[SERVICE_USER_SESSION_KEY] = True
        session[SERVICE_USER_USERNAME_SESSION_KEY] = "service"
        session.save()
        self.authenticator.flags |= 0x18
        response = self.passkey_login(self.authenticator)
        self.assertEqual({"redirect": "/dashboard/"}, response.json())
        session = self.client.session
        self.assertEqual(str(self.owner.pk), session[SESSION_KEY])
        self.assertEqual("info@example.com", session[LOGIN_ALIAS_SESSION_KEY])
        self.assertNotIn(SERVICE_USER_SESSION_KEY, session)
        self.assertNotIn(SERVICE_USER_USERNAME_SESSION_KEY, session)
        self.passkey.refresh_from_db()
        self.assertIsNotNone(self.passkey.last_used_at)
        self.assertTrue(self.passkey.backup_state)
        self.assertEqual(200, self.get_dashboard().status_code)

    def test_redirects_to_next_only_on_this_host(self) -> None:
        for next_url, expected in [
            ("/o2/authorize/?client_id=x&state=y", "/o2/authorize/?client_id=x&state=y"),
            (f"https://{HOST}/dashboard/?tab=aliases", f"https://{HOST}/dashboard/?tab=aliases"),
            (f"http://{HOST}/", "/dashboard/"),
            ("https://evil.example.net/", "/dashboard/"),
            ("//evil.example.net/", "/dashboard/"),
            ("javascript:alert(1)", "/dashboard/"),
            (cast(str, 5), "/dashboard/"),
        ]:
            with self.subTest(next_url=next_url):
                self.assertEqual({"redirect": expected}, self.passkey_login(self.authenticator, next_url).json())

    def test_rejects_users_who_may_not_log_in(self) -> None:
        for field, value in [("is_staff", True), ("is_active", False)]:
            with self.subTest(field=field):
                MNUser.objects.filter(pk=self.owner.pk).update(**{field: value})
                self.assertLoginRejected(self.passkey_login(self.authenticator))
                MNUser.objects.filter(pk=self.owner.pk).update(**{field: not value})
        self.assertEqual(200, self.passkey_login(self.authenticator).status_code)

    def test_becoming_staff_ends_passkey_sessions(self) -> None:
        self.passkey_login(self.authenticator)
        MNUser.objects.filter(pk=self.owner.pk).update(is_staff=True)
        response = self.client.get("/admin/", secure=True, headers={"host": HOST})
        self.assertEqual(302, response.status_code)
        self.assertIn("/admin/login/", response["Location"])

    def test_rejects_invalid_responses(self) -> None:
        def unverified(authenticator: SoftAuthenticator) -> None:
            authenticator.flags = FLAG_USER_PRESENT

        def wrong_origin(authenticator: SoftAuthenticator) -> None:
            authenticator.origin = "https://webmail.example.com"

        def wrong_rp_id(authenticator: SoftAuthenticator) -> None:
            authenticator.rp_id = HOST

        def wrong_user_handle(authenticator: SoftAuthenticator) -> None:
            authenticator.user_handle = b"y" * 32

        def unknown(authenticator: SoftAuthenticator) -> None:
            authenticator.credential_id = b"z" * 32

        def other_key(authenticator: SoftAuthenticator) -> None:
            authenticator.key = authenticator._create_key()

        for change in [unverified, wrong_origin, wrong_rp_id, wrong_user_handle, unknown, other_key]:
            with self.subTest(change=change.__name__):
                before = dict(vars(self.authenticator))
                change(self.authenticator)
                self.assertLoginRejected(self.passkey_login(self.authenticator))
                vars(self.authenticator).update(before)
        self.assertEqual(200, self.passkey_login(self.authenticator).status_code)

    def test_rejects_malformed_responses(self) -> None:
        for credential in [None, "x", [1], {}, {"response": None}, {"response": {"clientDataJSON": 5}},
                           {"response": {"clientDataJSON": "AAAA"}}]:
            with self.subTest(credential=credential):
                self.post("passkey-login-options", {})
                self.assertLoginRejected(self.post("passkey-login-verify", {"credential": credential}))
        for field, value in [("userHandle", "a"), ("signature", "AAAA"), ("authenticatorData", "AAAA"), ("rawId", "a")]:
            with self.subTest(field=field):
                changed = self.authenticator.authenticate(self.post("passkey-login-options", {}).json())
                (changed if field == "rawId" else changed["response"])[field] = value
                self.assertLoginRejected(self.post("passkey-login-verify", {"credential": changed}))
        for body in ["[]", "{", "\xff"]:
            response = self.client.post(reverse("passkey-login-verify"), body, content_type="application/json",
                                        secure=True, headers={"host": HOST})
            self.assertEqual(400, response.status_code)

    def test_challenge_is_single_use_and_expires(self) -> None:
        credential = self.authenticator.authenticate(self.post("passkey-login-options", {}).json())
        self.assertEqual(200, self.post("passkey-login-verify", {"credential": credential}).status_code)
        self.logout()
        self.assertEqual(400, self.post("passkey-login-verify", {"credential": credential}).status_code)
        # a new challenge doesn't accept the old response
        self.post("passkey-login-options", {})
        self.assertEqual(400, self.post("passkey-login-verify", {"credential": credential}).status_code)
        self.assertNotIn(SESSION_KEY, self.client.session)

        credential = self.authenticator.authenticate(self.post("passkey-login-options", {}).json())
        self.expire_challenges()
        self.assertEqual(400, self.post("passkey-login-verify", {"credential": credential}).status_code)
        self.assertNotIn(SESSION_KEY, self.client.session)

    def get_challenge_keys(self) -> List[str]:
        return [key for key in self.client.session.keys() if key.startswith(AUTHENTICATION_STATE_KEY_PREFIX)]

    def expire_challenges(self) -> None:
        session = self.client.session
        for key in self.get_challenge_keys():
            session[key] = {**session[key], "created": 1}
        session.save()

    def test_every_open_login_page_can_be_used(self) -> None:
        first, second = [self.post("passkey-login-options", {}).json() for _ in range(2)]
        for options in [first, second]:
            self.authenticator.flags = FLAG_USER_PRESENT
            self.assertLoginRejected(
                self.post("passkey-login-verify", {"credential": self.authenticator.authenticate(options)}))
        self.assertEqual([], self.get_challenge_keys())

        self.authenticator.flags = FLAG_USER_PRESENT | FLAG_USER_VERIFIED
        first, second = [self.post("passkey-login-options", {}).json() for _ in range(2)]
        response = self.post("passkey-login-verify", {"credential": self.authenticator.authenticate(first)})
        self.assertEqual(200, response.status_code)

    def test_limits_stored_challenges(self) -> None:
        self.post("passkey-login-options", {})
        self.expire_challenges()
        oldest = self.post("passkey-login-options", {}).json()
        self.assertEqual([AUTHENTICATION_STATE_KEY_PREFIX + oldest["challenge"]], self.get_challenge_keys())

        for _ in range(MAX_AUTHENTICATION_STATES):
            newest = self.post("passkey-login-options", {}).json()
        keys = self.get_challenge_keys()
        self.assertEqual(MAX_AUTHENTICATION_STATES, len(keys))
        self.assertNotIn(AUTHENTICATION_STATE_KEY_PREFIX + oldest["challenge"], keys)
        self.assertEqual(AUTHENTICATION_STATE_KEY_PREFIX + newest["challenge"], keys[-1])

    def test_new_challenge_does_not_restore_a_used_one(self) -> None:
        credential = self.authenticator.authenticate(self.post("passkey-login-options", {}).json())
        credential["response"]["signature"] = "AAAA"
        other = Client()
        other.cookies = cast(SimpleCookie, self.client.cookies.copy())
        add_state = PasskeyLoginOptionsView.add_state

        def use_challenge_first(view: Any, request: Any, *args: Any) -> None:
            self.assertEqual(1, len([key for key in request.session.keys() if "authentication_state" in key]))
            response = other.post(reverse("passkey-login-verify"), json.dumps({"credential": credential}),
                                  content_type="application/json", secure=True, headers={"host": HOST})
            self.assertEqual(401, response.status_code)
            add_state(view, request, *args)

        with patch.object(PasskeyLoginOptionsView, "add_state", use_challenge_first):
            options = self.post("passkey-login-options", {}).json()
        self.assertEqual([AUTHENTICATION_STATE_KEY_PREFIX + options["challenge"]], self.get_challenge_keys())

    def test_overlapping_requests_cannot_share_a_challenge(self) -> None:
        credential = self.authenticator.authenticate(self.post("passkey-login-options", {}).json())
        other = Client()
        other.cookies = cast(SimpleCookie, self.client.cookies.copy())
        pop_state = PasskeyLoginVerifyView.pop_state
        responses: List[Any] = []

        def log_in_elsewhere_first(view: Any, request: Any, *args: Any) -> Any:
            self.assertTrue(any(key.startswith(AUTHENTICATION_STATE_KEY_PREFIX) for key in request.session.keys()))
            if not responses:
                responses.append(None)
                responses[0] = other.post(reverse("passkey-login-verify"), json.dumps({"credential": credential}),
                                          content_type="application/json", secure=True, headers={"host": HOST})
            return pop_state(view, request, *args)

        with patch.object(PasskeyLoginVerifyView, "pop_state", log_in_elsewhere_first):
            response = self.post("passkey-login-verify", {"credential": credential})
        self.assertEqual([200], [r.status_code for r in responses])
        self.assertEqual(400, response.status_code)

    def test_overlapping_logins_cannot_lower_the_sign_counter(self) -> None:
        self.authenticator.sign_count = 6

        def verify(**kwargs: Any) -> Any:
            verified = verify_authentication_response(**kwargs)
            WebAuthnCredential.objects.update(sign_count=7)
            return verified

        with patch("passkeys.backend.verify_authentication_response", verify):
            self.assertLoginRejected(self.passkey_login(self.authenticator))
        self.passkey.refresh_from_db()
        self.assertEqual(7, self.passkey.sign_count)

    def test_sign_counter_must_increase(self) -> None:
        self.assertEqual(200, self.passkey_login(self.authenticator).status_code)
        self.authenticator.sign_count = 5
        self.assertEqual(200, self.passkey_login(self.authenticator).status_code)
        self.logout()
        for count in [5, 4]:
            self.authenticator.sign_count = count
            self.assertLoginRejected(self.passkey_login(self.authenticator))
        self.authenticator.sign_count = 6
        self.assertEqual(200, self.passkey_login(self.authenticator).status_code)

    def test_passkey_only_works_for_its_domain(self) -> None:
        other = Domain.objects.create(name=HOST, passkeys_enabled=True)
        self.assertLoginRejected(self.passkey_login(self.authenticator))
        # even if the browser and the authenticator would go along with it
        self.authenticator.rp_id = HOST
        self.assertLoginRejected(self.passkey_login(self.authenticator))
        other.delete()
        self.authenticator.rp_id = "example.com"
        self.assertEqual(200, self.passkey_login(self.authenticator).status_code)

    def test_login_page_offers_passkeys_only_where_available(self) -> None:
        for url in ["/", reverse("authserver-login")]:
            with self.subTest(url=url):
                response = self.client.get(url, secure=True, headers={"host": HOST})
                self.assertContains(response, "Sign in with a passkey")
                response = self.client.get(url, headers={"host": HOST})
                self.assertNotContains(response, "passkey")
        Domain.objects.update(passkeys_enabled=False)
        response = self.client.get("/", secure=True, headers={"host": HOST})
        self.assertNotContains(response, "passkey")

    def test_login_options_are_rate_limited(self) -> None:
        # the limit starts over every minute, so stop the clock
        with patch("time.time", return_value=time.time()):
            for _ in range(30):
                self.assertEqual(200, self.post("passkey-login-options", {}).status_code)
            self.assertEqual(429, self.post("passkey-login-options", {}).status_code)

    def test_requires_csrf_token(self) -> None:
        client = self.client_class(enforce_csrf_checks=True)
        for name in ["passkey-login-options", "passkey-login-verify", "passkey-register-options",
                     "passkey-register-verify"]:
            response = client.post(reverse(name), "{}", content_type="application/json", secure=True,
                                   headers={"host": HOST})
            self.assertEqual(403, response.status_code)


class RelyingPartyTests(PasskeyTestCase):
    def rp_id(self, host: str, secure: bool = True) -> Optional[str]:
        try:
            return resolve_rp(RequestFactory().get("/", secure=secure, headers={"host": host})).rp_id
        except PasskeysUnavailable:
            return None

    def test_resolves_the_most_specific_enabled_domain(self) -> None:
        self.assertEqual("example.com", self.rp_id("example.com"))
        self.assertEqual("example.com", self.rp_id("AUTH.example.com:8443"))
        self.assertIsNone(self.rp_id("auth.example.com", secure=False))
        self.assertIsNone(self.rp_id("example.org"))

        # not enabled: skipped
        specific = Domain.objects.create(name="auth.example.com", passkeys_subdomains=True)
        self.assertEqual("example.com", self.rp_id("auth.example.com"))
        specific.passkeys_enabled = True
        specific.passkeys_subdomains = False
        specific.save()
        self.assertEqual("auth.example.com", self.rp_id("auth.example.com"))
        self.assertEqual("example.com", self.rp_id("a.auth.example.com"))

        Domain.objects.filter(pk=self.domain.pk).update(passkeys_subdomains=False)
        self.assertIsNone(self.rp_id("a.auth.example.com"))
        self.assertEqual("example.com", self.rp_id("example.com"))

    def test_expected_origin_includes_the_port(self) -> None:
        request = RequestFactory().get("/", secure=True, headers={"host": "auth.example.com:8443"})
        self.assertEqual("https://auth.example.com:8443", resolve_rp(request).expected_origin)
        # browsers leave out the default port
        request = RequestFactory().get("/", secure=True, headers={"host": "auth.example.com:443"})
        self.assertEqual("https://auth.example.com", resolve_rp(request).expected_origin)

    def test_endpoints_do_not_exist_where_unavailable(self) -> None:
        self.password_login()
        names = ["passkey-login-options", "passkey-login-verify", "passkey-register-options",
                 "passkey-register-verify"]
        for name in names:
            self.assertEqual(404, self.post(name, {}, secure=False).status_code)
        Domain.objects.update(passkeys_enabled=False)
        for name in names:
            self.assertEqual(404, self.post(name, {}).status_code)


class AlgorithmTests(PasskeyTestCase):
    def test_every_algorithm_can_register_and_log_in(self) -> None:
        self.assertEqual(COSE_IDS, {algorithm.name: int(algorithm.cose) for algorithm in algorithms.ALGORITHMS})
        MNUser.objects.update(max_passkeys_per_domain=10)
        for name, cose_id in COSE_IDS.items():
            with self.subTest(algorithm=name):
                authenticator = SoftAuthenticator(f"https://{HOST}", algorithm=name)
                self.password_login()
                self.assertEqual(cose_id, self.register(authenticator).algorithm)
                self.logout()
                self.assertEqual(200, self.passkey_login(authenticator).status_code)

    def test_options_list_algorithms_in_order_of_preference(self) -> None:
        self.password_login()
        params = self.registration_options().json()["pubKeyCredParams"]
        self.assertEqual([-48, -49, -50, -35, -8, -7, -257], [param["alg"] for param in params])

    def test_disabled_algorithm(self) -> None:
        authenticator = SoftAuthenticator(f"https://{HOST}")
        self.password_login()
        self.register(authenticator)
        with override_settings(PASSKEY_DISABLED_ALGORITHMS=[" es256", "RS256", ""]):
            options = self.registration_options().json()
            self.assertEqual([-48, -49, -50, -35, -8], [param["alg"] for param in options["pubKeyCredParams"]])
            credential = SoftAuthenticator(f"https://{HOST}").register(options)
            self.assertEqual(400, self.post("passkey-register-verify", {"credential": credential}).status_code)
            self.assertContains(self.get_dashboard(), "Switched off")
            self.logout()
            self.assertLoginRejected(self.passkey_login(authenticator))
        self.assertEqual(200, self.passkey_login(authenticator).status_code)

    def test_key_must_match_its_algorithm(self) -> None:
        self.password_login()
        for algorithm, claimed in [("ES256", "ES384"), ("ES384", "ES256"), ("EdDSA", "ES256"), ("RS256", "ES256"),
                                   ("ML-DSA-44", "ML-DSA-65")]:
            with self.subTest(algorithm=algorithm, claimed=claimed):
                authenticator = SoftAuthenticator(f"https://{HOST}", algorithm=algorithm, claimed_algorithm=claimed)
                credential = authenticator.register(self.registration_options().json())
                response = self.post("passkey-register-verify", {"credential": credential})
                self.assertEqual({"error": "This passkey could not be registered."}, response.json())

    def test_command_counts_passkeys(self) -> None:
        self.password_login()
        self.register(SoftAuthenticator(f"https://{HOST}", algorithm="ML-DSA-44"))
        self.register()
        self.password_login("bob@example.com")
        self.register()
        self.register()
        out = StringIO()
        with override_settings(PASSKEY_DISABLED_ALGORITHMS=["RS256"]):
            call_command("passkeys", "algorithms", stdout=out)
        lines = [line.split() for line in out.getvalue().splitlines()]
        self.assertIn(["ML-DSA-44", "enabled", "1", "1"], lines)
        self.assertIn(["ES256", "enabled", "3", "2"], lines)
        self.assertIn(["RS256", "disabled", "0", "0"], lines)


class AlgorithmSettingTests(SimpleTestCase):
    def test_invalid_settings(self) -> None:
        for value in [["ES265"], ["ES256", "ES256 RS256"], [algorithm.name for algorithm in algorithms.ALGORITHMS]]:
            with self.subTest(value=value), override_settings(PASSKEY_DISABLED_ALGORITHMS=value):
                self.assertRaises(ImproperlyConfigured, algorithms.check_settings)


class ManagementTests(PasskeyTestCase):
    def manage(self, name: str, *args: Any, data: Optional[Dict[str, str]] = None) -> Any:
        return self.client.post(reverse(name, args=args), data or {}, secure=True, headers={"host": HOST})

    def confirm(self, name: str, *args: Any) -> Any:
        return self.client.get(reverse(name, args=args), secure=True, headers={"host": HOST})

    def test_rename_and_delete_own_passkeys(self) -> None:
        self.password_login("bob@example.com")
        bobs = self.register(name="Bob's key")
        self.password_login()
        passkey = self.register(name="Phone")

        self.assertEqual(404, self.manage("passkey-rename", bobs.pk, data={"name": "x"}).status_code)
        self.assertEqual(404, self.confirm("passkey-delete", bobs.pk).status_code)
        self.assertEqual(404, self.manage("passkey-delete", bobs.pk).status_code)
        self.assertRedirects(self.manage("passkey-rename", passkey.pk, data={"name": " Tablet "}),
                             "/dashboard/?tab=passkeys", fetch_redirect_response=False)
        self.manage("passkey-rename", passkey.pk, data={"name": " \x00"})
        passkey.refresh_from_db()
        self.assertEqual("Tablet", passkey.name)

        self.assertContains(self.confirm("passkey-delete", passkey.pk), "Delete passkey Tablet?")
        self.assertTrue(WebAuthnCredential.objects.filter(pk=passkey.pk).exists())
        with self.assertLogs("passkeys", "INFO") as logs:
            self.manage("passkey-delete", passkey.pk)
        self.assertIn(f"Deleted passkey {passkey.pk} of user {self.owner.pk}", logs.output[0])
        self.assertEqual([bobs], list(WebAuthnCredential.objects.all()))

    def test_dashboard_groups_passkeys_by_domain(self) -> None:
        Domain.objects.create(name="example.org", passkeys_enabled=True)
        Domain.objects.create(name="a.example.org", passkeys_enabled=True)
        for host in ["a.example.org", "example.org"]:
            self.password_login(host=host)
            self.register(host=host)
        self.password_login(host="example.org")
        response = self.get_dashboard(host="example.org")
        self.assertEqual(["example.org", "a.example.org"], [d["rp_id"] for d in response.context["passkey_domains"]])
        self.assertContains(response, "data-passkey-row", count=2)

        # without passkeys for this host, existing ones can still be managed, but not added
        Domain.objects.update(passkeys_enabled=False)
        response = self.get_dashboard(host="example.org")
        self.assertContains(response, "data-passkey-row", count=2)
        self.assertNotContains(response, "data-passkey-add")

    def test_tab_is_hidden_if_there_is_nothing_to_do(self) -> None:
        self.password_login()
        self.assertContains(self.get_dashboard(), 'data-dashboard-tab="passkeys"')
        Domain.objects.update(passkeys_enabled=False)
        response = self.get_dashboard()
        self.assertEqual("aliases", response.context["active_tab"])
        self.assertNotContains(response, 'data-dashboard-tab="passkeys"')

    def test_dashboard_loads_passkeys_once(self) -> None:
        self.password_login()
        for enabled in [True, False]:
            Domain.objects.update(passkeys_enabled=enabled)
            with self.subTest(enabled=enabled), CaptureQueriesContext(connection) as queries:
                self.get_dashboard()
            self.assertEqual(1, sum('FROM "passkeys_webauthncredential"' in q["sql"] for q in queries))

    def test_suggests_a_second_passkey_unless_the_only_one_is_synced(self) -> None:
        self.password_login()
        passkey = self.register(SoftAuthenticator(f"https://{HOST}", synced=True))
        self.assertFalse(self.get_dashboard().context["passkey_suggest_second"])

        passkey.backup_state = False
        passkey.save()
        self.assertEqual("Password manager, not synced yet", passkey.stored_in)
        self.assertTrue(self.get_dashboard().context["passkey_suggest_second"])

        self.register()
        self.assertFalse(self.get_dashboard().context["passkey_suggest_second"])

    def test_shows_where_a_passkey_is_stored(self) -> None:
        bitwarden, windows_hello, windows_hello_software, unknown = [
            "d548826e-79b4-db40-a3d8-11116f7e8349", "08987058-cadc-4b81-b6e1-30de50dcbe96",
            "6028b017-b1d4-4c02-b4b3-afcdafc96bb2", "00000000-0000-0000-0000-000000000000",
        ]
        for aaguid, synced, transports, stored_in, is_hardware_backed in [
            (bitwarden, True, ["internal"], "Bitwarden, synced", False),
            (bitwarden, False, ["usb"], "Bitwarden, not synced", False),
            (windows_hello, False, ["internal"], "Windows Hello, not synced", True),
            (windows_hello_software, False, ["internal"], "Windows Hello, not synced", False),
            (unknown, True, ["usb"], "Password manager, synced", False),
            (unknown, False, ["usb", "nfc"], "Security key", True),
            (unknown, False, ["usb", "internal"], "One device, not synced", None),
            (unknown, False, [], "One device, not synced", None),
            (None, False, ["internal"], "One device, not synced", None),
        ]:
            with self.subTest(aaguid=aaguid, synced=synced, transports=transports):
                passkey = WebAuthnCredential(aaguid=UUID(aaguid) if aaguid else None, backup_eligible=synced,
                                             backup_state=synced, transports=transports)
                self.assertEqual(stored_in, passkey.stored_in)
                self.assertIs(is_hardware_backed, passkey.is_hardware_backed)

    def test_subusers_have_their_own_passkeys(self) -> None:
        sub = self.make_subuser(self.owner_alias, "shop")
        authenticator = SoftAuthenticator(f"https://{HOST}")
        self.password_login("jonas-shop@example.com", "subsecret")
        passkey = self.register(authenticator, password="subsecret", name="Shop key")
        self.assertEqual((sub, "jonas-shop@example.com"), (passkey.user, passkey.user_name))
        self.assertContains(self.get_dashboard(), "Shop key")
        # sub-users can't use the owner's view
        self.assertEqual(403, self.manage("passkey-subuser-delete", sub.pk, passkey.pk).status_code)
        self.logout()
        self.assertEqual(200, self.passkey_login(authenticator).status_code)
        self.logout()

        MNUser.objects.filter(pk=self.owner.pk).update(is_active=False)
        self.assertLoginRejected(self.passkey_login(authenticator))
        MNUser.objects.filter(pk=self.owner.pk).update(is_active=True)

        self.password_login("bob@example.com")
        self.assertEqual(404, self.manage("passkey-subuser-delete", sub.pk, passkey.pk).status_code)

        self.password_login()
        own = self.register()
        self.assertContains(self.get_dashboard(tab="logins"), "Shop key")
        response = self.client.get(reverse("selfservice-subuser-delete", args=[sub.pk]), secure=True,
                                   headers={"host": HOST})
        self.assertContains(response, "<li>1 passkey</li>", html=True)
        self.assertEqual(404, self.manage("passkey-subuser-delete", sub.pk, own.pk).status_code)
        self.assertEqual(404, self.manage("passkey-delete", passkey.pk).status_code)
        self.assertEqual(404, self.confirm("passkey-subuser-delete", sub.pk, own.pk).status_code)
        self.assertContains(self.confirm("passkey-subuser-delete", sub.pk, passkey.pk), "Delete passkey Shop key?")
        self.assertTrue(WebAuthnCredential.objects.filter(pk=passkey.pk).exists())
        self.assertEqual(302, self.manage("passkey-subuser-delete", sub.pk, passkey.pk).status_code)
        self.assertEqual([own], list(WebAuthnCredential.objects.all()))

    def test_admin_can_delete_passkeys(self) -> None:
        self.password_login()
        passkey = self.register(name="Lost key")
        self.client.force_login(MNUser.objects.create_superuser("admin", "Admin", "secret"))
        url = reverse("admin:mailauth_mnuser_change", args=[self.owner.pk])
        response = self.client.get(url, secure=True, headers={"host": HOST})
        self.assertContains(response, "Lost key")
        self.assertContains(response, "max_passkeys_per_domain")

        self.client.post(url, {
            "identifier": "jonas", "fullname": "Jonas", "is_active": "on", "max_passkeys_per_domain": "7",
            "delivery_mailbox": self.owner_alias.pk,
            "passkeys-TOTAL_FORMS": "1", "passkeys-INITIAL_FORMS": "1", "passkeys-0-id": passkey.pk,
            "passkeys-0-user": self.owner.pk, "passkeys-0-DELETE": "on",
        }, secure=True, headers={"host": HOST})
        self.assertFalse(WebAuthnCredential.objects.exists())
        self.owner.refresh_from_db()
        self.assertEqual(7, self.owner.max_passkeys_per_domain)

    def test_domain_admin_shows_every_field(self) -> None:
        self.client.force_login(MNUser.objects.create_superuser("admin", "Admin", "secret"))
        response = self.client.get(reverse("admin:mailauth_domain_change", args=[self.domain.pk]), secure=True,
                                   headers={"host": HOST})
        editable = {field.name for field in Domain._meta.fields if field.editable and not field.primary_key}
        self.assertEqual(editable, set(response.context["adminform"].form.fields))
