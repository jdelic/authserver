from datetime import timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit

from django.test import TestCase
from django.urls import reverse
from django.utils import timezone
from oauth2_provider.models import AccessToken, Grant

from mailauth import models


REDIRECT_URI = "https://client.example.com/callback"


class RequiredPermissionTests(TestCase):
    """
    Applications only get codes and tokens for users who have all permissions the application requires.
    """
    def setUp(self) -> None:
        self.user = models.MNUser.objects.create_user(identifier="jonas", fullname="Jonas", password="secret")
        self.app = models.MNApplication.objects.create(
            name="client",
            client_type=models.MNApplication.CLIENT_PUBLIC,
            authorization_grant_type=models.MNApplication.GRANT_AUTHORIZATION_CODE,
            redirect_uris=REDIRECT_URI,
            domain=models.Domain.objects.create(name="example.com"),
        )
        self.permission = models.MNApplicationPermission.objects.create(name="Use client", permission_name="client")
        self.app.required_permissions.add(self.permission)
        self.client.force_login(self.user)
        self.params = {
            "response_type": "code",
            "client_id": self.app.client_id,
            "redirect_uri": REDIRECT_URI,
            "scope": "profile",
            "state": "xyz",
            "code_challenge": "x" * 43,
            "code_challenge_method": "S256",
        }

    def authorize(self, **params: str) -> Any:
        return self.client.get(reverse("oauth2_provider:authorize"), {**self.params, **params}, secure=True)

    def assertBlocked(self, **params: str) -> None:
        self.assertTemplateUsed(self.authorize(**params), "oauth2_provider/unauthorized.html")
        response = self.authorize(prompt="none", scope="openid profile", **params)
        self.assertEqual(302, response.status_code)
        self.assertEqual(["access_denied"], parse_qs(urlsplit(response.headers["Location"]).query)["error"])
        self.assertFalse(Grant.objects.exists())

    def assertGetsCode(self, response: Any) -> None:
        self.assertEqual(302, response.status_code)
        self.assertIn("code", parse_qs(urlsplit(response.url).query))

    def test_with_consent_page(self) -> None:
        self.assertBlocked()
        response = self.client.post(reverse("oauth2_provider:authorize"), {**self.params, "allow": "true"},
                                    secure=True)
        self.assertEqual(["access_denied"], parse_qs(urlsplit(response.headers["Location"]).query)["error"])
        self.assertFalse(Grant.objects.exists())

        self.user.app_permissions.add(self.permission)
        self.assertTemplateUsed(self.authorize(), "oauth2_provider/authorize.html")
        self.assertGetsCode(self.client.post(reverse("oauth2_provider:authorize"), {**self.params, "allow": "true"},
                                             secure=True))

    def test_without_consent_page(self) -> None:
        self.app.skip_authorization = True
        self.app.save()
        self.assertBlocked()

        self.user.app_permissions.add(self.permission)
        self.assertGetsCode(self.authorize())

    def test_with_earlier_consent(self) -> None:
        AccessToken.objects.create(user=self.user, application=self.app, token="t", scope="openid profile",
                                   expires=timezone.now() + timedelta(hours=1))
        self.assertBlocked(approval_prompt="auto")

        self.user.app_permissions.add(self.permission)
        self.assertGetsCode(self.authorize(approval_prompt="auto"))

    def test_password_grant(self) -> None:
        self.app.authorization_grant_type = models.MNApplication.GRANT_PASSWORD
        self.app.save()
        alias = models.EmailAlias.objects.create(user=self.user, domain=self.app.domain, mailprefix="jonas")
        self.user.delivery_mailbox = alias
        self.user.save()

        def get_token() -> Any:
            return self.client.post(reverse("oauth2_provider:token"), {
                "grant_type": "password", "client_id": self.app.client_id, "username": "jonas@example.com",
                "password": "secret", "scope": "profile",
            }, secure=True)

        with self.assertLogs("mailauth.permissions", "INFO") as logs:
            response = get_token()
        self.assertEqual(["INFO"], [record.levelname for record in logs.records])
        self.assertIn("missing permissions for user jonas: client", logs.output[0])
        self.assertEqual(400, response.status_code, response.content)
        self.assertEqual("invalid_grant", response.json()["error"])
        self.assertFalse(AccessToken.objects.exists())

        self.user.app_permissions.add(self.permission)
        self.assertIn("access_token", get_token().json())
