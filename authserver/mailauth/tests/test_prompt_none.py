from datetime import timedelta
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlsplit

from django.test import TestCase
from django.urls import reverse
from django.utils import timezone
from oauth2_provider.models import AccessToken

from mailauth import models


REDIRECT_URI = "https://client.example.com/callback"


class PromptNoneTests(TestCase):
    """
    With prompt=none, clients check for an existing login without showing the user a page.
    """
    def setUp(self) -> None:
        domain = models.Domain.objects.create(name="example.com")
        self.user = models.MNUser.objects.create_user(identifier="jonas", fullname="Jonas", password="secret")
        self.app = models.MNApplication.objects.create(
            name="client",
            client_type=models.MNApplication.CLIENT_PUBLIC,
            authorization_grant_type=models.MNApplication.GRANT_AUTHORIZATION_CODE,
            redirect_uris=REDIRECT_URI,
            domain=domain,
        )

    def authorize(self, **params: str) -> Any:
        return self.client.get(reverse("oauth2_provider:authorize"), {
            "response_type": "code",
            "client_id": self.app.client_id,
            "redirect_uri": REDIRECT_URI,
            "scope": "openid",
            "state": "xyz",
            "prompt": "none",
            "code_challenge": "x" * 43,
            "code_challenge_method": "S256",
            **params,
        }, secure=True)

    def get_client_response(self, **params: str) -> Dict[str, List[str]]:
        response = self.authorize(**params)
        self.assertEqual(302, response.status_code)
        self.assertTrue(response.url.startswith(REDIRECT_URI + "?"), response.url)
        query = parse_qs(urlsplit(response.url).query)
        self.assertEqual(["xyz"], query["state"])
        return query

    def test_not_logged_in(self) -> None:
        self.assertEqual(["login_required"], self.get_client_response()["error"])

    def test_consent_needed(self) -> None:
        self.client.force_login(self.user)
        self.assertEqual(["consent_required"], self.get_client_response()["error"])

    def test_missing_permissions(self) -> None:
        self.app.required_permissions.add(
            models.MNApplicationPermission.objects.create(name="p", permission_name="p"))
        self.client.force_login(self.user)
        self.assertEqual(["access_denied"], self.get_client_response()["error"])

    def test_succeeds_without_consent_page(self) -> None:
        self.client.force_login(self.user)
        AccessToken.objects.create(user=self.user, application=self.app, token="t", scope="openid",
                                   expires=timezone.now() + timedelta(hours=1))
        self.assertIn("code", self.get_client_response(approval_prompt="auto"))

        self.app.skip_authorization = True
        self.app.save()
        self.assertIn("code", self.get_client_response())

    def test_cannot_be_combined_with_other_values(self) -> None:
        self.client.force_login(self.user)
        self.assertEqual(["invalid_request"], self.get_client_response(prompt="none consent")["error"])

    def test_never_redirects_to_an_unregistered_uri(self) -> None:
        response = self.authorize(redirect_uri="https://evil.example.net/")
        self.assertEqual(400, response.status_code)

    def test_without_prompt_the_user_sees_the_consent_page(self) -> None:
        self.client.force_login(self.user)
        self.assertTemplateUsed(self.authorize(prompt=""), "oauth2_provider/authorize.html")
