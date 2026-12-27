from typing import Any
from urllib.parse import parse_qs, urlsplit

from django.test import TestCase
from django.urls import reverse
from django.utils.html import escape

from mailauth import models


REDIRECT_URI = "http://127.0.0.1:53682/callback"


class AppHandoffTests(TestCase):
    """
    Native apps get their authorization response through a page instead of a redirect.
    """
    def setUp(self) -> None:
        domain = models.Domain.objects.create(name="example.com")
        self.user = models.MNUser.objects.create_user(identifier="jonas", fullname="Jonas", password="secret")
        self.app = models.MNApplication.objects.create(
            name="Desktop <app>",
            client_type=models.MNApplication.CLIENT_PUBLIC,
            authorization_grant_type=models.MNApplication.GRANT_AUTHORIZATION_CODE,
            redirect_uris=REDIRECT_URI,
            skip_authorization=True,
            domain=domain,
        )
        self.client.force_login(self.user)

    def authorize(self, scope: str) -> Any:
        return self.client.get(reverse("oauth2_provider:authorize"), {
            "response_type": "code",
            "client_id": self.app.client_id,
            "redirect_uri": REDIRECT_URI,
            "scope": scope,
            "state": "a&b",
            "code_challenge": "x" * 43,
            "code_challenge_method": "S256",
        }, secure=True)

    def assertForwardsToApp(self, response: Any, parameter: str) -> None:
        self.assertEqual(200, response.status_code)
        self.assertTrue(response.url.startswith(REDIRECT_URI + "?"))
        query = parse_qs(urlsplit(response.url).query)
        self.assertIn(parameter, query)
        self.assertEqual(["a&b"], query["state"])
        target = escape(response.url)
        self.assertContains(response, f'<meta http-equiv="refresh" content="0;url={target}" />')
        self.assertContains(response, f'<a href="{target}"')
        self.assertIn("no-store", response["Cache-Control"])
        self.assertEqual("no-referrer", response["Referrer-Policy"])

    def test_successful_login(self) -> None:
        response = self.authorize("openid")
        self.assertForwardsToApp(response, "code")
        self.assertContains(response, "You are signed in to Desktop &lt;app&gt;.")

    def test_failed_login(self) -> None:
        response = self.authorize("does-not-exist")
        self.assertForwardsToApp(response, "error")
        self.assertContains(response, "You are not signed in to")
