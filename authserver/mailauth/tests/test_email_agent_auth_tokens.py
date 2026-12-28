import json

from datetime import datetime
from typing import cast

from django.test import TestCase
from django.urls import reverse

from mailauth import models


class EmailAgentAuthTokenTests(TestCase):
    def setUp(self) -> None:
        self.domain = models.Domain.objects.create(name="example.com")
        self.user = models.MNUser.objects.create_user(
            identifier="alice",
            fullname="Alice Example",
            password="secret",
        )
        self.alias = models.EmailAlias.objects.create(
            mailprefix="alice",
            domain=self.domain,
            user=self.user,
        )
        self.user.delivery_mailbox = self.alias
        self.user.save()

    def test_issue_token_stores_digest_and_validate_and_burn_marks_it_used(self) -> None:
        token, raw_token = models.EmailAgentAuthToken.objects.issue_token(self.user)

        self.assertEqual(raw_token, token.token)
        self.assertEqual(raw_token[:12], token.token_hint)
        self.assertNotEqual(raw_token, token.token_digest)
        self.assertFalse(token.burned)
        self.assertIsNone(token.used_at)

        burned_token = models.EmailAgentAuthToken.objects.validate_and_burn(raw_token)
        self.assertIsNotNone(burned_token)
        assert burned_token is not None
        self.assertTrue(burned_token.burned)
        self.assertIsNotNone(burned_token.used_at)
        self.assertIsNone(models.EmailAgentAuthToken.objects.validate_and_burn(raw_token))

    def test_check_token_does_not_burn_and_burn_token_marks_it_used(self) -> None:
        token, raw_token = models.EmailAgentAuthToken.objects.issue_token(self.user)

        checked_token = models.EmailAgentAuthToken.objects.check_token(raw_token)
        self.assertIsNotNone(checked_token)
        token.refresh_from_db()
        self.assertFalse(token.burned)
        self.assertIsNone(token.used_at)

        burned_token = models.EmailAgentAuthToken.objects.burn_token(raw_token)
        self.assertIsNotNone(burned_token)
        token.refresh_from_db()
        self.assertTrue(token.burned)
        self.assertIsNotNone(token.used_at)

        self.assertIsNone(models.EmailAgentAuthToken.objects.check_token(raw_token))

    def test_validation_endpoint_burns_token_and_returns_creator_details(self) -> None:
        token, raw_token = models.EmailAgentAuthToken.objects.issue_token(self.user)

        response = self.client.post(
            reverse("email-agent-auth-token-validate"),
            data=json.dumps({"token": raw_token}),
            content_type="application/json",
            secure=True,
        )

        self.assertEqual(200, response.status_code)
        self.assertJSONEqual(
            response.content,
            {
                "valid": True,
                "burned": True,
                "creator": {
                    "identifier": "alice",
                    "uuid": str(self.user.uuid),
                    "primary_email": "alice@example.com",
                },
                "token_hint": token.token_hint,
                "used_at": cast(datetime, models.EmailAgentAuthToken.objects.get(pk=token.pk).used_at).isoformat(),
            },
        )

        token.refresh_from_db()
        self.assertTrue(token.burned)
        self.assertIsNotNone(token.used_at)

    def test_validation_endpoint_rejects_invalid_token(self) -> None:
        response = self.client.post(
            reverse("email-agent-auth-token-validate"),
            data=json.dumps({"token": "not-a-real-token"}),
            content_type="application/json",
            secure=True,
        )

        self.assertEqual(401, response.status_code)
        self.assertJSONEqual(response.content, {"valid": False})

    def _make_subuser(self) -> models.MNUser:
        sub = models.MNUser.objects.create_user(identifier="alice-bot@example.com", fullname="Bot", password="secret",
                                                namespace_alias=self.alias)
        sub_alias = models.EmailAlias.objects.create(mailprefix="alice-bot", domain=self.domain, user=sub)
        sub.delivery_mailbox = sub_alias
        sub.save()
        return sub

    def test_tokens_of_inactive_users_do_not_validate_and_are_not_burned(self) -> None:
        token, raw_token = models.EmailAgentAuthToken.objects.issue_token(self.user)
        self.user.is_active = False
        self.user.save()

        self.assertIsNone(models.EmailAgentAuthToken.objects.check_token(raw_token))
        self.assertIsNone(models.EmailAgentAuthToken.objects.validate_and_burn(raw_token))
        token.refresh_from_db()
        self.assertFalse(token.burned)

        # the token works again once the user is reactivated
        self.user.is_active = True
        self.user.save()
        self.assertIsNotNone(models.EmailAgentAuthToken.objects.validate_and_burn(raw_token))

    def test_tokens_of_subusers_require_an_active_owner(self) -> None:
        sub = self._make_subuser()
        _, raw_token = models.EmailAgentAuthToken.objects.issue_token(sub)
        self.user.is_active = False
        self.user.save()

        self.assertIsNone(models.EmailAgentAuthToken.objects.check_token(raw_token))
        response = self.client.post(
            reverse("email-agent-auth-token-validate"),
            data=json.dumps({"token": raw_token}),
            content_type="application/json",
            secure=True,
        )
        self.assertEqual(401, response.status_code)
        self.assertJSONEqual(response.content, {"valid": False})

        self.user.is_active = True
        self.user.save()
        response = self.client.post(
            reverse("email-agent-auth-token-validate"),
            data=json.dumps({"token": raw_token}),
            content_type="application/json",
            secure=True,
        )
        self.assertEqual(200, response.status_code)
        self.assertEqual("alice-bot@example.com", response.json()["creator"]["primary_email"])
