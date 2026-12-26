import logging
from typing import Any, Optional

from django.conf import settings
from django.contrib.postgres.fields.array import ArrayField
from django.db import models
from django.db.models.signals import post_delete
from django.dispatch import receiver

from passkeys import algorithms
from passkeys.aaguids import PROVIDERS, PasskeyProvider


_log = logging.getLogger(__name__)

SECURITY_KEY_TRANSPORTS = {"usb", "nfc", "ble", "smart-card"}


class WebAuthnCredential(models.Model):
    class Meta:
        verbose_name = "passkey"
        verbose_name_plural = "Passkeys"
        indexes = [models.Index(fields=["user", "rp_id"])]

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="passkeys")
    rp_id = models.CharField("Domain", max_length=255)
    credential_id = models.BinaryField(unique=True)
    # COSE-encoded
    public_key = models.BinaryField()
    # COSE algorithm identifier, see passkeys.algorithms
    algorithm = models.IntegerField()
    sign_count = models.PositiveBigIntegerField(default=0)
    transports = ArrayField(models.CharField(max_length=32), default=list, blank=True)
    aaguid = models.UUIDField(null=True, blank=True)
    # the authenticator may sync this passkey to other devices / has done so
    backup_eligible = models.BooleanField("Can be synced", default=False)
    backup_state = models.BooleanField("Synced", default=False)
    name = models.CharField(max_length=100)
    # the alias the user was logged in with at registration; authenticators show it in their passkey picker
    user_name = models.CharField("Account name", max_length=511)
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)

    def __str__(self) -> str:
        return "%s (%s)" % (self.name, self.rp_id)

    @property
    def algorithm_info(self) -> Optional[algorithms.PasskeyAlgorithm]:
        return algorithms.get_algorithm(self.algorithm)

    @property
    def algorithm_name(self) -> str:
        info = self.algorithm_info
        return info.name if info is not None else "COSE %s" % self.algorithm

    @property
    def is_algorithm_enabled(self) -> bool:
        return algorithms.is_enabled(self.algorithm)

    @property
    def provider(self) -> Optional[PasskeyProvider]:
        return PROVIDERS.get(self.aaguid) if self.aaguid is not None else None

    @property
    def is_security_key(self) -> bool:
        return (not self.backup_eligible and self.provider is None and bool(self.transports) and
                SECURITY_KEY_TRANSPORTS.issuperset(self.transports))

    @property
    def is_hardware_backed(self) -> Optional[bool]:
        """
        What the browser and the authenticator report, which isn't verified. None if they don't tell.
        """
        if self.backup_eligible:
            # the key can be copied to other devices
            return False
        if self.provider is not None:
            return self.provider.hardware_backed
        return True if self.is_security_key else None

    @property
    def stored_in(self) -> str:
        if self.is_security_key:
            return "Security key"
        if self.backup_eligible:
            name = self.provider.name if self.provider is not None else "Password manager"
            return "%s, %s" % (name, "synced" if self.backup_state else "not synced yet")
        return "%s, not synced" % (self.provider.name if self.provider is not None else "One device")


@receiver(post_delete, sender=WebAuthnCredential)
def log_passkey_deletion(sender: Any, instance: WebAuthnCredential, **kwargs: Any) -> None:
    # covers the dashboard, Django admin and passkeys deleted together with their user
    _log.info("Deleted passkey %s of user %s (%s, %s)", instance.pk, instance.user_id, instance.user_name,
              instance.rp_id)
