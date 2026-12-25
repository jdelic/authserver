from typing import Any

from django.contrib import admin
from django.http import HttpRequest

from mailauth.admin import MNUserAdmin
from passkeys.models import WebAuthnCredential


class WebAuthnCredentialInline(admin.TabularInline):
    model = WebAuthnCredential
    fields = readonly_fields = ('rp_id', 'name', 'user_name', 'algorithm_name', 'backup_eligible',
                                'backup_state', 'created_at', 'last_used_at',)
    ordering = ('rp_id', 'created_at',)
    extra = 0

    @admin.display(description="Algorithm", ordering="algorithm")
    def algorithm_name(self, obj: WebAuthnCredential) -> str:
        return obj.algorithm_name

    def has_add_permission(self, request: HttpRequest, obj: Any = None) -> bool:
        # only the user's own browser can register a passkey
        return False


# added from here, because mailauth doesn't depend on passkeys
MNUserAdmin.inlines = [*MNUserAdmin.inlines, WebAuthnCredentialInline]
