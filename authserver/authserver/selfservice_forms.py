import re
import uuid
from typing import Any, Dict, List, Optional, Tuple, cast
from urllib.parse import urlsplit

from django import forms
from django.contrib.admin.forms import AdminAuthenticationForm
from django.contrib.auth import hashers
from django.contrib.auth.forms import AuthenticationForm
from django.core.exceptions import NON_FIELD_ERRORS, ValidationError
from django.db import transaction
from django.utils.translation import gettext_lazy as _
from django_stubs_ext import StrOrPromise

from mailauth import namespaces
from mailauth.forms import generate_password
from mailauth.models import Domain, EmailAlias, MailingList, MNApplicationPermission, MNServiceUser, MNUser


FORM_CONTROL_CLASSES = "form-control"
TEXTAREA_CLASSES = "form-control form-textarea"


def add_form_control_style(field: forms.Field) -> None:
    existing = field.widget.attrs.get("class", "")
    field.widget.attrs["class"] = f"{existing} {FORM_CONTROL_CLASSES}".strip()


def add_textarea_style(field: forms.Field) -> None:
    existing = field.widget.attrs.get("class", "")
    field.widget.attrs["class"] = f"{existing} {TEXTAREA_CLASSES}".strip()


def get_matching_service_user(username: str, password: str) -> Optional[MNServiceUser]:
    if not username or not password:
        return None

    try:
        service_user = MNServiceUser.objects.select_related("user").get(username=username)
    except MNServiceUser.DoesNotExist:
        return None

    if hashers.check_password(password, service_user.password):
        return service_user
    return None


class ServiceUserAwareAuthenticationMixin:
    redirect_field_name = "next"
    service_user: Optional[MNServiceUser]

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.service_user = None

    def allow_service_user_login(self) -> bool:
        return False

    def get_blocked_login_message(self) -> StrOrPromise:
        return _("Service user credentials cannot be used here.")

    def get_requested_path(self) -> str:
        next_url = ""
        if hasattr(self, "data"):
            next_url = self.data.get(self.redirect_field_name, "")
        return urlsplit(next_url).path

    def clean(self) -> dict[str, str]:
        cleaned_data = super().clean()  # type: ignore[misc]
        username = cleaned_data.get("username", "")
        password = cleaned_data.get("password", "")

        self.service_user = get_matching_service_user(username, password)
        if self.service_user is not None and not self.allow_service_user_login():
            raise forms.ValidationError(self.get_blocked_login_message(), code="invalid_login")
        return cleaned_data


class SelfServiceAuthenticationForm(ServiceUserAwareAuthenticationMixin, AuthenticationForm):
    username = forms.CharField(
        label="Email or admin ID",
        widget=forms.TextInput(
            attrs={
                "autofocus": True,
                # "webauthn" lets browsers offer passkeys in the autofill menu, see passkeys.js
                "autocomplete": "username webauthn",
                "placeholder": "alice@example.com or admin-id",
            }
        ),
    )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        add_form_control_style(self.fields["username"])
        add_form_control_style(self.fields["password"])
        self.fields["password"].widget.attrs["placeholder"] = "Password"

    def allow_service_user_login(self) -> bool:
        return self.get_requested_path().startswith("/o2/")

    def get_blocked_login_message(self) -> StrOrPromise:
        return _("Service user credentials cannot access the self-service portal.")


class SelfServiceAdminAuthenticationForm(ServiceUserAwareAuthenticationMixin, AdminAuthenticationForm):
    def clean(self) -> dict[str, str]:
        username = self.data.get("username", "")
        password = self.data.get("password", "")
        self.service_user = get_matching_service_user(username, password)
        if self.service_user is not None:
            raise forms.ValidationError(self.get_blocked_login_message(), code="invalid_login")
        return super().clean()

    def get_blocked_login_message(self) -> StrOrPromise:
        return _("Service user credentials cannot access Django admin.")


class ModelErrorsAsNonFieldErrorsMixin:
    """
    Model validation (``Model.clean``) may report errors for fields a self-service form doesn't have (like
    ``EmailAlias.user``). Django raises a ValueError for those, so show them as non-field errors instead.
    """
    fields: Dict[str, forms.Field]

    def _update_errors(self, errors: ValidationError) -> None:
        if hasattr(errors, "error_dict"):
            remapped: Dict[str, List[ValidationError]] = {}
            for field, messages in errors.error_dict.items():
                key = field if field in self.fields else NON_FIELD_ERRORS
                remapped.setdefault(key, []).extend(messages)
            errors = ValidationError(remapped)
        super()._update_errors(errors)  # type: ignore[misc]


class EmailAliasCreateForm(ModelErrorsAsNonFieldErrorsMixin, forms.ModelForm):
    class Meta:
        model = EmailAlias
        fields = ("mailprefix", "domain")

    def __init__(self, user: MNUser, *args: Any, **kwargs: Any) -> None:
        self.user = user
        super().__init__(*args, **kwargs)
        domain_field = cast(forms.ModelChoiceField, self.fields["domain"])
        domain_field.queryset = Domain.objects.order_by("name")
        domain_field.empty_label = None
        self.fields["mailprefix"].help_text = (
            "Enter the part before the @ sign. Addresses with '-' (like yourname-shop) can only be created under "
            "one of your own aliases. Mail to them reaches you anyway, so they work as labels you can block if "
            "they leak. They are not separate logins."
        )
        self.fields["mailprefix"].widget.attrs["placeholder"] = "team"
        self.fields["domain"].widget.attrs["data-domain-select"] = "true"
        self.fields["domain"].widget.attrs["size"] = "8"
        add_form_control_style(self.fields["mailprefix"])
        add_form_control_style(self.fields["domain"])

    def clean(self) -> Optional[Dict[str, Any]]:
        self.instance.user = self.user
        self.instance.forward_to = None
        self.instance.blacklisted = False
        return super().clean()

    def save(self, commit: bool = True) -> EmailAlias:
        alias = super().save(commit=False)
        alias.user = self.user
        alias.forward_to = None
        alias.blacklisted = False
        if commit:
            alias.save()
        return alias


class MailingListSettingsForm(forms.Form):
    name = forms.CharField(max_length=255)
    addresses = forms.CharField(widget=forms.Textarea)
    new_mailfrom = forms.EmailField(required=False)

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.fields["name"].widget.attrs["placeholder"] = "Operations list"
        self.fields["addresses"].help_text = "Enter one recipient per line or separate addresses with commas."
        self.fields["addresses"].widget.attrs["placeholder"] = "ops@example.com\nalerts@example.net"
        self.fields["new_mailfrom"].widget.attrs["placeholder"] = "Optional rewritten From address"
        add_form_control_style(self.fields["name"])
        add_form_control_style(self.fields["new_mailfrom"])
        add_textarea_style(self.fields["addresses"])

    def clean_addresses(self) -> list[str]:
        raw_value = self.cleaned_data["addresses"]
        tokens = [part.strip() for chunk in raw_value.splitlines() for part in chunk.split(",")]
        addresses = [item for item in tokens if item]
        if not addresses:
            raise ValidationError("Please provide at least one recipient address.")

        validator = forms.EmailField()
        normalized: list[str] = []
        for address in addresses:
            normalized.append(str(validator.clean(address)))
        return normalized

    @classmethod
    def from_mailing_list(cls, mailing_list: MailingList) -> "MailingListSettingsForm":
        return cls(initial={
            "name": mailing_list.name,
            "addresses": "\n".join(mailing_list.addresses),
            "new_mailfrom": mailing_list.new_mailfrom,
        })


class ServiceUserCreateForm(forms.ModelForm):
    password = forms.CharField(
        widget=forms.TextInput(),
        initial=lambda: generate_password(24),
        help_text="This password is only accessible here. Make sure to save it before you click \"Create service user\"",
    )

    class Meta:
        model = MNServiceUser
        fields = ("username", "password", "description")

    def __init__(self, user: MNUser, *args: Any, **kwargs: Any) -> None:
        self.user = user
        super().__init__(*args, **kwargs)
        self.fields["username"].initial = str(uuid.uuid4())
        self.fields["username"].widget.attrs["placeholder"] = "Autogenerated UUID"
        self.fields["description"].widget.attrs["placeholder"] = "What this credential is used for"
        self.fields["password"].widget.attrs["placeholder"] = "Autogenerated password"
        add_form_control_style(self.fields["username"])
        add_form_control_style(self.fields["password"])
        add_form_control_style(self.fields["description"])

    def clean(self) -> Optional[Dict[str, Any]]:
        self.instance.user = self.user
        return super().clean()

    def save(self, commit: bool = True) -> MNServiceUser:
        service_user = super().save(commit=False)
        service_user.user = self.user
        service_user.set_password(self.cleaned_data["password"])
        if commit:
            service_user.save()
        return service_user


SUBUSER_EXTENSION_RE = re.compile(r"^[a-z0-9._]+$")


class SubUserCreateForm(forms.Form):
    """
    Creates a sub-user (a separate login) in one of the owner's namespaces. The password is generated on save.
    """
    namespace = forms.ModelChoiceField(queryset=EmailAlias.objects.none(), empty_label=None, label="Namespace")
    extension = forms.CharField(
        max_length=64, label="Login name",
        help_text="The part after the '-'. Lowercase letters, digits, '.' and '_' only.",
    )
    fullname = forms.CharField(max_length=255, label="Full name")

    def __init__(self, owner: MNUser, *args: Any, **kwargs: Any) -> None:
        self.owner = owner
        super().__init__(*args, **kwargs)
        namespace_field = self.fields["namespace"]
        namespace_field.queryset = namespaces.owner_base_aliases(owner)  # type: ignore[attr-defined]
        namespace_field.label_from_instance = (  # type: ignore[attr-defined]
            lambda alias: "%s-…@%s" % (alias.mailprefix, alias.domain.name)
        )
        # preselect the owner's own namespace instead of whichever base alias sorts first
        if owner.delivery_mailbox_id is not None and "namespace" not in self.initial:
            self.initial["namespace"] = owner.delivery_mailbox_id
        self.fields["extension"].widget.attrs["placeholder"] = "failsafe"
        self.fields["fullname"].widget.attrs["placeholder"] = "Name shown to applications"
        for field in self.fields.values():
            add_form_control_style(field)

    def clean_extension(self) -> str:
        extension = self.cleaned_data["extension"].strip().lower()
        if not SUBUSER_EXTENSION_RE.match(extension):
            raise ValidationError("Use only lowercase letters, digits, '.' and '_'.")
        return extension

    def get_address(self) -> Tuple[str, EmailAlias]:
        base = self.cleaned_data["namespace"]
        return "%s%s%s" % (base.mailprefix, namespaces.DASHEXT_SEPARATOR, self.cleaned_data["extension"]), base

    def clean(self) -> Dict[str, Any]:
        cleaned_data = super().clean() or {}
        if self.errors:
            return cleaned_data

        mailprefix, base = self.get_address()
        address = "%s@%s" % (mailprefix, base.domain.name)
        existing = EmailAlias.objects.filter(mailprefix__iexact=mailprefix, domain=base.domain).first()
        if existing is not None:
            if existing.user_id == self.owner.pk:
                raise ValidationError("You already use %s as an alias. Delete the alias first." % address)
            raise ValidationError("%s is already in use." % address)

        if MNUser.objects.filter(identifier__iexact=address).exists():
            raise ValidationError("%s is already in use." % address)
        return cleaned_data

    def save(self) -> Tuple[MNUser, str]:
        mailprefix, base = self.get_address()
        password = generate_password(24)
        with transaction.atomic():
            user = MNUser(
                identifier="%s@%s" % (mailprefix, base.domain.name),
                fullname=self.cleaned_data["fullname"],
                namespace_alias=base,
            )
            user.set_password(password)
            user.full_clean()
            user.save()

            alias = EmailAlias(mailprefix=mailprefix, domain=base.domain, user=user)
            alias.full_clean()
            alias.save()

            user.delivery_mailbox = alias
            user.full_clean()
            user.save()
        return user, password


class SubUserEditForm(ModelErrorsAsNonFieldErrorsMixin, forms.ModelForm):
    """
    Lets a namespace owner edit a sub-user. Only the owner's own (effective) permissions and the groups the owner
    is a direct member of can be granted. Grants outside that set (made by an admin) are kept as they are.
    """
    class Meta:
        model = MNUser
        fields = ("fullname", "app_permissions", "app_groups")
        widgets = {
            "app_permissions": forms.CheckboxSelectMultiple,
            "app_groups": forms.CheckboxSelectMultiple,
        }
        labels = {
            "app_permissions": "Application permissions",
            "app_groups": "Groups",
        }

    def __init__(self, owner: MNUser, *args: Any, **kwargs: Any) -> None:
        self.owner = owner
        super().__init__(*args, **kwargs)
        self.allowed_permissions = MNApplicationPermission.objects.filter(
            pk__in=[p.pk for p in owner.get_all_app_permissions()]
        ).order_by("permission_name")
        self.allowed_groups = owner.app_groups.all().order_by("name")
        self.fields["app_permissions"].queryset = self.allowed_permissions  # type: ignore[attr-defined]
        self.fields["app_groups"].queryset = self.allowed_groups  # type: ignore[attr-defined]
        self.fields["app_permissions"].help_text = "You can grant permissions you have yourself."
        self.fields["app_groups"].help_text = "You can grant groups you are a member of."
        add_form_control_style(self.fields["fullname"])

    def _save_m2m(self) -> None:
        # only touch grants the owner can see and change
        for relation, allowed, selected in [
            (self.instance.app_permissions, self.allowed_permissions, self.cleaned_data["app_permissions"]),
            (self.instance.app_groups, self.allowed_groups, self.cleaned_data["app_groups"]),
        ]:
            relation.remove(*(set(allowed) - set(selected)))
            relation.add(*selected)

    def save(self, commit: bool = True) -> MNUser:
        user = super().save(commit=False)
        if commit:
            with transaction.atomic():
                # never write back the password or active flag, they may have changed since the user was loaded
                user.save(update_fields=["fullname"])
                self._save_m2m()
        return user
