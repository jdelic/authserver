import urllib.parse
from typing import Any, Union, Tuple, Dict, List, Optional, cast

import django.contrib.auth.admin as auth_admin
import django.contrib.auth.forms as auth_forms

from django import forms
from django.db import models
from django.contrib import admin, messages
from django.contrib.admin.templatetags.admin_urls import add_preserved_filters
from django.http import HttpResponse, HttpResponseRedirect
from django.http.request import HttpRequest
from django.urls import reverse
from django.utils.encoding import force_str
from django.utils.html import format_html, format_html_join
from django.utils.safestring import mark_safe
from django.utils.translation import gettext_lazy as _
from django.contrib.auth import models as auth_models

from oauth2_provider.admin import ApplicationAdmin
from oauth2_provider.models import get_application_model

from authserver.selfservice_forms import SelfServiceAdminAuthenticationForm
from mailauth import namespaces
from mailauth.forms import MNUserChangeForm, MNUserCreationForm, DomainForm, MailingListForm, \
    MNServiceUserCreationForm, MNServiceUserChangeForm, EmailAgentAuthTokenCreationForm, EmailAliasAdminForm
from mailauth.models import MNUser, Domain, EmailAlias, MNApplicationPermission, MNGroup, MNApplication, MailingList, \
    MNServiceUser, EmailAgentAuthToken
from mailauth.utils import generate_rsa_key

admin.site.unregister(auth_models.Group)
admin.site.login_form = SelfServiceAdminAuthenticationForm


@admin.register(MNServiceUser)
class MNServiceUserAdmin(admin.ModelAdmin[MNServiceUser]):
    form = MNServiceUserChangeForm
    add_form = MNServiceUserCreationForm
    list_display = ('user', 'username', 'description',)
    list_filter = ('user',)
    search_fields = ('user', 'username', 'description',)
    ordering = ('user',)

    fields = ['username', 'password', 'description', 'user']

    def get_form(self, request: Any, obj: Optional[MNServiceUser] = None, change: bool = False, **kwargs: Any) -> Any:
        """
        Use special form during user creation
        """
        defaults = {}
        if obj is None:
            defaults['form'] = self.add_form
        defaults.update(kwargs)
        return super().get_form(request, obj, change, **defaults)

    def formfield_for_foreignkey(self, db_field: models.ForeignKey, request: HttpRequest,
                                 **kwargs: Any) -> Optional[forms.ModelChoiceField]:
        if db_field.name == "user":
            kwargs['queryset'] = MNUser.objects.exclude(delivery_mailbox__isnull=True)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)


@admin.register(EmailAgentAuthToken)
class EmailAgentAuthTokenAdmin(admin.ModelAdmin[EmailAgentAuthToken]):
    form = EmailAgentAuthTokenCreationForm
    list_display = ("creator", "token_hint", "token", "burned", "created_at", "used_at")
    list_filter = ("burned", "created_at", "used_at")
    ordering = ("-created_at",)
    search_fields = ("creator__identifier", "token_hint", "token")
    readonly_fields = ("token", "token_hint", "token_digest", "burned", "created_at", "used_at")
    actions = ("burn_selected_tokens",)

    def get_fields(self, request: HttpRequest, obj: Optional[EmailAgentAuthToken] = None) -> Any:
        if obj is None:
            return ["creator"]
        return ["creator", "token", "token_hint", "token_digest", "burned", "created_at", "used_at"]

    @admin.action(description="Burn selected email agent auth tokens")
    def burn_selected_tokens(self, request: HttpRequest, queryset: models.QuerySet[EmailAgentAuthToken]) -> None:
        burned_count = 0
        for token in queryset.filter(burned=False):
            if token.burn():
                burned_count += 1

        self.message_user(request, f"Burned {burned_count} email agent auth token(s).", messages.SUCCESS)

    def save_model(self, request: HttpRequest, obj: EmailAgentAuthToken, form: forms.ModelForm, change: bool) -> None:
        if change:
            super().save_model(request, obj, form, change)
            return

        token_form = cast(EmailAgentAuthTokenCreationForm, form)
        created = token_form.save()
        if token_form.raw_token:
            self.message_user(
                request,
                f"Created email agent auth token {token_form.raw_token}. It remains visible while active.",
                messages.SUCCESS,
            )
        for field in obj._meta.concrete_fields:
            setattr(obj, field.attname, getattr(created, field.attname))
        obj._state.adding = False
        obj._state.db = created._state.db


class SubUserListFilter(admin.SimpleListFilter):
    title = "is sub-user"
    parameter_name = "is_subuser"

    def lookups(self, request: HttpRequest, model_admin: Any) -> Tuple[Tuple[str, str], ...]:
        return (("yes", "Yes"), ("no", "No"))

    def queryset(self, request: HttpRequest, queryset: models.QuerySet[MNUser]) -> models.QuerySet[MNUser]:
        if self.value() == "yes":
            return queryset.filter(namespace_alias__isnull=False)
        if self.value() == "no":
            return queryset.filter(namespace_alias__isnull=True)
        return queryset


@admin.register(MNUser)
class MNUserAdmin(auth_admin.UserAdmin):
    # overwrite all the fields
    fieldsets = (
        (None, {'fields': ('identifier', 'password')}),
        ("Personal info", {'fields': ('fullname', 'delivery_mailbox', 'namespace_alias', 'pgp_key_id',
                                      'yubikey_serial', )}),
        ("Sub-users", {'fields': ('get_subusers',)}),
        ("Permissions", {'fields': ('is_active', 'is_staff', 'is_superuser',
                                    'groups', 'user_permissions')}),
        ("Application permissions", {'fields': ('app_permissions', 'app_groups',)}),
        ("Passkeys", {'fields': ('max_passkeys_per_domain',)}),
        ("Important dates", {'fields': ('last_login',)}),
    )
    add_fieldsets = (
        (None, {
            'classes': ('wide',),
            'fields': ('identifier', 'password1', 'password2'),
        }),
    )
    form = MNUserChangeForm
    add_form = MNUserCreationForm
    change_password_form = auth_forms.AdminPasswordChangeForm
    list_display = ('identifier', 'fullname', 'delivery_mailbox', 'get_namespace', 'is_staff', )
    list_filter = ('is_staff', 'is_superuser', 'is_active', SubUserListFilter, 'groups')
    search_fields = ('identifier', 'fullname')
    ordering = ('identifier',)
    filter_horizontal = ('groups', 'user_permissions', 'app_permissions', 'app_groups',)
    autocomplete_fields = ('delivery_mailbox', 'namespace_alias',)
    readonly_fields = ('get_subusers',)

    @admin.display(description="Namespace", ordering="namespace_alias__mailprefix")
    def get_namespace(self, obj: MNUser) -> str:
        if obj.namespace_alias is None:
            return ""
        return obj.namespace_alias.address

    @admin.display(description="Sub-users in this user's namespaces")
    def get_subusers(self, obj: Optional[MNUser]) -> str:
        if obj is None or obj.pk is None:
            return "-"
        subusers = (
            MNUser.objects.filter(namespace_alias__user=obj)
            .select_related("namespace_alias__domain", "delivery_mailbox__domain")
            .order_by("namespace_alias__domain__name", "namespace_alias__mailprefix", "identifier")
        )
        if not subusers:
            return "-"
        return format_html_join(
            mark_safe("<br>"),
            "<a href=\"{}\">{}</a> ({}, namespace {}{})",
            ((reverse("admin:mailauth_mnuser_change", args=[u.pk]), u.identifier,
              u.delivery_mailbox.address if u.delivery_mailbox else "no address",
              u.namespace_alias.address if u.namespace_alias else "?", "" if u.is_active else ", inactive")
             for u in subusers),
        )

    def save_related(self, request: HttpRequest, form: Any, formsets: Any, change: bool) -> None:
        super().save_related(request, form, formsets, change)
        user = form.instance
        if not user.is_subuser:
            return

        owner = user.namespace_owner
        if owner is None:
            return

        ineffective_permissions = sorted(p.permission_name for p in user.get_ineffective_app_permissions())
        ineffective_groups = sorted(g.name for g in user.get_ineffective_app_groups())
        if ineffective_permissions or ineffective_groups:
            self.message_user(
                request,
                "%s is a sub-user of %s. Sub-users only get permissions and groups their namespace owner has, so "
                "these have no effect: %s" % (
                    user.identifier, owner.identifier,
                    ", ".join(["permission %s" % p for p in ineffective_permissions] +
                              ["group %s" % g for g in ineffective_groups]),
                ),
                messages.WARNING,
            )


@admin.register(Domain)
class DomainAdmin(admin.ModelAdmin):
    search_fields = ('name',)
    form = DomainForm
    ordering = ('name',)
    fieldsets = (
        (None, {'fields': ('name', 'dkimselector', 'dkimkey', 'jwtkey', 'jwt_subdomains', 'redirect_to',
                           'can_use_transactional_email',)}),
        ("Passkeys", {'fields': ('passkeys_enabled', 'passkeys_subdomains', 'passkey_rp_name',)}),
    )

    def response_add(self, request: HttpRequest, obj: Domain, post_url_continue: Optional[str] = None) -> \
            HttpResponse:
        opts = self.opts
        preserved_filters = self.get_preserved_filters(request)
        preserved_qsl = self._get_preserved_qsl(request, preserved_filters)  # type: ignore[attr-defined]

        msg_dict = {
            'name': force_str(opts.verbose_name),
            'obj': format_html('<a href="{}">{}</a>', urllib.parse.quote(request.path), obj),
        }
        obj_url = reverse(
            'admin:%s_%s_change' % (self.opts.app_label, self.opts.model_name),
            args=(urllib.parse.quote(str(obj.pk)),),
            current_app=self.admin_site.name,
        )

        for key in request.POST.keys():
            if key.startswith("_genkey-"):
                if hasattr(obj, key[len("_genkey-"):]):
                    setattr(obj, key[len("_genkey-"):], generate_rsa_key(2048).private_key)
                    obj.save()
                    msg = format_html(
                        cast(str, _('The {name} "{obj}" was changed successfully. You may edit it again below.')),
                        **msg_dict
                    )
                    self.message_user(request, msg, messages.SUCCESS)
                    if post_url_continue is None:
                        post_url_continue = obj_url
                    post_url_continue = add_preserved_filters(
                        {'preserved_filters': preserved_filters, 'preserved_qsl': preserved_qsl, 'opts': opts},
                        post_url_continue
                    )
                    return HttpResponseRedirect(post_url_continue)
        return super().response_add(request, obj, post_url_continue)

    def response_change(self, request: HttpRequest, obj: Domain) -> HttpResponse:
        opts = self.model._meta
        preserved_filters = self.get_preserved_filters(request)
        preserved_qsl = self._get_preserved_qsl(request, preserved_filters)  # type: ignore[attr-defined]

        msg_dict = {
            'name': force_str(opts.verbose_name),
            'obj': format_html('<a href="{}">{}</a>', urllib.parse.quote(request.path), obj),
        }
        for key in request.POST.keys():
            if key.startswith("_genkey-"):
                if hasattr(obj, key[len("_genkey-"):]):
                    setattr(obj, key[len("_genkey-"):], generate_rsa_key(2048).private_key)
                    obj.save()
                    msg = format_html(
                        cast(str, _('The {name} "{obj}" was changed successfully. You may edit it again below.')),
                        **msg_dict
                    )
                    self.message_user(request, msg, messages.SUCCESS)
                    redirect_url = request.path
                    redirect_url = add_preserved_filters({'preserved_filters': preserved_filters,
                                                          'preserved_qsl': preserved_qsl, 'opts': opts},
                                                         redirect_url)
                    return HttpResponseRedirect(redirect_url)

        return super().response_change(request, obj)


@admin.register(MailingList)
class MailingListAdmin(admin.ModelAdmin):
    form = MailingListForm
    search_fields = ('name', 'addresses', 'owner__identifier',)
    list_display = ('name', 'owner', 'addresses',)


@admin.register(EmailAlias)
class EmailAliasAdmin(admin.ModelAdmin):
    form = EmailAliasAdminForm
    search_fields = ('mailprefix', 'domain__name', 'user__identifier', 'forward_to__name')
    list_filter = ('blacklisted', 'domain',)
    ordering = ('domain__name', 'mailprefix')
    autocomplete_fields = ('domain',)
    fields = ('mailprefix', 'domain', 'user', 'forward_to', 'blacklisted', 'get_namespace_members')
    readonly_fields = ('get_namespace_members',)

    def get_user(self, obj: EmailAlias) -> str:
        ret = "[Reserved]"
        if obj.user is not None:
            ret = format_html(
                "<a href=\"{}\">{}</a>",
                reverse('admin:mailauth_mnuser_change', args=[obj.user.uuid]),
                obj.user.identifier,
            )
        elif obj.forward_to is not None:
            ret = format_html(
                "<a href=\"{}\">{}</a>",
                reverse('admin:mailauth_mailinglist_change', args=[obj.forward_to.id]),
                obj.forward_to.name,
            )
        return ret
    get_user.short_description = "Owner / Mailing List"  # type: ignore  # (mypy#708)
    get_user.admin_order_field = 'user_id'  # type: ignore  # (mypy#708)

    def get_mailalias(self, obj: EmailAlias) -> str:
        return "%s@%s" % (obj.mailprefix, obj.domain.name)
    get_mailalias.short_description = "Mail alias"  # type: ignore  # (mypy#708)

    list_display = ('get_mailalias', 'get_user', 'blacklisted',)

    @admin.display(description="Sub-users in this namespace")
    def get_namespace_members(self, obj: Optional[EmailAlias]) -> str:
        if obj is None or obj.pk is None:
            return "-"
        members = list(obj.namespace_members.select_related("delivery_mailbox__domain").order_by("identifier"))
        if not members:
            return "-"
        html = format_html_join(
            mark_safe("<br>"),
            "<a href=\"{}\">{}</a> ({})",
            ((reverse("admin:mailauth_mnuser_change", args=[u.pk]), u.identifier,
              u.delivery_mailbox.address if u.delivery_mailbox else "no address") for u in members),
        )
        if obj.is_reserved:
            html = format_html(
                "{}<p><strong>Assigning a user to this reserved alias makes that user the owner of these "
                "sub-users,</strong> including access to the owner's mailbox: their mail credentials "
                "open the owner's mailbox.</p>", html)
        return html

    def get_search_results(self, request: HttpRequest, queryset: models.QuerySet[EmailAlias],
                           search_term: str) -> Tuple[models.QuerySet[EmailAlias], bool]:
        queryset, may_have_duplicates = super().get_search_results(request, queryset, search_term)
        if request.GET.get("model_name") == "mnuser" and request.GET.get("field_name") == "namespace_alias":
            # namespaces are base aliases of main users or reserved aliases
            queryset = (
                queryset.exclude(mailprefix__contains=namespaces.DASHEXT_SEPARATOR)
                .exclude(mailprefix__contains=namespaces.PLUSEXT_SEPARATOR)
                .filter(forward_to__isnull=True)
                .filter(models.Q(user__isnull=True) | models.Q(user__namespace_alias__isnull=True))
            )
        return queryset, may_have_duplicates

    def save_model(self, request: HttpRequest, obj: EmailAlias, form: forms.ModelForm, change: bool) -> None:
        was_reserved = False
        if change:
            old = EmailAlias.objects.filter(pk=obj.pk).first()
            was_reserved = old is not None and old.is_reserved
        super().save_model(request, obj, form, change)
        if was_reserved and obj.user is not None:
            members = sorted(obj.namespace_members.values_list("identifier", flat=True))
            if members:
                self.message_user(
                    request,
                    "%s now owns the sub-users of %s: %s." % (obj.user.identifier, obj.address, ", ".join(members)),
                    messages.WARNING,
                )

    def get_deleted_objects(self, objs: Any, request: HttpRequest) -> Any:
        deleted_objects, model_count, perms_needed, protected = super().get_deleted_objects(objs, request)
        # owner aliases are deleted with their base alias by a signal handler, so the collector doesn't see them
        owner_aliases = []  # type: List[EmailAlias]
        selected = set(o.pk for o in objs)
        for obj in objs:
            if obj.user_id is not None and namespaces.is_base_prefix(obj.mailprefix):
                owner_aliases += [
                    a for a in namespaces.owner_aliases(obj).select_related("domain")
                    if a.pk not in selected
                ]
        for alias in owner_aliases:
            deleted_objects.append(format_html("Owner alias in the deleted namespace: {}", alias.address))
        if owner_aliases:
            key = str(EmailAlias._meta.verbose_name_plural)
            model_count[key] = model_count.get(key, 0) + len(owner_aliases)
        return deleted_objects, model_count, perms_needed, protected


@admin.register(MNApplicationPermission)
class MNApplicationPermissionAdmin(admin.ModelAdmin):
    search_fields = ('name',)


@admin.register(MNGroup)
class MNGroupAdmin(admin.ModelAdmin):
    search_fields = ('name',)
    fieldsets = (
        (None, {'fields': ('name',)}),
        ("Application permissions", {'fields': ('group_permissions',)}),
    )
    filter_horizontal = ('group_permissions',)


class MNApplicationAdmin(ApplicationAdmin):
    filter_horizontal = ('required_permissions',)


if get_application_model() == MNApplication:
    admin.site.unregister(MNApplication)
    admin.site.register(MNApplication, MNApplicationAdmin)
