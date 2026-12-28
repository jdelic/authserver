from dataclasses import dataclass
from typing import Any, Optional, Sequence, cast
from urllib.parse import parse_qs, urlsplit

from django.contrib import messages
from django.contrib.auth import logout
from django.contrib.auth.forms import AuthenticationForm
from django.contrib.auth.mixins import LoginRequiredMixin
from django.contrib.auth.views import LoginView
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.db.models import QuerySet
from django.http import HttpRequest, HttpResponse, HttpResponseBase
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.cache import add_never_cache_headers
from django.utils.http import url_has_allowed_host_and_scheme
from django.views import View
from oauth2_provider.models import get_application_model
from authserver.selfservice_forms import EmailAliasCreateForm, MailingListSettingsForm, SelfServiceAuthenticationForm, \
    ServiceUserCreateForm, SubUserCreateForm, SubUserEditForm
from mailauth import namespaces
from mailauth.forms import generate_password
from mailauth.models import EmailAlias, EmailAgentAuthToken, MailingList, MNServiceUser, MNUser
from mailauth.utils import AuthenticatedHttpRequest
from passkeys.models import WebAuthnCredential
from passkeys.rp import LOGIN_ALIAS_SESSION_KEY, PasskeysUnavailable, RelyingParty, resolve_rp


SERVICE_USER_SESSION_KEY = "authserver_service_user_login"
SERVICE_USER_USERNAME_SESSION_KEY = "authserver_service_user_username"
DASHBOARD_TAB_ALIASES = "aliases"
DASHBOARD_TAB_MAILING_LISTS = "mailing-lists"
DASHBOARD_TAB_SERVICE_USERS = "service-users"
DASHBOARD_TAB_EMAIL_AGENT_TOKENS = "email-agent-tokens"
DASHBOARD_TAB_SUBUSERS = "logins"
DASHBOARD_TAB_PASSKEYS = "passkeys"
# all tabs, in display order
VALID_DASHBOARD_TABS = [
    DASHBOARD_TAB_ALIASES,
    DASHBOARD_TAB_MAILING_LISTS,
    DASHBOARD_TAB_SUBUSERS,
    DASHBOARD_TAB_SERVICE_USERS,
    DASHBOARD_TAB_EMAIL_AGENT_TOKENS,
    DASHBOARD_TAB_PASSKEYS,
]
# sub-users can't manage aliases, mailing lists or sub-users
SUBUSER_DASHBOARD_TABS = [
    DASHBOARD_TAB_SERVICE_USERS,
    DASHBOARD_TAB_EMAIL_AGENT_TOKENS,
    DASHBOARD_TAB_PASSKEYS,
]


def get_dashboard_url(tab: str = DASHBOARD_TAB_ALIASES) -> str:
    if tab not in VALID_DASHBOARD_TABS:
        tab = DASHBOARD_TAB_ALIASES
    return f"{reverse('selfservice-dashboard')}?tab={tab}"


def get_login_redirect_url(request: HttpRequest, next_url: str) -> str:
    """
    Where to go after a login. ``next_url`` comes from the browser, so it's only used if it stays on this host.
    """
    if cast(MNUser, request.user).is_staff:
        return "/admin/"
    if next_url and url_has_allowed_host_and_scheme(
        next_url, allowed_hosts={request.get_host()}, require_https=request.is_secure()
    ):
        return next_url
    return reverse("selfservice-dashboard")


def mark_session_as_user_login(request: HttpRequest, login_alias: str) -> None:
    """
    :param login_alias: the alias the user logged in with
    """
    request.session.pop(SERVICE_USER_SESSION_KEY, None)
    request.session.pop(SERVICE_USER_USERNAME_SESSION_KEY, None)
    request.session[LOGIN_ALIAS_SESSION_KEY] = login_alias


def find_rp(request: HttpRequest) -> Optional[RelyingParty]:
    try:
        return resolve_rp(request)
    except PasskeysUnavailable:
        return None


class AuthPageContextMixin:
    homepage_template_name = "registration/home.html"
    login_template_name = "registration/login.html"

    def get_next_target(self, request: HttpRequest, fallback: str = "/") -> str:
        if request.method == "POST":
            return request.POST.get("next", "") or fallback
        return request.GET.get("next", "") or fallback

    def get_login_flow_metadata(self, next_target: str) -> Optional[dict[str, str]]:
        parsed = urlsplit(next_target or "/")
        if not parsed.path.startswith("/o2/authorize"):
            return None

        client_id = parse_qs(parsed.query).get("client_id", [None])[0]
        application_name = None
        if client_id:
            application = get_application_model().objects.filter(client_id=client_id).only("name").first()
            if application is not None:
                application_name = application.name

        return {
            "eyebrow": "OpenID Connect",
            "title": "Sign in to continue",
            "description": (
                f"You are signing in to {application_name}."
                if application_name
                else "You are signing in to an OpenID Connect application."
            ),
            "application_name": application_name or "Requested application",
        }

    def build_auth_page_context(
        self,
        request: HttpRequest,
        next_target: Optional[str] = None,
        form: Optional[SelfServiceAuthenticationForm] = None,
    ) -> dict[str, Any]:
        resolved_next = next_target or self.get_next_target(request)
        return {
            "form": form if form is not None else SelfServiceAuthenticationForm(request=request, initial={"next": resolved_next}),
            "next": resolved_next,
            "login_flow": self.get_login_flow_metadata(resolved_next),
            "passkeys_available": find_rp(request) is not None,
        }


class DashboardContextMixin:
    dashboard_template_name = "selfservice/dashboard.html"

    def get_aliases(self, user: MNUser) -> QuerySet[EmailAlias]:
        return EmailAlias.objects.filter(user=user).select_related("domain").order_by("domain__name", "mailprefix")

    def get_mailing_lists(self, user: MNUser) -> QuerySet[EmailAlias]:
        return (
            EmailAlias.objects.filter(forward_to__owner=user)
            .select_related("domain", "forward_to")
            .order_by("domain__name", "mailprefix")
        )

    def get_service_users(self, user: MNUser) -> QuerySet[MNServiceUser]:
        return MNServiceUser.objects.filter(user=user).order_by("username")

    def get_email_agent_tokens(self, user: MNUser) -> QuerySet[EmailAgentAuthToken]:
        return EmailAgentAuthToken.objects.filter(creator=user).order_by("-created_at")

    def get_namespaces(self, user: MNUser) -> list[dict[str, Any]]:
        """
        The user's namespaces (base aliases) with their sub-users, for the "Logins" tab.
        """
        subusers_by_namespace: dict[int, list[MNUser]] = {}
        subusers = (
            MNUser.objects.filter(namespace_alias__user=user)
            .select_related("delivery_mailbox__domain", "namespace_alias__user")
            .prefetch_related("app_permissions", "app_groups__group_permissions", "passkeys")
            .order_by("identifier")
        )
        for subuser in subusers:
            subusers_by_namespace.setdefault(subuser.namespace_alias_id, []).append(subuser)  # type: ignore[arg-type]
        return [
            {"alias": base, "subusers": subusers_by_namespace.get(base.pk, [])}
            for base in namespaces.owner_base_aliases(user)
        ]

    def get_passkey_context(self, user: MNUser, rp: Optional[RelyingParty]) -> dict[str, Any]:
        """
        The user's passkeys for all domains, the current one first.
        """
        rp_id = rp.rp_id if rp is not None else None
        by_domain: dict[str, list[WebAuthnCredential]] = {rp_id: []} if rp_id is not None else {}
        for passkey in WebAuthnCredential.objects.filter(user=user).order_by("rp_id", "created_at"):
            by_domain.setdefault(passkey.rp_id, []).append(passkey)
        current = by_domain.get(rp_id, []) if rp_id is not None else []
        return {
            "passkeys_available": rp is not None,
            "passkey_rp_id": rp_id,
            "passkey_domains": [{"rp_id": name, "passkeys": passkeys} for name, passkeys in by_domain.items()],
            "passkey_limit": user.max_passkeys_per_domain,
            "passkey_limit_reached": len(current) >= user.max_passkeys_per_domain,
            "passkey_suggest_second": len(current) == 1 and not current[0].backup_state,
        }

    def get_dashboard_context(
        self,
        request: HttpRequest,
        alias_form: Optional[EmailAliasCreateForm] = None,
        service_user_form: Optional[ServiceUserCreateForm] = None,
        active_tab: Optional[str] = None,
        subuser_form: Optional[SubUserCreateForm] = None,
    ) -> dict[str, Any]:
        user = cast(MNUser, request.user)
        passkey_context = self.get_passkey_context(user, find_rp(request))
        tabs = SUBUSER_DASHBOARD_TABS if user.is_subuser else VALID_DASHBOARD_TABS
        if not passkey_context["passkey_domains"]:
            tabs = [tab for tab in tabs if tab != DASHBOARD_TAB_PASSKEYS]
        active_tab = active_tab or request.GET.get("tab")
        context = {
            "service_user_form": (
                service_user_form if service_user_form is not None else ServiceUserCreateForm(user)
            ),
            "active_tab": active_tab if active_tab in tabs else tabs[0],
            "available_tabs": tabs,
            "email_agent_tokens": self.get_email_agent_tokens(user),
            "service_users": self.get_service_users(user),
            "is_subuser": user.is_subuser,
            **passkey_context,
        }  # type: dict[str, Any]
        if user.is_subuser:
            context["namespace_alias"] = user.namespace_alias
            context["namespace_owner"] = user.namespace_owner
        else:
            context.update({
                "alias_form": alias_form if alias_form is not None else EmailAliasCreateForm(user),
                "subuser_form": subuser_form if subuser_form is not None else SubUserCreateForm(user),
                "aliases": self.get_aliases(user),
                "mailing_lists": self.get_mailing_lists(user),
                "namespaces": self.get_namespaces(user),
            })
        return context

    def render_dashboard(
        self,
        request: HttpRequest,
        alias_form: Optional[EmailAliasCreateForm] = None,
        service_user_form: Optional[ServiceUserCreateForm] = None,
        active_tab: Optional[str] = None,
        status: int = 200,
        subuser_form: Optional[SubUserCreateForm] = None,
    ) -> HttpResponse:
        return render(
            request,
            self.dashboard_template_name,
            self.get_dashboard_context(
                request,
                alias_form=alias_form,
                service_user_form=service_user_form,
                active_tab=active_tab,
                subuser_form=subuser_form,
            ),
            status=status,
        )


class SelfServiceAccessMixin(LoginRequiredMixin):
    login_url = "authserver-login"
    # Views have to opt in to be usable by sub-users, who can't manage aliases, mailing lists or sub-users.
    subuser_allowed = False

    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponseBase:
        if request.session.get(SERVICE_USER_SESSION_KEY):
            messages.error(
                request,
                "Service user credentials cannot access the self-service portal.",
            )
            logout(request)
            return redirect("/")

        if request.user.is_authenticated and request.user.is_staff:
            return redirect("/admin/")

        if request.user.is_authenticated and cast(MNUser, request.user).is_subuser and not self.subuser_allowed:
            raise PermissionDenied("This login can't manage aliases, mailing lists or logins.")

        return super().dispatch(request, *args, **kwargs)


class HomeView(AuthPageContextMixin, DashboardContextMixin, View):
    def get(self, request: HttpRequest) -> HttpResponse:
        if not request.user.is_authenticated:
            return render(request, self.homepage_template_name, self.build_auth_page_context(request, next_target="/"))

        if request.session.get(SERVICE_USER_SESSION_KEY):
            messages.error(request, "Service user credentials cannot access the self-service portal.")
            logout(request)
            return redirect("/")

        if request.user.is_staff:
            return redirect("/admin/")

        return self.render_dashboard(request)


class DashboardView(SelfServiceAccessMixin, DashboardContextMixin, View):
    subuser_allowed = True

    def get(self, request: HttpRequest) -> HttpResponse:
        return self.render_dashboard(request)


class SelfServiceLoginView(AuthPageContextMixin, LoginView):
    authentication_form = SelfServiceAuthenticationForm
    template_name = AuthPageContextMixin.login_template_name
    redirect_authenticated_user = True

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        context = super().get_context_data(**kwargs)
        context.update(
            self.build_auth_page_context(
                self.request,
                next_target=self.get_redirect_url() or "/",
                form=context.get("form"),
            )
        )
        return context

    def get_success_url(self) -> str:
        return get_login_redirect_url(self.request, self.get_redirect_url())

    def form_valid(self, form: AuthenticationForm) -> HttpResponse:
        form = cast(SelfServiceAuthenticationForm, form)
        response = super().form_valid(form)
        if form.service_user is not None:
            self.request.session[SERVICE_USER_SESSION_KEY] = True
            self.request.session[SERVICE_USER_USERNAME_SESSION_KEY] = form.service_user.username
        else:
            mark_session_as_user_login(self.request, form.cleaned_data["username"].lower())
        return response


class SelfServiceLogoutView(View):
    def post(self, request: HttpRequest) -> HttpResponse:
        logout(request)
        messages.success(request, "You have been logged out.")
        return redirect("/")


class EmailAliasCreateView(SelfServiceAccessMixin, DashboardContextMixin, View):
    def post(self, request: AuthenticatedHttpRequest) -> HttpResponse:
        form = EmailAliasCreateForm(request.user, request.POST)
        if form.is_valid():
            alias = form.save()
            messages.success(request, f"Created alias {alias.mailprefix}@{alias.domain.name}.")
            return redirect(get_dashboard_url(DASHBOARD_TAB_ALIASES))
        return self.render_dashboard(request, alias_form=form, active_tab=DASHBOARD_TAB_ALIASES, status=400)


@dataclass
class NamespaceDeletion:
    alias: EmailAlias
    subusers: list[MNUser]
    owner_aliases: list[EmailAlias]

    @property
    def confirmation_keys(self) -> list[str]:
        """
        Identifies everything that is deleted along with the alias. The confirmation page sends these back, so
        nothing is deleted that the user hasn't seen.
        """
        keys = [f"alias:{owner_alias.pk}" for owner_alias in self.owner_aliases]
        for subuser in self.subusers:
            keys.append(f"login:{subuser.pk}")
            keys += [f"service-user:{service_user.pk}" for service_user in subuser.mnserviceuser_set.all()]
        return keys


class EmailAliasActionMixin(SelfServiceAccessMixin):
    def get_owned_alias(self, alias_id: int, request: AuthenticatedHttpRequest, lock: bool = False) -> EmailAlias:
        aliases = EmailAlias.objects.select_related("domain")
        if lock:
            aliases = aliases.select_for_update(of=("self",))
        return get_object_or_404(aliases, pk=alias_id, user=request.user)

    def get_namespace_dependents(self, alias: EmailAlias) -> tuple[list[MNUser], list[EmailAlias]]:
        """
        What deleting a base alias deletes along with it: the sub-users and the owner aliases in its namespace.
        """
        if not namespaces.is_base_prefix(alias.mailprefix):
            return [], []
        subusers = list(
            alias.namespace_members.select_related("delivery_mailbox__domain")
            .prefetch_related("mnserviceuser_set").order_by("identifier")
        )
        owner_aliases = list(
            namespaces.owner_aliases(alias).select_related("domain").order_by("mailprefix")
        )
        return subusers, owner_aliases

    def is_confirmed(self, request: AuthenticatedHttpRequest, deletions: list[NamespaceDeletion]) -> bool:
        needed = {key for deletion in deletions for key in deletion.confirmation_keys}
        return needed <= set(request.POST.getlist("confirmed"))


class EmailAliasBlockToggleView(EmailAliasActionMixin, View):
    blacklisted = True

    def post(self, request: AuthenticatedHttpRequest, alias_id: int) -> HttpResponse:
        alias = self.get_owned_alias(alias_id, request)
        alias.blacklisted = self.blacklisted
        alias.save(update_fields=["blacklisted"])
        action = "Blocked" if self.blacklisted else "Unblocked"
        messages.success(request, f"{action} {alias.mailprefix}@{alias.domain.name}.")
        return redirect(get_dashboard_url(DASHBOARD_TAB_ALIASES))


class EmailAliasDeleteView(EmailAliasActionMixin, View):
    template_name = "selfservice/alias_delete_confirm.html"

    @transaction.atomic
    def post(self, request: AuthenticatedHttpRequest, alias_id: int) -> HttpResponse:
        # the lock keeps new sub-users out of the namespace until the alias is deleted
        alias = self.get_owned_alias(alias_id, request, lock=True)
        if request.user.delivery_mailbox_id == alias.id:
            messages.error(request, "You cannot delete your primary delivery alias.")
            return redirect(get_dashboard_url(DASHBOARD_TAB_ALIASES))
        alias_address = f"{alias.mailprefix}@{alias.domain.name}"

        deletion = NamespaceDeletion(alias, *self.get_namespace_dependents(alias))
        if not self.is_confirmed(request, [deletion]):
            return render(request, self.template_name, {
                "title": f"Delete {alias_address}?",
                "changed": "confirmed" in request.POST,
                "namespaces": [deletion],
                "other_aliases": [],
                "form_action": request.path,
            })

        alias.delete()
        messages.success(request, f"Deleted alias {alias_address}.")
        return redirect(get_dashboard_url(DASHBOARD_TAB_ALIASES))


class EmailAliasBulkActionView(EmailAliasActionMixin, View):
    @transaction.atomic
    def post(self, request: AuthenticatedHttpRequest) -> HttpResponse:
        action = request.POST.get("action", "")
        alias_ids: list[int] = []
        for value in request.POST.getlist("alias_ids"):
            try:
                alias_id = int(value)
            except (TypeError, ValueError):
                continue
            if alias_id not in alias_ids:
                alias_ids.append(alias_id)

        if action not in {"block", "unblock", "delete"}:
            messages.error(request, "Unknown bulk action.")
            return redirect(get_dashboard_url(DASHBOARD_TAB_ALIASES))

        if not alias_ids:
            messages.error(request, "Select at least one alias first.")
            return redirect(get_dashboard_url(DASHBOARD_TAB_ALIASES))

        aliases = list(
            EmailAlias.objects.select_related("domain")
            .select_for_update(of=("self",))
            .filter(user=request.user, pk__in=alias_ids)
            .order_by("domain__name", "mailprefix")
        )
        if not aliases:
            messages.error(request, "None of the selected aliases are available.")
            return redirect(get_dashboard_url(DASHBOARD_TAB_ALIASES))

        if action == "block":
            EmailAlias.objects.filter(pk__in=[alias.id for alias in aliases]).update(blacklisted=True)
            messages.success(request, f"Blocked {len(aliases)} alias{'es' if len(aliases) != 1 else ''}.")
            return redirect(get_dashboard_url(DASHBOARD_TAB_ALIASES))

        if action == "unblock":
            EmailAlias.objects.filter(pk__in=[alias.id for alias in aliases]).update(blacklisted=False)
            messages.success(request, f"Unblocked {len(aliases)} alias{'es' if len(aliases) != 1 else ''}.")
            return redirect(get_dashboard_url(DASHBOARD_TAB_ALIASES))

        delivery_mailbox_id = cast(MNUser, request.user).delivery_mailbox_id
        skipped_primary = len([alias for alias in aliases if alias.id == delivery_mailbox_id])
        aliases = [alias for alias in aliases if alias.id != delivery_mailbox_id]

        # base aliases whose namespace holds sub-users or owner aliases are deleted together with them, after the
        # user confirmed the complete list
        namespace_deletions: list[NamespaceDeletion] = []
        cascaded_alias_ids: set[int] = set()
        for alias in aliases:
            subusers, owner_aliases = self.get_namespace_dependents(alias)
            if subusers or owner_aliases:
                namespace_deletions.append(NamespaceDeletion(alias, subusers, owner_aliases))
                cascaded_alias_ids.update(owner_alias.id for owner_alias in owner_aliases)
        namespace_alias_ids = {entry.alias.id for entry in namespace_deletions}
        other_aliases = [alias for alias in aliases
                         if alias.id not in namespace_alias_ids and alias.id not in cascaded_alias_ids]

        if not self.is_confirmed(request, namespace_deletions):
            return render(request, EmailAliasDeleteView.template_name, {
                "title": f"Delete {len(aliases)} alias{'es' if len(aliases) != 1 else ''}?",
                "changed": "confirmed" in request.POST,
                "namespaces": namespace_deletions,
                "other_aliases": other_aliases,
                "form_action": request.path,
                "bulk_alias_ids": [alias.id for alias in aliases],
            })

        selected_ids = {alias.id for alias in aliases}
        cascaded_logins = sum(len(entry.subusers) for entry in namespace_deletions)
        cascaded_aliases = len(cascaded_alias_ids - selected_ids)
        for entry in namespace_deletions:
            entry.alias.delete()
        for alias in other_aliases:
            alias.delete()

        if aliases:
            messages.success(request, f"Deleted {len(aliases)} alias{'es' if len(aliases) != 1 else ''}.")
        if cascaded_logins or cascaded_aliases:
            parts = []
            if cascaded_logins:
                parts.append(f"{cascaded_logins} login{'s' if cascaded_logins != 1 else ''}")
            if cascaded_aliases:
                parts.append(f"{cascaded_aliases} alias{'es' if cascaded_aliases != 1 else ''}")
            messages.success(request, f"Also deleted {' and '.join(parts)} in their namespaces.")
        if skipped_primary:
            messages.warning(
                request,
                f"Skipped {skipped_primary} primary delivery alias{'es' if skipped_primary != 1 else ''}.",
            )
        return redirect(get_dashboard_url(DASHBOARD_TAB_ALIASES))


class ConfirmationMixin:
    """
    For views that ask before they do something that can't be undone. The page's button sends a POST request to the
    same URL.
    """
    def render_confirmation(self, request: HttpRequest, title: str, description: str, button: str, tab: str,
                            items: Sequence[str] = ()) -> HttpResponse:
        """
        :param tab: the dashboard tab to return to
        :param items: what will be lost. The page sends these back as ``confirmed``.
        """
        return render(request, "selfservice/confirm.html", {
            "title": title,
            "description": description,
            "button": button,
            "cancel_url": get_dashboard_url(tab),
            "items": items,
            "changed": "confirmed" in request.POST,
        })


class MailingListBaseView(SelfServiceAccessMixin, View):
    template_name = "selfservice/mailing_list_form.html"

    def get_owned_user_alias(self, request: AuthenticatedHttpRequest, alias_id: int) -> EmailAlias:
        return get_object_or_404(
            EmailAlias.objects.select_related("domain", "forward_to"),
            pk=alias_id,
            user=request.user,
        )

    def get_owned_mailing_list_alias(self, request: AuthenticatedHttpRequest, alias_id: int) -> EmailAlias:
        return get_object_or_404(
            EmailAlias.objects.select_related("domain", "forward_to"),
            pk=alias_id,
            forward_to__owner=request.user,
        )

    def render_form(
        self,
        request: AuthenticatedHttpRequest,
        alias: EmailAlias,
        form: MailingListSettingsForm,
        page_title: str,
        status: int = 200,
    ) -> HttpResponse:
        return render(
            request,
            self.template_name,
            {
                "alias": alias,
                "form": form,
                "page_title": page_title,
            },
            status=status,
        )


class EmailAliasConvertToMailingListView(MailingListBaseView):
    def get(self, request: AuthenticatedHttpRequest, alias_id: int) -> HttpResponse:
        alias = self.get_owned_user_alias(request, alias_id)
        if request.user.delivery_mailbox_id == alias.id:
            messages.error(request, "You cannot convert your primary delivery alias into a mailing list.")
            return redirect(get_dashboard_url(DASHBOARD_TAB_ALIASES))

        form = MailingListSettingsForm(initial={
            "name": f"{alias.mailprefix}@{alias.domain.name}",
        })
        return self.render_form(request, alias, form, "Convert Alias To Mailing List")

    def post(self, request: AuthenticatedHttpRequest, alias_id: int) -> HttpResponse:
        alias = self.get_owned_user_alias(request, alias_id)
        if request.user.delivery_mailbox_id == alias.id:
            messages.error(request, "You cannot convert your primary delivery alias into a mailing list.")
            return redirect(get_dashboard_url(DASHBOARD_TAB_ALIASES))

        form = MailingListSettingsForm(request.POST)
        if not form.is_valid():
            return self.render_form(request, alias, form, "Convert Alias To Mailing List", status=400)

        mailing_list = MailingList(
            name=form.cleaned_data["name"],
            owner=request.user,
            addresses=form.cleaned_data["addresses"],
            new_mailfrom=form.cleaned_data["new_mailfrom"],
        )
        try:
            with transaction.atomic():
                mailing_list.full_clean()
                mailing_list.save()

                alias.user = None
                alias.forward_to = mailing_list
                alias.full_clean()
                alias.save(update_fields=["user", "forward_to"])
        except ValidationError as exc:
            # model errors may name fields this form doesn't have
            form.add_error(None, ValidationError(exc.messages))
            return self.render_form(request, alias, form, "Convert Alias To Mailing List", status=400)

        messages.success(request, f"Converted {alias.mailprefix}@{alias.domain.name} into a mailing list.")
        return redirect(get_dashboard_url(DASHBOARD_TAB_MAILING_LISTS))


class MailingListEditView(MailingListBaseView):
    def get(self, request: AuthenticatedHttpRequest, alias_id: int) -> HttpResponse:
        alias = self.get_owned_mailing_list_alias(request, alias_id)
        form = MailingListSettingsForm.from_mailing_list(cast(MailingList, alias.forward_to))
        return self.render_form(request, alias, form, "Edit Mailing List")

    def post(self, request: AuthenticatedHttpRequest, alias_id: int) -> HttpResponse:
        alias = self.get_owned_mailing_list_alias(request, alias_id)
        form = MailingListSettingsForm(request.POST)
        if not form.is_valid():
            return self.render_form(request, alias, form, "Edit Mailing List", status=400)

        mailing_list = cast(MailingList, alias.forward_to)
        mailing_list.name = form.cleaned_data["name"]
        mailing_list.addresses = form.cleaned_data["addresses"]
        mailing_list.new_mailfrom = form.cleaned_data["new_mailfrom"]
        mailing_list.owner = request.user
        try:
            mailing_list.full_clean()
            mailing_list.save()
        except ValidationError as exc:
            form.add_error(None, exc)
            return self.render_form(request, alias, form, "Edit Mailing List", status=400)

        messages.success(request, f"Updated mailing list {alias.mailprefix}@{alias.domain.name}.")
        return redirect(get_dashboard_url(DASHBOARD_TAB_MAILING_LISTS))


class MailingListRemovalView(ConfirmationMixin, MailingListBaseView):
    def get_unconfirmed_recipients(self, request: AuthenticatedHttpRequest, alias: EmailAlias) -> list[str]:
        """
        The recipients that are lost with this alias, if the user hasn't confirmed all of them. The mailing list only
        goes away with its last alias.
        """
        # the lock keeps the recipients from changing until the list is deleted
        mailing_list = get_object_or_404(MailingList.objects.select_for_update(), pk=alias.forward_to_id)
        if mailing_list.emailalias_set.exclude(pk=alias.pk).exists():
            return []
        if set(mailing_list.addresses) <= set(request.POST.getlist("confirmed")):
            return []
        return mailing_list.addresses


class MailingListConvertToAliasView(MailingListRemovalView):
    @transaction.atomic
    def post(self, request: AuthenticatedHttpRequest, alias_id: int) -> HttpResponse:
        alias = self.get_owned_mailing_list_alias(request, alias_id)
        recipients = self.get_unconfirmed_recipients(request, alias)
        if recipients:
            address = f"{alias.mailprefix}@{alias.domain.name}"
            return self.render_confirmation(
                request, f"Convert {address} to a user alias?",
                f"Mail to {address} will be delivered to you instead. This deletes the mailing list and its "
                "recipients:",
                "Convert to user alias", DASHBOARD_TAB_MAILING_LISTS, recipients,
            )

        mailing_list = cast(MailingList, alias.forward_to)
        alias.user = request.user
        alias.forward_to = None
        try:
            alias.full_clean()
            alias.save(update_fields=["user", "forward_to"])
        except ValidationError as exc:
            messages.error(request, "; ".join(exc.messages))
            return redirect(get_dashboard_url(DASHBOARD_TAB_MAILING_LISTS))

        if mailing_list.emailalias_set.exists():
            pass
        else:
            mailing_list.delete()

        messages.success(request, f"Converted {alias.mailprefix}@{alias.domain.name} back to a user alias.")
        return redirect(get_dashboard_url(DASHBOARD_TAB_ALIASES))


class MailingListDeleteView(MailingListRemovalView):
    @transaction.atomic
    def post(self, request: AuthenticatedHttpRequest, alias_id: int) -> HttpResponse:
        alias = self.get_owned_mailing_list_alias(request, alias_id)
        alias_address = f"{alias.mailprefix}@{alias.domain.name}"
        recipients = self.get_unconfirmed_recipients(request, alias)
        if recipients:
            return self.render_confirmation(
                request, f"Delete mailing list {alias_address}?",
                f"Mail to {alias_address} will no longer be accepted. This also deletes the recipients:",
                "Delete mailing list", DASHBOARD_TAB_MAILING_LISTS, recipients,
            )

        mailing_list = cast(MailingList, alias.forward_to)
        alias.delete()
        if mailing_list.emailalias_set.exists():
            pass
        else:
            mailing_list.delete()
        messages.success(request, f"Deleted mailing list alias {alias_address}.")
        return redirect(get_dashboard_url(DASHBOARD_TAB_MAILING_LISTS))


class ServiceUserCreateView(SelfServiceAccessMixin, DashboardContextMixin, View):
    subuser_allowed = True

    def post(self, request: AuthenticatedHttpRequest) -> HttpResponse:
        form = ServiceUserCreateForm(request.user, request.POST)
        if form.is_valid():
            service_user = form.save()
            password = form.cleaned_data["password"]
            messages.success(
                request,
                f"Created service user {service_user.username}. Password: {password}",
            )
            return redirect(get_dashboard_url(DASHBOARD_TAB_SERVICE_USERS))
        return self.render_dashboard(
            request,
            service_user_form=form,
            active_tab=DASHBOARD_TAB_SERVICE_USERS,
            status=400,
        )


class ServiceUserDeleteView(ConfirmationMixin, SelfServiceAccessMixin, View):
    subuser_allowed = True

    def get_service_user(self, request: AuthenticatedHttpRequest, service_user_id: int) -> MNServiceUser:
        return get_object_or_404(MNServiceUser, pk=service_user_id, user=request.user)

    def get(self, request: AuthenticatedHttpRequest, service_user_id: int) -> HttpResponse:
        service_user = self.get_service_user(request, service_user_id)
        description = f" ({service_user.description})" if service_user.description else ""
        return self.render_confirmation(
            request, "Delete service user?",
            f"Devices and apps that use {service_user.username}{description} won't be able to sign in anymore.",
            "Delete service user", DASHBOARD_TAB_SERVICE_USERS,
        )

    def post(self, request: AuthenticatedHttpRequest, service_user_id: int) -> HttpResponse:
        service_user = self.get_service_user(request, service_user_id)
        username = service_user.username
        service_user.delete()
        messages.success(request, f"Deleted service user {username}.")
        return redirect(get_dashboard_url(DASHBOARD_TAB_SERVICE_USERS))


class EmailAgentAuthTokenCreateView(SelfServiceAccessMixin, View):
    subuser_allowed = True

    def post(self, request: AuthenticatedHttpRequest) -> HttpResponse:
        token, _raw_token = EmailAgentAuthToken.objects.issue_token(request.user)
        messages.success(
            request,
            f"Created email agent auth token {token.token_hint}. It is now listed below for copy and paste until it is burned.",
        )
        return redirect(get_dashboard_url(DASHBOARD_TAB_EMAIL_AGENT_TOKENS))


class EmailAgentAuthTokenCleanupView(SelfServiceAccessMixin, View):
    subuser_allowed = True

    def post(self, request: AuthenticatedHttpRequest) -> HttpResponse:
        deleted_count, _ = EmailAgentAuthToken.objects.filter(creator=request.user, burned=True).delete()
        if deleted_count:
            messages.success(
                request,
                f"Deleted {deleted_count} burned email agent auth token{'s' if deleted_count != 1 else ''}.",
            )
        else:
            messages.info(request, "No burned email agent auth tokens needed cleanup.")
        return redirect(get_dashboard_url(DASHBOARD_TAB_EMAIL_AGENT_TOKENS))


class EmailAgentAuthTokenBurnView(SelfServiceAccessMixin, View):
    subuser_allowed = True

    def post(self, request: AuthenticatedHttpRequest, token_id: int) -> HttpResponse:
        token = get_object_or_404(EmailAgentAuthToken, pk=token_id, creator=request.user)
        if token.burn():
            messages.success(request, f"Burned email agent auth token {token.token_hint}.")
        else:
            messages.info(request, f"Email agent auth token {token.token_hint} was already burned.")
        return redirect(get_dashboard_url(DASHBOARD_TAB_EMAIL_AGENT_TOKENS))


class SubUserMixin(SelfServiceAccessMixin):
    def get_subuser(self, request: AuthenticatedHttpRequest, user_id: Any) -> MNUser:
        return get_object_or_404(
            MNUser.objects.select_related("delivery_mailbox__domain", "namespace_alias__domain"),
            pk=user_id,
            namespace_alias__user=request.user,
        )

    def render_password(self, request: AuthenticatedHttpRequest, subuser: MNUser, password: str,
                        created: bool) -> HttpResponse:
        response = render(request, "selfservice/subuser_password.html", {
            "subuser": subuser,
            "password": password,
            "created": created,
        })
        add_never_cache_headers(response)
        return response


class SubUserCreateView(SubUserMixin, DashboardContextMixin, View):
    def post(self, request: AuthenticatedHttpRequest) -> HttpResponse:
        form = SubUserCreateForm(cast(MNUser, request.user), request.POST)
        if form.is_valid():
            try:
                subuser, password = form.save()
            except ValidationError as exc:
                form.add_error(None, ValidationError(exc.messages))
            else:
                return self.render_password(request, subuser, password, created=True)
        return self.render_dashboard(request, subuser_form=form, active_tab=DASHBOARD_TAB_SUBUSERS, status=400)


class SubUserEditView(SubUserMixin, View):
    template_name = "selfservice/subuser_form.html"

    def render_form(self, request: AuthenticatedHttpRequest, subuser: MNUser, form: SubUserEditForm,
                    status: int = 200) -> HttpResponse:
        return render(request, self.template_name, {"subuser": subuser, "form": form}, status=status)

    def get(self, request: AuthenticatedHttpRequest, user_id: Any) -> HttpResponse:
        subuser = self.get_subuser(request, user_id)
        return self.render_form(request, subuser, SubUserEditForm(cast(MNUser, request.user), instance=subuser))

    def post(self, request: AuthenticatedHttpRequest, user_id: Any) -> HttpResponse:
        subuser = self.get_subuser(request, user_id)
        form = SubUserEditForm(cast(MNUser, request.user), request.POST, instance=subuser)
        if not form.is_valid():
            return self.render_form(request, subuser, form, status=400)
        form.save()
        messages.success(request, f"Updated login {subuser.identifier}.")
        return redirect(get_dashboard_url(DASHBOARD_TAB_SUBUSERS))


class SubUserPasswordResetView(ConfirmationMixin, SubUserMixin, View):
    def get(self, request: AuthenticatedHttpRequest, user_id: Any) -> HttpResponse:
        subuser = self.get_subuser(request, user_id)
        return self.render_confirmation(
            request, "Create a new password?",
            f"The current password of {subuser.identifier} stops working immediately. You'll see the new one on the "
            "next page.",
            "Create new password", DASHBOARD_TAB_SUBUSERS,
        )

    def post(self, request: AuthenticatedHttpRequest, user_id: Any) -> HttpResponse:
        subuser = self.get_subuser(request, user_id)
        password = generate_password(24)
        subuser.set_password(password)
        subuser.save(update_fields=["password"])
        return self.render_password(request, subuser, password, created=False)


class SubUserActiveToggleView(SubUserMixin, View):
    is_active = True

    def post(self, request: AuthenticatedHttpRequest, user_id: Any) -> HttpResponse:
        subuser = self.get_subuser(request, user_id)
        subuser.is_active = self.is_active
        subuser.save(update_fields=["is_active"])
        action = "Activated" if self.is_active else "Deactivated"
        messages.success(request, f"{action} login {subuser.identifier}.")
        return redirect(get_dashboard_url(DASHBOARD_TAB_SUBUSERS))


class SubUserDeleteView(SubUserMixin, View):
    template_name = "selfservice/subuser_delete_confirm.html"

    def get(self, request: AuthenticatedHttpRequest, user_id: Any) -> HttpResponse:
        subuser = self.get_subuser(request, user_id)
        return render(request, self.template_name, {
            "subuser": subuser,
            "service_users": MNServiceUser.objects.filter(user=subuser).order_by("username"),
            "email_agent_token_count": EmailAgentAuthToken.objects.filter(creator=subuser).count(),
            "passkey_count": WebAuthnCredential.objects.filter(user=subuser).count(),
        })

    def post(self, request: AuthenticatedHttpRequest, user_id: Any) -> HttpResponse:
        subuser = self.get_subuser(request, user_id)
        identifier = subuser.identifier
        subuser.delete()
        messages.success(request, f"Deleted login {identifier}.")
        return redirect(get_dashboard_url(DASHBOARD_TAB_SUBUSERS))
