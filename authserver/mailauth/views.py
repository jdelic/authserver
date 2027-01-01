import base64
import ipaddress
import json
import logging
from datetime import datetime
from typing import Any, Dict, List, NamedTuple, Optional, Set, cast
from urllib.parse import parse_qs, urlparse, urlsplit
from zoneinfo import ZoneInfo

import binascii
from django.contrib.auth import authenticate
from django.http import HttpResponseBadRequest
from django.http.request import HttpRequest
from django.http.response import HttpResponse, HttpResponseBase, JsonResponse
from django.shortcuts import render
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils.cache import add_never_cache_headers
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators.csrf import csrf_exempt
from oauth2_provider.exceptions import OAuthToolkitError
from oauth2_provider.forms import AllowForm
from oauth2_provider.models import get_application_model
from oauth2_provider.views import ProtectedResourceView
from oauth2_provider import views as oauth2_views
from oauth2_provider.views import oidc as oidc_views
from oauth2_provider.views.base import AuthorizationView
from oauth2_provider.settings import oauth2_settings
from django_ratelimit.decorators import ratelimit
from jwcrypto import jwk
from oauthlib.oauth2.rfc6749.errors import AccessDeniedError, OAuth2Error
from oauthlib.openid.connect.core.exceptions import ConsentRequired

from dockerauth.jwtutils import JWTViewHelperMixin
from mailauth.oauth2_backends import add_iss_parameter
from mailauth.models import MNApplication, UnresolvableUserException, Domain
from mailauth.models import EmailAgentAuthToken, MNApplicationPermission, MNUser
from mailauth.permissions import find_missing_permissions, format_permissions, log_rejection
from mailauth.utils import AuthenticatedHttpRequest, import_rsa_key

_log = logging.getLogger(__name__)
OIDC_ISSUER_REL = "http://openid.net/specs/connect/1.0/issuer"


def is_native_app_redirect_uri(uri: str) -> bool:
    """
    Returns True if ``uri`` hands the authorization response to an application running on the user's
    device rather than to a website: a private-use URI scheme (RFC 8252 section 7.1) or a loopback
    redirect (RFC 8252 section 7.3, e.g. ``http://127.0.0.1:53682/callback``).
    """
    parsed = urlsplit(uri)
    if parsed.scheme.lower() not in ("http", "https"):
        return True

    host = (parsed.hostname or "").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return True

    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class AppHandoffResponse(HttpResponse):
    """
    A rendered page that forwards the browser to a native application's redirect URI. Native apps
    usually answer the redirect with no content (or never navigate the browser at all for private-use
    schemes), which leaves the last rendered page - typically the login form - sitting in the user's
    browser. Rendering this page first means the user ends up on a "login successful" page instead.
    """
    def __init__(self, redirect_to: str, content: str) -> None:
        super().__init__(content)
        self.redirect_to = redirect_to
        # the page contains the authorization code
        add_never_cache_headers(self)
        self["Referrer-Policy"] = "no-referrer"

    @property
    def url(self) -> str:
        return self.redirect_to


class MissingPermissions(Exception):
    def __init__(self, missing_permissions: Set[MNApplicationPermission]) -> None:
        super().__init__(format_permissions(missing_permissions))
        self.missing_permissions = missing_permissions


class ScopeValidationAuthView(AuthorizationView):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)

    def redirect(self, redirect_to: str, application: Optional[MNApplication]) -> HttpResponse:
        """
        All authorization responses, including errors, are sent to the client through this method.
        """
        # RFC 9207 requires `iss` in every one of them. MNOAuthLibCore only sees the ones oauthlib creates.
        redirect_to = add_iss_parameter(redirect_to, self.request)
        # let the base class validate the redirect URI's scheme against the allowed schemes
        response = super().redirect(redirect_to, application)
        target = response.url
        if not is_native_app_redirect_uri(target):
            return response

        parsed = urlsplit(target)
        is_error = "error" in parse_qs(parsed.query) or "error" in parse_qs(parsed.fragment)
        return AppHandoffResponse(
            target,
            render_to_string(
                "oauth2_provider/app_handoff.html",
                context={
                    "redirect_to": target,
                    "application": application,
                    "is_error": is_error,
                },
                request=self.request,
            ),
        )

    def create_authorization_response(self, request: HttpRequest, scopes: str, credentials: Dict[str, Any],
                                      allow: bool) -> Any:
        """
        Overrides ``OAuthLibMixin.create_authorization_response()``. Every authorization code is created here.
        :param allow: ``True`` if the user authorized the application or the consent page was skipped, ``False`` if
            they declined or ``form_valid()`` rejected them. ``True`` however doesn't mean that they have the required
            permissions.
        """
        if allow:
            app = get_application_model().objects.get(client_id=credentials["client_id"])
            missing_permissions = find_missing_permissions(app, cast(MNUser, request.user))
            if missing_permissions:
                raise MissingPermissions(missing_permissions)
        return super().create_authorization_response(request, scopes, credentials, allow)

    def form_valid(self, form: AllowForm) -> HttpResponse:
        """
        use the base class' form logic, but always behave like users didn't authorize the app
        if they doesn't have the permissions to do so.
        """
        app = get_application_model().objects.get(client_id=form.cleaned_data.get('client_id'))
        missing_permissions = find_missing_permissions(app, self.request.user)
        if missing_permissions:
            log_rejection("authorization", app, self.request.user, missing_permissions)
            form.cleaned_data['allow'] = False

        return super().form_valid(form)

    def _send_error(self, error_class: type[OAuth2Error]) -> HttpResponse:
        error = OAuthToolkitError(error=error_class(state=self.oauth2_data["state"]),
                                  redirect_uri=self.oauth2_data["redirect_uri"])
        return self.error_response(error, self.oauth2_data["application"])

    def get(self, request: AuthenticatedHttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        _log.debug("ScopeValidationAuthView.get()")
        # super.get will initialize self.oauth2_data and now we can do additional validation
        resp: Optional[HttpResponse] = None
        missing_permissions: Optional[Set[MNApplicationPermission]] = None
        try:
            resp = super().get(request, *args, **kwargs)
        except MissingPermissions as e:
            missing_permissions = e.missing_permissions

        # An AppHandoffResponse is a redirect to the client rendered as a page, so it has the
        # same semantics as the 302 the base class would otherwise return.
        if resp is not None and (isinstance(resp, AppHandoffResponse) or not 200 <= resp.status_code < 300):
            return resp

        app: MNApplication = self.oauth2_data['application']

        if missing_permissions is None:
            missing_permissions = find_missing_permissions(app, request.user)

        if missing_permissions:
            log_rejection("authorization", app, self.request.user, missing_permissions)

        if "none" in request.GET.get("prompt", "").split():
            # the client doesn't want the user to see a page (OpenID Connect Core 1.0 section 3.1.2.1)
            return self._send_error(AccessDeniedError if missing_permissions else ConsentRequired)

        if missing_permissions or resp is None:
            return render(
                request,
                "oauth2_provider/unauthorized.html",
                context={
                    "required_permissions": list(app.required_permissions.all()),
                    "missing_permissions": missing_permissions,
                    "username": (
                        str(request.user.delivery_mailbox) if request.user.delivery_mailbox
                        else request.user.identifier
                    ),
                }
            )

        # we have all necessary permissions, so we return the original response
        return resp


class FakeUserInfoView(ProtectedResourceView):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)

    def get(self, request: AuthenticatedHttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        _log.debug("LimitedUserInfoView.get()")
        # TODO: validate bearer token like oauth2_provider

        if not hasattr(request, "resource_owner"):
            return HttpResponseBadRequest("Unauthenticated")

        if not request.is_secure():
            return HttpResponseBadRequest('{"error": "This endpoint must be called securely"}',
                                          content_type="application/json")

        try:
            req_domain = Domain.objects.find_parent_domain(request.get_host(), require_jwt_subdomains_set=True)
        except Domain.DoesNotExist:
            return HttpResponseBadRequest('{"error": "Not a valid authorization domain"}',
                                          content_type="application/json")

        user: MNUser = request.resource_owner
        if user.delivery_mailbox is None:
            return HttpResponseBadRequest('{"error": "User has no primary email address"')

        claims = user.get_identity_claims()
        claims.update({
            "user_id": claims["email"],
            "iss": req_domain.name,
        })
        return HttpResponse(
            json.dumps(claims),
            content_type="application/jwt", status=200
        )


_AuthRequest = NamedTuple(
    "_AuthRequest", [
        ("username", str),
        ("password", Optional[str]),
        ("scopes", List[str]),
    ]
)


class InvalidAuthRequest(Exception):
    pass


class UserLoginAPIView(JWTViewHelperMixin, View):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)

    def _parse_basic_auth(self, request: HttpRequest) -> Optional[_AuthRequest]:
        auth_header = request.headers.get("Authorization")
        if not auth_header:
            return None

        try:
            scheme, encoded = auth_header.split(" ", 1)
        except ValueError:
            raise InvalidAuthRequest()

        if scheme.lower() != "basic":
            return None

        try:
            decoded = base64.b64decode(encoded.strip()).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            raise InvalidAuthRequest()

        if ":" not in decoded:
            raise InvalidAuthRequest()

        username, password = decoded.split(":", 1)

        if not username:
            raise InvalidAuthRequest()

        scopes: List[str] = []
        scopes_header = request.headers.get("X-Auth-Scopes")
        if scopes_header:
            scopes = [s.strip() for s in scopes_header.split(",") if s.strip()]

        return _AuthRequest(
            username=username,
            password=password,
            scopes=list(set(scopes)),
        )

    def _parse_request(self, request: HttpRequest) -> _AuthRequest:
        scopes: List[str] = []
        if request.content_type == "application/json":
            data = json.loads(request.body.decode("utf-8"))
            if "username" not in data:
                raise InvalidAuthRequest()
            username = data["username"]
            password = data["password"] if "password" in data else None
            if "scopes" in data and isinstance(data["scopes"], list):
                scopes = data["scopes"]
        else:
            if "username" not in request.POST or "password" not in request.POST:
                raise InvalidAuthRequest()
            username = request.POST["username"]
            password = request.POST["password"]
            scopes = request.POST["scopes"].split(",") if "scopes" in request.POST else []

        return _AuthRequest(
            username=username,
            password=password,
            scopes=list(set(scopes)),
        )

    @method_decorator(csrf_exempt)
    def dispatch(self, *args: Any, **kwargs: Any) -> HttpResponseBase:
        return super().dispatch(*args, **kwargs)

    @method_decorator(ratelimit(key='ip', rate='20/m', method="POST", block=True))
    def post(self, request: HttpRequest) -> HttpResponse:
        if not request.is_secure():
            return HttpResponseBadRequest(
                '{"error": "This endpoint must be called securely"}',
                content_type="application/json",
            )

        try:
            hostname = request.get_host()
            if ":" in hostname:
                # get_host might return a port number under circumstances
                hostname = hostname.split(":")[0]
            req_domain = Domain.objects.find_parent_domain(
                hostname,
                require_jwt_subdomains_set=True,
            )
        except Domain.DoesNotExist:
            return HttpResponseBadRequest(
                '{"error": "Not a valid authorization domain"}',
                content_type="application/json",
            )

        userdesc = self._parse_basic_auth(request)
        if userdesc is None:
            try:
                userdesc = self._parse_request(request)
            except json.JSONDecodeError:
                return HttpResponseBadRequest(
                    '{"error": "Invalid JSON"}',
                    content_type="application/json",
                )
            except InvalidAuthRequest:
                return HttpResponseBadRequest(
                    '{"error": "Missing or invalid parameters"}',
                    content_type="application/json",
                )

        if userdesc is None:
            return HttpResponseBadRequest(
                '{"error": "Unknown authorization error"}',
                content_type="application/json",
            )

        if userdesc.password:
            user = cast(MNUser, authenticate(username=userdesc.username, password=userdesc.password))
            authenticated = True
        else:
            authenticated = False
            try:
                user = MNUser.objects.resolve_user(userdesc.username)
            except UnresolvableUserException:
                user = None

        if user is None:
            return HttpResponse(
                '{"authenticated": false, "authorized": false}',
                content_type="application/json",
                status=401,
            )
        elif user.delivery_mailbox is None:
            return HttpResponse(
                '{"authenticated": false, "authorized": false}',
                content_type="application/json",
                status=401,
            )
        elif userdesc.scopes and not user.has_app_permissions(userdesc.scopes):
            return HttpResponse(
                '{"authenticated": %s, "authorized": false, "requested": "[%s]"}' %
                ("true" if authenticated else "false", user.get_all_app_permission_strings()),
                content_type="application/json",
                status=403,
            )
        else:
            jwtstr = self._create_jwt(
                claim={
                    "sub": userdesc.username,
                    "canonical_username": "%s@%s" % (
                        user.delivery_mailbox.mailprefix,
                        user.delivery_mailbox.domain.name,
                    ),
                    "authenticated": authenticated,
                    "authorized": user.has_app_permissions(userdesc.scopes or set()),
                    "scopes": list(user.get_all_app_permission_strings()),
                    "nbf": int(datetime.timestamp(datetime.now(tz=ZoneInfo("UTC")))) - 5,
                    "exp": int(datetime.timestamp(datetime.now(tz=ZoneInfo("UTC")))) + 3600,
                    "iss": req_domain.name,
                    "aud": "net.maurus.authclient",
                },
                key_pemstr=req_domain.jwtkey,
            )

            return HttpResponse(
                jwtstr,
                content_type="application/jwt",
                status=200,
            )


class EmailAgentAuthTokenValidationAPIView(View):
    def _parse_token(self, request: HttpRequest) -> str:
        if request.content_type == "application/json":
            data = json.loads(request.body.decode("utf-8"))
            token = data.get("token", "")
        else:
            token = request.POST.get("token", "")

        if not isinstance(token, str):
            raise InvalidAuthRequest()
        return token.strip()

    @method_decorator(csrf_exempt)
    def dispatch(self, *args: Any, **kwargs: Any) -> HttpResponseBase:
        return super().dispatch(*args, **kwargs)

    @method_decorator(ratelimit(key='ip', rate='60/m', method="POST", block=True))
    def post(self, request: HttpRequest) -> HttpResponse:
        if not request.is_secure():
            return HttpResponseBadRequest(
                '{"error": "This endpoint must be called securely"}',
                content_type="application/json",
            )

        try:
            raw_token = self._parse_token(request)
        except json.JSONDecodeError:
            return HttpResponseBadRequest(
                '{"error": "Invalid JSON"}',
                content_type="application/json",
            )
        except InvalidAuthRequest:
            return HttpResponseBadRequest(
                '{"error": "Missing or invalid parameters"}',
                content_type="application/json",
            )

        token = EmailAgentAuthToken.objects.validate_and_burn(raw_token)
        if token is None:
            return JsonResponse({"valid": False}, status=401)

        creator = token.creator
        primary_email = None
        if creator.delivery_mailbox is not None:
            primary_email = f"{creator.delivery_mailbox.mailprefix}@{creator.delivery_mailbox.domain.name}"

        return JsonResponse(
            {
                "valid": True,
                "burned": True,
                "creator": {
                    "identifier": creator.identifier,
                    "uuid": str(creator.uuid),
                    "primary_email": primary_email,
                },
                "token_hint": token.token_hint,
                "used_at": token.used_at.isoformat() if token.used_at is not None else None,
            }
        )


class JwksInfoView(View):
    def get(self, request: HttpRequest) -> HttpResponse:
        keys = []
        for dom in Domain.objects.all():
            if dom.jwtkey:
                key = jwk.JWK.from_pem(import_rsa_key(dom.jwtkey).public_key.encode('utf-8'))
                data = {
                    "alg": "RS256",
                    "use": "sig",
                    "kid": key.thumbprint(),
                    "domain": dom.name,
                }
                data.update(json.loads(key.export_public()))
                keys.append(data)

        response = JsonResponse({"keys": keys})
        response["Access-Control-Allow-Origin"] = "*"
        response["Cache-Control"] = (
                "Cache-Control: public, "
                + f"max-age={oauth2_settings.OIDC_JWKS_MAX_AGE_SECONDS}, "
                + f"stale-while-revalidate={oauth2_settings.OIDC_JWKS_MAX_AGE_SECONDS}, "
                + f"stale-if-error={oauth2_settings.OIDC_JWKS_MAX_AGE_SECONDS}"
        )
        return response


class WebFingerView(View):
    def _parse_resource_host(self, resource: str) -> str:
        if resource.startswith("acct:"):
            local_part, separator, domain = resource[5:].rpartition("@")
            if separator != "@":
                raise InvalidAuthRequest()
            if not local_part or not domain:
                raise InvalidAuthRequest()
            return domain.lower()

        parsed = urlparse(resource)
        if not parsed.scheme or not parsed.hostname:
            raise InvalidAuthRequest()
        return parsed.hostname.lower()

    def get(self, request: HttpRequest) -> HttpResponse:
        if not request.is_secure():
            return HttpResponseBadRequest(
                '{"error": "This endpoint must be called securely"}',
                content_type="application/json",
            )

        resource = request.GET.get("resource", "").strip()
        if not resource:
            return HttpResponseBadRequest(
                '{"error": "Missing or invalid resource"}',
                content_type="application/json",
            )

        try:
            request_host = request.get_host().split(":", 1)[0].lower()
            request_domain = Domain.objects.find_parent_domain(
                request_host,
                require_jwt_subdomains_set=True,
                require_jwt_key=True,
            )
            resource_domain = Domain.objects.find_parent_domain(
                self._parse_resource_host(resource),
                require_jwt_subdomains_set=True,
                require_jwt_key=True,
            )
        except (Domain.DoesNotExist, InvalidAuthRequest):
            return HttpResponseBadRequest(
                '{"error": "Not a valid authorization domain"}',
                content_type="application/json",
            )

        if request_domain.pk != resource_domain.pk:
            return HttpResponseBadRequest(
                '{"error": "Resource does not match this authorization domain"}',
                content_type="application/json",
            )

        requested_rels = set(request.GET.getlist("rel"))
        links = []
        if not requested_rels or OIDC_ISSUER_REL in requested_rels:
            links.append({
                "rel": OIDC_ISSUER_REL,
                "href": oauth2_settings.oidc_issuer(request),
            })

        response = JsonResponse(
            {
                "subject": resource,
                "links": links,
            },
            content_type="application/jrd+json",
        )
        response["Access-Control-Allow-Origin"] = "*"
        return response


class DiscoveryDocumentMixin:
    """
    Post-processes the discovery documents rendered by django-oauth-toolkit
    through ``extend_discovery_document()``.

    Every document gets ``authorization_response_iss_parameter_supported``:
    upstream only advertises it when ``COMPLIANT_BCP_RFC9700_AUTHZ_RESPONSE_ISS``
    is True, while authserver keeps that gate off and emits the `iss` parameter
    from mailauth.oauth2_backends.MNOAuthLibCore instead. Advertising it in
    every document is only correct because they all name the one issuer we
    emit, ``https://<host>/o2`` (see the metadata routes in authserver.urls).
    """

    def extend_discovery_document(self, data: Dict[str, Any], request: HttpRequest) -> Dict[str, Any]:
        data["authorization_response_iss_parameter_supported"] = True
        return data

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        response = super().get(request, *args, **kwargs)  # type: ignore[misc]
        if response.status_code == 200:
            data = self.extend_discovery_document(json.loads(response.content), request)
            new_response = JsonResponse(data)
            new_response["Access-Control-Allow-Origin"] = "*"
            return new_response
        return response


class MNConnectDiscoveryInfoView(DiscoveryDocumentMixin, oidc_views.ConnectDiscoveryInfoView):
    """
    OpenID Connect discovery document. Also advertises the Dynamic Client
    Registration endpoint, which upstream only publishes in the RFC 8414
    metadata document, so OIDC clients that read openid-configuration find it.
    """

    def extend_discovery_document(self, data: Dict[str, Any], request: HttpRequest) -> Dict[str, Any]:
        data = super().extend_discovery_document(data, request)
        if oauth2_settings.DCR_ENABLED:
            data["registration_endpoint"] = request.build_absolute_uri(
                reverse("oauth2_provider:dcr-register")
            )
        return data


class MNOAuthServerMetadataView(DiscoveryDocumentMixin, oauth2_views.OAuthServerMetadataView):
    pass
