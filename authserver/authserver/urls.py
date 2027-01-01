from django.urls import path, re_path, include, reverse_lazy
from django.contrib import admin
from django.contrib.auth import views as auth_views
from django.views.generic.base import RedirectView

from oauth2_provider import views as oauth2_views
from authserver import base_views
from authserver import selfservice_views
from mailauth import views as mail_views
from mailauth.dcr import MNDynamicClientRegistrationManagementView, MNDynamicClientRegistrationView
from dockerauth import views as docker_views
from passkeys import views as passkey_views
from authserver import views as shared_views


# the path component under which the OAuth2/OpenID Connect endpoints are mounted. authserver's
# issuer is "https://<host>/" + OAUTH2_MOUNT, so this also decides where the RFC 8414 metadata
# documents live and what their "issuer" says.
OAUTH2_MOUNT = 'o2'


oauth2_patterns = ([
    # manually assign oauth2 views instead of importing them since we override the authorize view
    re_path(r'^authorize/$', mail_views.ScopeValidationAuthView.as_view(), name='authorize'),
    re_path(r'^token/$', oauth2_views.TokenView.as_view(), name='token'),
    re_path(r'^revoke_token/$', oauth2_views.RevokeTokenView.as_view(), name='revoke-token'),
    re_path(r'^fake-userinfo/$', mail_views.FakeUserInfoView.as_view(), name='fake-user-info'),
    re_path(r'^userinfo/$', oauth2_views.UserInfoView.as_view(), name='user-info'),
    re_path(r'^\.well-known/openid-configuration/?$', mail_views.MNConnectDiscoveryInfoView.as_view(),
            name='oidc-connect-discovery-info'),
    re_path(r"^\.well-known/jwks.json$", mail_views.JwksInfoView.as_view(), name="jwks-info"),
    # RFC 8414 metadata in the issuer-suffix form (<issuer>/.well-known/oauth-authorization-server),
    # the way OpenID Connect Discovery builds its URL. Identical document to the path-insertion
    # form mounted at the URL root below. Registering it under this name inside the
    # oauth2_provider namespace also makes django-oauth-toolkit's own issuer helper
    # (oauth2_settings.oauth2_authorization_server_issuer) resolve to "https://<host>/o2".
    re_path(r'^\.well-known/oauth-authorization-server/?$',
            mail_views.MNOAuthServerMetadataView.as_view(), name='oauth-server-metadata'),
    path('register/', MNDynamicClientRegistrationView.as_view(), name='dcr-register'),
    path('register/<str:client_id>/',
         MNDynamicClientRegistrationManagementView.as_view(),
         name='dcr-register-management'),
], 'oauth2_provider')


urlpatterns = [
    re_path(r'^health/$', base_views.health),
    re_path(r'^robots\.txt$', base_views.robots_txt),
    re_path(r'^\.well-known/webfinger/?$', mail_views.WebFingerView.as_view(), name='oidc-webfinger'),
    # RFC 8414 OAuth2 Authorization Server Metadata (new in django-oauth-toolkit 3.4.0) in the
    # path-insertion form required by RFC 8414 section 3.1, which is the authoritative location
    # for our issuer "https://<host>/o2". Only that issuer is served: a document under any other
    # path would have to name an issuer this server never puts in `iss` or an ID token.
    path('.well-known/oauth-authorization-server/%s' % OAUTH2_MOUNT,
         mail_views.MNOAuthServerMetadataView.as_view(), name='oauth-server-metadata-issuer'),
    # A request to the bare well-known URL asks about the issuer "https://<host>", which this
    # server does not have. Send those clients - the ones that don't implement RFC 8414 issuer
    # paths - to the real document instead of answering with a made-up issuer.
    re_path(r'^\.well-known/oauth-authorization-server/?$',
            RedirectView.as_view(
                url=reverse_lazy('oauth-server-metadata-issuer'), permanent=False
            ),
            name='oauth-server-metadata-root'),
    re_path(r'^$', selfservice_views.HomeView.as_view(), name='selfservice-home'),
    re_path(r'^dashboard/$', selfservice_views.DashboardView.as_view(), name='selfservice-dashboard'),
    re_path(r'^action/login/$', selfservice_views.SelfServiceLoginView.as_view(), name='authserver-login'),
    re_path(r'^action/logout/$', selfservice_views.SelfServiceLogoutView.as_view()),
    re_path(r'^action/password_change/$', auth_views.PasswordChangeView.as_view()),
    re_path(r'^action/password_change/done/$', auth_views.PasswordChangeDoneView.as_view()),
    re_path(r'^action/password_reset/$', auth_views.PasswordResetView.as_view()),
    re_path(r'^action/password_reset/done/$', auth_views.PasswordChangeDoneView.as_view()),
    re_path(r'^action/reset/(?P<uidb64>[0-9A-Za-z_\-]+)/(?P<token>[0-9A-Za-z]{1,13}-[0-9A-Za-z]{1,20})/$',
            auth_views.PasswordResetConfirmView.as_view()),
    re_path(r'^action/reset/done/', auth_views.PasswordResetCompleteView.as_view()),
    re_path(r'^admin/', admin.site.urls),

    # Oauth2 and OpenIDC
    path('%s/' % OAUTH2_MOUNT, include(oauth2_patterns)),

    # Docker auth
    re_path(r'^docker/token/$', docker_views.DockerAuthView.as_view()),

    # debug
    re_path(r'^debug/error/$', base_views.test_error),

    # self-service
    path('aliases/create/', selfservice_views.EmailAliasCreateView.as_view(), name='selfservice-alias-create'),
    path('aliases/bulk/', selfservice_views.EmailAliasBulkActionView.as_view(), name='selfservice-alias-bulk'),
    path(
        'aliases/<int:alias_id>/block/',
        selfservice_views.EmailAliasBlockToggleView.as_view(blacklisted=True),
        name='selfservice-alias-block',
    ),
    path(
        'aliases/<int:alias_id>/unblock/',
        selfservice_views.EmailAliasBlockToggleView.as_view(blacklisted=False),
        name='selfservice-alias-unblock',
    ),
    path(
        'aliases/<int:alias_id>/delete/',
        selfservice_views.EmailAliasDeleteView.as_view(),
        name='selfservice-alias-delete',
    ),
    path(
        'aliases/<int:alias_id>/mailing-list/',
        selfservice_views.EmailAliasConvertToMailingListView.as_view(),
        name='selfservice-alias-convert-mailing-list',
    ),
    path(
        'mailing-lists/<int:alias_id>/',
        selfservice_views.MailingListEditView.as_view(),
        name='selfservice-mailing-list-edit',
    ),
    path(
        'mailing-lists/<int:alias_id>/convert-to-alias/',
        selfservice_views.MailingListConvertToAliasView.as_view(),
        name='selfservice-mailing-list-convert-alias',
    ),
    path(
        'mailing-lists/<int:alias_id>/delete/',
        selfservice_views.MailingListDeleteView.as_view(),
        name='selfservice-mailing-list-delete',
    ),
    path(
        'service-users/create/',
        selfservice_views.ServiceUserCreateView.as_view(),
        name='selfservice-service-user-create',
    ),
    path(
        'service-users/<int:service_user_id>/delete/',
        selfservice_views.ServiceUserDeleteView.as_view(),
        name='selfservice-service-user-delete',
    ),
    path(
        'email-agent-auth-tokens/create/',
        selfservice_views.EmailAgentAuthTokenCreateView.as_view(),
        name='selfservice-email-agent-auth-token-create',
    ),
    path(
        'email-agent-auth-tokens/cleanup/',
        selfservice_views.EmailAgentAuthTokenCleanupView.as_view(),
        name='selfservice-email-agent-auth-token-cleanup',
    ),
    path(
        'email-agent-auth-tokens/<int:token_id>/burn/',
        selfservice_views.EmailAgentAuthTokenBurnView.as_view(),
        name='selfservice-email-agent-auth-token-burn',
    ),

    path('action/passkey/options/', passkey_views.PasskeyLoginOptionsView.as_view(), name='passkey-login-options'),
    path('action/passkey/verify/', passkey_views.PasskeyLoginVerifyView.as_view(), name='passkey-login-verify'),
    path(
        'passkeys/register/options/',
        passkey_views.PasskeyRegistrationOptionsView.as_view(),
        name='passkey-register-options',
    ),
    path(
        'passkeys/register/verify/',
        passkey_views.PasskeyRegistrationVerifyView.as_view(),
        name='passkey-register-verify',
    ),
    path('passkeys/<int:passkey_id>/rename/', passkey_views.PasskeyRenameView.as_view(), name='passkey-rename'),
    path('passkeys/<int:passkey_id>/delete/', passkey_views.PasskeyDeleteView.as_view(), name='passkey-delete'),
    path(
        'logins/<uuid:user_id>/passkeys/<int:passkey_id>/delete/',
        passkey_views.SubUserPasskeyDeleteView.as_view(),
        name='passkey-subuser-delete',
    ),

    path('logins/create/', selfservice_views.SubUserCreateView.as_view(), name='selfservice-subuser-create'),
    path('logins/<uuid:user_id>/edit/', selfservice_views.SubUserEditView.as_view(), name='selfservice-subuser-edit'),
    path(
        'logins/<uuid:user_id>/password/',
        selfservice_views.SubUserPasswordResetView.as_view(),
        name='selfservice-subuser-password',
    ),
    path(
        'logins/<uuid:user_id>/activate/',
        selfservice_views.SubUserActiveToggleView.as_view(is_active=True),
        name='selfservice-subuser-activate',
    ),
    path(
        'logins/<uuid:user_id>/deactivate/',
        selfservice_views.SubUserActiveToggleView.as_view(is_active=False),
        name='selfservice-subuser-deactivate',
    ),
    path(
        'logins/<uuid:user_id>/delete/',
        selfservice_views.SubUserDeleteView.as_view(),
        name='selfservice-subuser-delete',
    ),

    # user authentication api
    re_path(r'^checkpassword/$', mail_views.UserLoginAPIView.as_view(), name='checkpassword'),
    re_path(
        r'^email-agent-auth-tokens/validate/$',
        mail_views.EmailAgentAuthTokenValidationAPIView.as_view(),
        name='email-agent-auth-token-validate',
    ),
    re_path(r'^getkey/$', shared_views.JWTPublicKeyView.as_view(), name='getkey'),
]
