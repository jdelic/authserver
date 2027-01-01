import os
from typing import List

import django_stubs_ext
import dj_database_url
import mailauth.patches.auth

from vault12factor import VaultCredentialProvider, VaultAuth12Factor, DjangoAutoRefreshDBCredentialsDict


django_stubs_ext.monkeypatch()

# Build paths inside the project like this: os.path.join(BASE_DIR, ...)
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Initialize some module-level attributes later overwritten by django12factor
DATABASES = {}

INSTALLED_APPS = [
    'mailauth',
    'dockerauth',
    'passkeys',
    'postgresql_setrole',
    'django_dbconn_retry',
    'vault12factor',
    'oauth2_provider',
    'corsheaders',
    'django_select2',
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.postgres',
    'django.contrib.staticfiles',
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'authserver.middleware.SearchEngineBlockMiddleware',
    'corsheaders.middleware.CorsMiddleware',
    'whitenoise.middleware.WhiteNoiseMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'authserver.middleware.ServiceUserSessionGuardMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

ROOT_URLCONF = 'authserver.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [os.path.join(BASE_DIR, "authserver", "templates")],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
                'authserver.context_processors.branding'
            ],
        },
    },
]

WSGI_APPLICATION = 'authserver.wsgi.application'

LOGIN_URL = "authserver-login"
LOGIN_REDIRECT_URL = "/"
SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')

DEBUG = False  # overridden by factorise() if defined

import authserver.vendor.django12factor as django12factor
globals().update(django12factor.factorise())

# order is important here, because we'll overwrite LOGGING with factorise() otherwise
from authserver.gunicorn_conf import LOGGING

if DEBUG:
    SECRET_KEY = "secretsekrit"  # FOR DEBUG ONLY!

VAULT_ADDRESS = os.getenv("VAULT_ADDR", "https://vault.local:8200/")
VAULT_CA = os.getenv("VAULT_CA", None)

VAULT = None

if VaultAuth12Factor.has_envconfig() and os.getenv("VAULT_DATABASE_PATH"):
    VAULT = VaultAuth12Factor.fromenv()
    CREDS = VaultCredentialProvider(VAULT_ADDRESS, VAULT,
                                    os.getenv("VAULT_DATABASE_PATH"),
                                    VAULT_CA, True,
                                    DEBUG)

    DATABASES = {
        "default": DjangoAutoRefreshDBCredentialsDict(CREDS, {
            "ENGINE": 'django.db.backends.postgresql',
            "NAME": os.getenv("DATABASE_NAME", "authserver"),
            "USER": CREDS.username,
            "PASSWORD": CREDS.password,
            "HOST": "127.0.0.1",
            "PORT": "5432",
            "SET_ROLE": os.getenv("DATABASE_PARENTROLE", "authserver"),
        }),
    }
else:
    DATABASES = {
        "default": {
            "ENGINE": 'django.db.backends.postgresql',
            "NAME": os.getenv("DATABASE_NAME", "authserver"),
            "USER": os.getenv("DATABASE_USER", "authserver"),
            "PASSWORD": os.getenv("DATABASE_PASSWORD", "<PASSWORD>"),
            "HOST": "127.0.0.1",
            "PORT": "5432",
            "SET_ROLE": os.getenv("DATABASE_PARENTROLE", "authserver"),
        },
    }

if DATABASES["default"]["ENGINE"] == 'django.db.backends.postgresql':
    if "OPTIONS" not in DATABASES["default"]:
        DATABASES["default"]["OPTIONS"] = {}

    if os.getenv("POSTGRESQL_CA", None):
        # enable ssl
        DATABASES["default"]["HOST"] = "postgresql.local"
        DATABASES["default"]["OPTIONS"]["sslmode"] = "verify-full"
        DATABASES["default"]["OPTIONS"]["sslrootcert"] = os.getenv("POSTGRESQL_CA")

    if os.getenv("DB_SSLCERT", None) and not \
            (VaultAuth12Factor.has_envconfig() and os.getenv("VAULT_DATABASE_PATH", None)):
        DATABASES["default"]["OPTIONS"]["sslcert"] = os.getenv("DB_SSLCERT")
        DATABASES["default"]["OPTIONS"]["sslkey"] = os.getenv("DB_SSLKEY")

if DEBUG:
    ALLOWED_HOSTS: List[str] = ['*']
    CORS_ORIGIN_ALLOW_ALL = True
else:
    # remove empty strings '' from the list
    CORS_ORIGIN_WHITELIST = [l for l in os.getenv("CORS_ORIGIN_WHITELIST", "").split(',') if l]
    CORS_ORIGIN_REGEX_WHITELIST = [l for l in os.getenv("CORS_ORIGIN_REGEX_WHITELIST", "").split(',') if l]

DOCKERAUTH_ALLOW_UNCONFIGURED_REPOS = django12factor.getenv_bool("DOCKERAUTH_ALLOW_UNCONFIGURED_REPOS")

# names from passkeys.algorithms, e.g. "ES256,RS256"
PASSKEY_DISABLED_ALGORITHMS = os.getenv("PASSKEY_DISABLED_ALGORITHMS", "").split(",")

JWT_CERTIFICATE_DAYS_VALID = int(os.getenv("JWT_CERT_DAYS_VALID", "365"))

AUTH_USER_MODEL = 'mailauth.MNUser'

# Validate email addresses against our special DB structure
AUTHENTICATION_BACKENDS = [
    'mailauth.auth.MNUserAuthenticationBackend',
    'passkeys.backend.PasskeyBackend',
]

# the one exception to the OAUTH2_PROVIDER dict, because this uses Django's 'swappable' builtin
OAUTH2_PROVIDER_APPLICATION_MODEL = 'mailauth.MNApplication'

OAUTH2_PROVIDER = {
    'SCOPES_BACKEND_CLASS': 'mailauth.scopes.MNAuthScopes',
    'OIDC_ENABLED': True,
    'OAUTH2_VALIDATOR_CLASS': 'mailauth.oauth2.ClientPermissionValidator',
    'PKCE_REQUIRED': 'mailauth.oauth2.check_pkce_required',
    # This is here because django-oauth-toolkit checks for it in oauth2_provider.models, but we provide the keys
    # from the Domain object associated with the JWT
    'OIDC_RSA_PRIVATE_KEY': '<unused>',
    # RFC 9207: the `iss` authorization-response parameter is emitted by our own
    # OAUTH2_BACKEND_CLASS below, on success and error redirects alike, using the
    # per-host 'https://<host>/o2' issuer. Turning this gate on would only add a
    # second, redundant emission on the success path: upstream derives the issuer
    # from reverse('oauth2_provider:oauth-server-metadata') and falls back to
    # 'https://<host>' when that route is missing, where our own derivation raises
    # instead of quietly emitting an issuer nobody publishes. That makes the
    # `check --deploy` warning oauth2_provider.W005 a false positive here.
    'COMPLIANT_BCP_RFC9700_AUTHZ_RESPONSE_ISS': False,
    'OAUTH2_BACKEND_CLASS': 'mailauth.oauth2_backends.MNOAuthLibCore',
    'DCR_ENABLED': True,
    # registration requires an operator-minted initial access token,
    # see mailauth/dcr.py and the `dcrtoken` management command
    'DCR_REGISTRATION_PERMISSION_CLASSES': (
        'mailauth.dcr.InitialAccessTokenDCRPermission',
    ),
}

# we use our own modular crypt format sha256 hasher for maximum compatibility
# with Dovecot, OpenSMTPD etc.
# setup() must be called here for earliest possible monkeypatching of identify_hasher
mailauth.patches.auth.setup()
PASSWORD_HASHERS = ['mailauth.auth.UnixCryptCompatibleSHA256Hasher']

AUTH_PASSWORD_VALIDATORS = [
    {
        "NAME": 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator',
    },
    {
        "NAME": 'django.contrib.auth.password_validation.MinimumLengthValidator',
    },
    {
        "NAME": 'django.contrib.auth.password_validation.CommonPasswordValidator',
    },
    {
        "NAME": 'django.contrib.auth.password_validation.NumericPasswordValidator',
    },
]

# Internationalization
# https://docs.djangoproject.com/en/1.10/topics/i18n/
LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_L10N = True
USE_TZ = True

USE_X_FORWARDED_HOST = django12factor.getenv_bool("USE_X_FORWARDED_HOST")

# third-party access credentials
SPAPI_DBUSERS = [s.strip() for s in os.getenv("SPAPI_DBUSERS", "").split(",")]

# Static files (CSS, JavaScript, Images)
# https://docs.djangoproject.com/en/1.10/howto/static-files/
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    # adds a hash to the file names, so browsers never use an outdated file. Needs "collectstatic" to have been run.
    "staticfiles": {"BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage"},
}
STATIC_URL = "/static/"
STATIC_ROOT = os.path.join(BASE_DIR, "static")
STATICFILES_DIRS = [os.path.join(BASE_DIR, "authserver", "static")]

# APP CONFIG
COMPANY_NAME = os.getenv("AUTHSERVER_ENTITY_NAME", "FooBar Co.")
COMPANY_LOGO_URL = os.getenv("AUTHSERVER_ENTITY_LOGO", "/static/replaceme.png")

SELECT2_JS = 'vendor/select2/select2.full.min.js'
SELECT2_CSS = 'vendor/select2/select2.min.css'
SELECT2_I18N_PATH = 'vendor/select2/i18n'
SELECT2_I18N_AVAILABLE_LANGUAGES = ['en']
