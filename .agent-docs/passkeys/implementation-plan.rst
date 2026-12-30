Implementation plan: passkey (WebAuthn) login
=============================================

:Date: 2026-11-30
:Status: Phase 1 implemented; phases 2 and 3 are open. Where the code differs
         from this plan, see "Differences in the implementation" at the end.
:Revised: 2026-12-25 — signature algorithms: post-quantum first, algorithm
          stored per passkey, algorithms can be switched off (§3.5)
:Requires: ``.agent-docs/namespaces/implementation-plan.rst`` implemented and
           merged first

This plan adds passkeys (WebAuthn) as an **additional** login method for
non-staff ``MNUser`` accounts. It builds on the dashext namespace / sub-user
model from the namespaces plan (``.agent-docs/namespaces/implementation-plan.rst``,
referenced below as "namespaces plan §n"); read that plan's decisions and
§2–§4 first.

This document is written so that an implementer with **no prior context** can
execute it. Read sections 1–4 before touching any code. Section references
(§n) without a plan name point into this document.


Decisions confirmed by Jonas
----------------------------

* Passkeys are an **additional** login method. Username + password login
  stays fully supported and unchanged. Nothing in this feature removes,
  weakens, discourages or replaces password login. No "passwordless
  account" mode.
* **Staff users (``is_staff=True``) get no passkey support at all** — they
  cannot register passkeys and cannot log in with one. (A staff member who
  wants passkeys can have a non-staff sub-user.)
* Sub-users can hold passkeys like any other non-staff user.
* Users may use password managers, hardware keys (YubiKey etc.) and mobile
  devices, in any mix, with multiple passkeys per domain.
* The number of passkeys is limited **per user, per domain (RP ID)** by a
  field on ``MNUser`` that **defaults to 5**. Administrators can raise it
  for individual users in the Django admin.
* Users manage their own passkeys in the self-service dashboard: add,
  rename and delete at will (within the limit). Namespace owners can also
  see and delete their sub-users' passkeys. The admin can delete any user's
  passkeys, e.g. when an authenticator is lost.
* Service users (``MNServiceUser``) remain password-only.
* Passkeys are **opt-in per ``Domain``** (``Domain.passkeys_enabled``,
  default False — fail closed).
* The RP ID is configured **explicitly on the ``Domain``**, mirroring JWT
  signing: a ``Domain`` with passkeys enabled is the RP ID for its own host
  name and, if ``Domain.passkeys_subdomains`` is set, for its subdomains
  (like ``jwtkey`` / ``jwt_subdomains``).
* The RP name shown by authenticators defaults to the ``Domain`` name and
  can be overridden per ``Domain`` (``Domain.passkey_rp_name``).
* The account name stored in a passkey (``user.name``) is the **alias the
  user is currently logged in with**.
* **Post-quantum signatures first.** Registration asks for ML-DSA, then
  P-384, Ed25519, P-256 and RSA (§3.5). P-256 stays because some passkey
  providers (Apple's, as of December 2026) support nothing else. An
  algorithm can be switched off for registration **and login** in one step.
* The WebAuthn user handle is a **random per-user value**, not the
  ``MNUser.uuid`` (which is the OIDC ``sub`` handed to every relying
  party).


1. Required background about authserver
---------------------------------------

All paths are relative to the repo root; the Django project lives in
``authserver/``.

* **User model.** ``settings.AUTH_USER_MODEL = 'mailauth.MNUser'``
  (``authserver/mailauth/models.py``). Primary key is ``uuid`` (random
  UUID4); it is also the OIDC ``sub`` claim. ``identifier`` is the login name
  for staff. Regular users log in with any of their ``EmailAlias`` addresses.
  ``delivery_mailbox`` (nullable O2O to ``EmailAlias``) is the canonical
  address. ``yubikey_serial`` is an unused legacy field — **do not touch it**.

* **EmailAlias** has ``mailprefix``, ``domain``, and either ``user`` (FK
  ``MNUser``, related name ``aliases``) or ``forward_to`` (FK
  ``MailingList``), never both (``EmailAlias.clean``). ``(mailprefix,
  domain)`` is unique.

* **Mail routing and dashext today.** Both the stored procedure
  ``authserver_resolve_alias`` (``mailauth/management/commands/spapi.py``)
  and the Python forwarder (``maildaemons/forwarder/server.py``,
  ``"-" in rcptuser``) rewrite the **first** ``-`` in the local part to
  ``+`` and then cut at ``+``: ``jonas-shop@d`` → ``jonas@d``. The exact
  original alias is only consulted for ``blacklisted``. So an ``EmailAlias``
  row ``jonas-failsafe@d`` owned by some other user **never receives mail**;
  it routes to the owner of ``jonas@d``. The namespaces plan turns this existing
  behavior into an explicit ownership model. **Mail routing code does not change.**

* **Login lookups are exact.** ``MNUserAuthenticationBackend``
  (``mailauth/auth.py``) and ``MNUserManager.resolve_user``
  (``mailauth/models.py``) find users by exact ``EmailAlias`` match
  (``mailprefix__iexact``), staff additionally by ``identifier``, service
  users by ``MNServiceUser.username``. A dashext address that is not an
  ``EmailAlias`` row cannot log in.

* **spapi** (``mailauth/management/commands/spapi.py``) installs SQL
  functions used by Dovecot/OpenSMTPD:

  - ``authserver_get_credentials(email)`` and
    ``authserver_get_credentials(email, required_permission)`` return
    ``(username, password, primary_alias)``; ``primary_alias`` (the user's
    delivery mailbox) is what the mail system uses as the mailbox. Service
    users (no ``@``) resolve to their owning user's delivery mailbox.
  - ``authserver_iterate_users()`` lists every active user's delivery
    mailbox (plus catch-all domains).
  - ``authserver_check_user_permission(user_id, permission)``.

  The functions are (re)installed by ``manage.py spapi install`` (check the
  command's subcommands) — any change to them must keep that path working.

* **Browser login.** ``SelfServiceLoginView``
  (``authserver/authserver/selfservice_views.py``) subclasses Django's
  ``LoginView`` with ``SelfServiceAuthenticationForm``
  (``authserver/authserver/selfservice_forms.py``) and authenticates via
  ``mailauth.auth.MNUserAuthenticationBackend`` (the only entry in
  ``AUTHENTICATION_BACKENDS``). ``get_success_url`` sends staff to
  ``/admin/`` and everyone else to ``next`` or the dashboard. ``form_valid``
  sets / clears the ``SERVICE_USER_SESSION_KEY`` and
  ``SERVICE_USER_USERNAME_SESSION_KEY`` session markers.

* **OIDC login.** ``/o2/authorize/`` (``mailauth.views.ScopeValidationAuthView``)
  redirects anonymous users to ``/action/login/?next=/o2/authorize/...``.
  ``AuthPageContextMixin.get_login_flow_metadata`` renders the "you are
  signing in to <app>" tile. ID token claims come from
  ``ClientPermissionValidator.get_additional_claims``
  (``mailauth/oauth2.py``): ``sub`` = ``uuid``, ``email`` = delivery
  mailbox.

* **Self-service dashboard.** ``authserver/authserver/templates/selfservice/dashboard.html``
  is a tabbed page. Tabs are defined by ``DASHBOARD_TAB_*`` constants and
  ``VALID_DASHBOARD_TABS`` in ``selfservice_views.py``; the tab switcher uses
  ``data-dashboard-tab`` attributes and the inline script at the end of the
  template. All action views use ``SelfServiceAccessMixin``, which rejects
  service-user sessions and redirects staff to ``/admin/``. Aliases are
  created through ``EmailAliasCreateForm`` (``selfservice_forms.py``).

* **Validation paths.** The ``emailalias``, ``user`` and ``mailinglist``
  management commands call ``full_clean()`` before saving; the Django admin
  and model forms call ``clean()``. Model-level ``clean()`` methods are
  therefore the right place for cross-row rules. Bulk ``QuerySet``
  operations bypass them; use signals where noted.

* **Multi-tenant hosts.** authserver is served under several hostnames, one
  (or more) per ``mailauth.Domain``. The OIDC issuer is
  ``https://<request-host>/o2``. Login sessions are host-scoped (no
  ``SESSION_COOKIE_DOMAIN``). The host → ``Domain`` mapping uses
  ``Domain.objects.find_parent_domain(fqdn, ...)``; see ``WebFingerView`` and
  ``UserLoginAPIView`` in ``authserver/mailauth/views.py`` for the pattern,
  including stripping ``:port`` from ``request.get_host()``.

* **Frontend.** Server-rendered Django templates, Tailwind CSS compiled via
  ``npm run build:css`` (``package.json``). There is no JS build step; the
  only JS is inline in templates. There is currently no
  Content-Security-Policy.

* **Rate limiting** uses ``django_ratelimit`` decorators
  (``@method_decorator(ratelimit(key='ip', rate=..., method=..., block=True))``),
  see ``mailauth/views.py``.

* **Tests** live in ``authserver/authserver/tests/`` and
  ``authserver/mailauth/tests/`` (spapi tests in
  ``mailauth/tests/test_spapi.py``); run with::

    envdir <envdir> django-admin test authserver.tests mailauth.tests passkeys.tests

  where the envdir sets ``DJANGO_SETTINGS_MODULE=authserver.settings``,
  ``DATABASE_NAME/USER/PASSWORD=authtest``, ``DATABASE_PARENTROLE=authtest``,
  ``SECRET_KEY``. Also run ``mypy`` (``mypy.ini`` at repo root); CI checks it.

* **Dependencies are pinned** in ``requirements.txt`` (read by ``setup.py``).


2. WebAuthn terminology
-----------------------

* **RP ID** — the domain a passkey belongs to. The browser only offers a
  credential on origins whose host equals the RP ID or is a subdomain of it.
  It can never change for an existing credential.
* **Discoverable credential (``residentKey``)** — the authenticator stores
  the credential together with the user handle, so login works without
  typing a username first.
* **User verification (UV)** — the authenticator verified the person (PIN,
  device passcode, password-manager unlock, or biometric — the RP cannot tell
  which and cannot require a specific one), as opposed to mere presence (a
  touch).
* **Attestation** — manufacturer-signed proof of the authenticator model. Not
  used here.
* **AAGUID** — a model identifier in the authenticator data, used only to
  suggest a human-readable default name.
* **User handle** — opaque bytes (max. 64) identifying the account to the
  authenticator. A passkey store holds **at most one passkey per (RP ID,
  user handle)**. We use a random per-user value (§6.1).


3. Design decisions
-------------------

3.1 RP ID and origin
~~~~~~~~~~~~~~~~~~~~

* Passkey configuration lives on ``Domain`` (new fields, see §6.1),
  mirroring how JWT signing is configured with ``jwtkey`` /
  ``jwt_subdomains``:

  - ``passkeys_enabled`` — this ``Domain`` acts as a WebAuthn RP ID.
  - ``passkeys_subdomains`` — the RP ID also serves hosts *below* this
    ``Domain`` (e.g. login on ``auth.example.com`` with RP ID
    ``example.com``). Without it, only a host equal to the ``Domain`` name
    qualifies.
  - ``passkey_rp_name`` — optional display name; empty means "use
    ``Domain.name``".

* The RP for a request is resolved by walking the host's suffixes from most
  to least specific (``auth.example.com`` → ``example.com`` → ``com``),
  exactly like ``DomainManager.find_parent_domain`` does for JWT keys, and
  picking the **first ``Domain`` with ``passkeys_enabled=True``** for which
  either ``domain.name == hostname`` or ``domain.passkeys_subdomains`` is
  True. Domains without ``passkeys_enabled`` are skipped (the walk
  continues to the parent). Implement this as a new manager method
  ``DomainManager.find_passkey_domain(fqdn) -> Domain`` (raises
  ``Domain.DoesNotExist``) next to ``find_parent_domain`` — do not overload
  ``find_parent_domain``'s JWT-specific flags. The RP ID is
  ``domain.name``; the RP name is ``domain.passkey_rp_name or domain.name``.
* Wrap this in one helper ``passkeys.rp.resolve_rp(request) ->
  RelyingParty`` (a small dataclass: ``domain``, ``rp_id``, ``rp_name``,
  ``expected_origin``) that strips ``:port`` from ``request.get_host()`` and
  raises ``PasskeysUnavailable`` if no ``Domain`` qualifies or
  ``request.is_secure()`` is False. **Fail closed**: when unavailable, the
  login page hides the passkey UI and all passkey endpoints return 404.
* A ``Domain.name`` is a mail domain and therefore never a public suffix, so
  it is always a valid RP ID for its own hosts.
* **Changing the RP ID orphans passkeys.** Disabling ``passkeys_enabled`` or
  ``passkeys_subdomains`` on a ``Domain``, or enabling passkeys on a more
  specific ``Domain`` below an already-enabled parent, changes which RP ID a
  host resolves to; existing credentials stored for the old RP ID will no
  longer be accepted on that host (they are kept in the database and work
  again if the configuration is reverted). Say so in the ``help_text`` of
  both flags.
* **Expected origin** is ``f"https://{request.get_host()}"`` — exactly the
  current origin, nothing else. ``request.get_host()`` is validated against
  ``ALLOWED_HOSTS`` by Django in production. This strict origin check means a
  sibling subdomain of the RP ID (e.g. ``webmail.example.com``) cannot obtain
  a usable assertion for authserver even though the browser would let it
  request one.
* Every credential stores its ``rp_id``. Login only accepts a credential
  whose stored ``rp_id`` equals the current request's RP ID. A passkey
  registered on ``example.com`` is therefore not usable on ``example.org``;
  users who log in on several domains register a passkey on each. This is
  consistent with sessions already being per-host.
* Related Origin Requests (``/.well-known/webauthn``) are **out of scope**.

3.2 WebAuthn option values
~~~~~~~~~~~~~~~~~~~~~~~~~~

=============================  ==============  ==========================================================
Option                         Value           Reason
=============================  ==============  ==========================================================
``residentKey``                ``required``    Single username-less login flow; no account enumeration
                                               through ``allowCredentials``. Excludes only legacy
                                               U2F-only keys.
``userVerification``           ``required``    The passkey is the only factor for that login; a stolen
                                               hardware key without its PIN must not be enough.
                                               Enforce on the server with
                                               ``require_user_verification=True``.
``authenticatorAttachment``    unset           Allow platform authenticators, password managers,
                                               security keys and phones (hybrid / QR).
``hints``                      see §8.2        Only to steer browser UI ("Add security key" button).
``attestation``                ``none``        We don't restrict authenticator models; avoids extra
                                               browser privacy prompts.
``pubKeyCredParams``           see §3.5        ML-DSA first, classical algorithms as fallback.
``timeout``                    300000 ms       Long enough for hybrid (phone) flows.
``excludeCredentials``         user's creds    Prevents registering a second passkey for the same
                               for this RP ID  account in the same store (it would replace the first).
                                               Omits the passkey being replaced (§7.2).
``allowCredentials`` (login)   empty           Discoverable login.
=============================  ==============  ==========================================================

3.3 Per-user, per-domain limit
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

* New field on ``MNUser``::

      max_passkeys_per_domain = models.PositiveSmallIntegerField(
          "Max. passkeys per domain", default=5,
          help_text="Maximum number of passkeys this user may register for each domain. "
                    "0 disables registering new passkeys; existing ones keep working.",
      )

* Enforced at registration (both ``options`` and ``verify`` steps):
  ``WebAuthnCredential.objects.filter(user=user, rp_id=rp_id).count() >=
  user.max_passkeys_per_domain`` → refuse with a clear message ("You have
  reached the maximum of N passkeys for <domain>. Remove one or contact an
  administrator."). In ``verify``, do the count inside
  ``transaction.atomic()`` after ``MNUser.objects.select_for_update().get(pk=user.pk)``
  to avoid a race between two parallel registrations.
* Lowering the limit below the current count does **not** delete
  credentials; it only blocks new registrations.
* Sub-users have their own limit (same default); the owner cannot change it
  (admin only).

3.4 Library
~~~~~~~~~~~

Use ``webauthn`` (py_webauthn, Duo Labs, **3.1 or newer**; ML-DSA needs at
least 3.0) — protocol only, no Django integration, no bundled JS. Pin the
current release and its transitive dependencies in ``requirements.txt``
(3.1.0 needs ``cryptography>=49``, ``cbor2>=6.1.2``, ``pyOpenSSL>=26.3``,
``pyasn1`` and ``pyasn1-modules``; ``cryptography`` is already pinned to a
compatible version). ML-DSA also needs a ``cryptography`` build whose OpenSSL
supports it: the official wheels should; check it where the package is built
against the system's OpenSSL. Do **not** use ``django-allauth`` or
``django-otp-webauthn``.

Relevant API: ``generate_registration_options``,
``verify_registration_response``, ``generate_authentication_options``,
``verify_authentication_response``, ``options_to_json``,
``base64url_to_bytes``, ``webauthn.helpers.parse_registration_credential_json``
/ ``parse_authentication_credential_json``.

3.5 Signature algorithms
~~~~~~~~~~~~~~~~~~~~~~~~

**Why.** In December 2026 the NSA urged a faster move to post-quantum
cryptography and named elliptic curves other than P-384 / P-521 as ones to look
for. No break of P-256 or Ed25519 is public, but a replacement must be possible
without a code change. An existing passkey can't be converted to another
algorithm; the user has to register a new one.

``passkeys/algorithms.py`` is the single source of truth. Algorithms in order
of preference (the authenticator uses the first one it supports):

==============  ======  =================  =========================================
Name            COSE    Class              Note
==============  ======  =================  =========================================
``ML-DSA-44``   -48     post-quantum       RFC 9964; widest ML-DSA support
``ML-DSA-65``   -49     post-quantum
``ML-DSA-87``   -50     post-quantum
``ES384``       -35     classical          P-384
``EdDSA``       -8      classical, legacy  Ed25519; mostly hardware keys
``ES256``       -7      classical, legacy  P-256; the only choice for many providers
``RS256``       -257    classical, legacy  Older Windows Hello
==============  ======  =================  =========================================

* The list is passed as ``supported_pub_key_algs`` to **both**
  ``generate_registration_options`` and ``verify_registration_response``. Don't
  rely on the library's default: it contains no ML-DSA and changes between
  releases.
* **Switching off:** the setting ``PASSKEY_DISABLED_ALGORITHMS`` (environment
  variable of the same name, comma-separated names from the table, default
  empty) removes algorithms from registration and rejects them at login. An
  unknown name, or a list that disables everything, is a startup error
  (``ImproperlyConfigured``), so that a typo can't leave an algorithm enabled.
  Passkeys with a disabled algorithm stay in the database and work again if it
  is re-enabled. Nobody is locked out: password login always remains.
* **Check the key, not only the identifier.** COSE ``ES256`` / ``ES384`` name
  the hash, not the curve, and py_webauthn (3.1.0) only compares the identifier.
  At registration, decode the public key and require ``ES256`` ↔ P-256,
  ``ES384`` ↔ P-384 and ``EdDSA`` ↔ Ed25519; reject anything else. Otherwise a
  P-256 key labelled ``ES384`` would survive switching off ``ES256``.
* The credential's algorithm is stored (§6.2) from the **verified** public key,
  never from other client input.
* "Legacy" algorithms are marked in the dashboard and can be replaced (§8.2).
  This is information, not a restriction.


4. Relationship to the namespaces plan
--------------------------------------

* Passkeys authenticate an ``MNUser``. Every alias of a user is a login
  name of that user (namespaces plan, decisions), so a main user's passkeys
  carry whichever of their aliases they were logged in with as account name
  (a base alias or an owner alias such as ``jonas-shop@d``), and a
  sub-user's passkeys carry its dashext address. Account names alone
  therefore don't tell a main user's passkeys from a sub-user's; the user
  handle does: each ``MNUser`` has its own, so one store (YubiKey, iCloud
  Keychain, password manager) can hold a passkey for the main user **and**
  one for each sub-user. Passkeys registered under different aliases of the
  same ``MNUser`` share its user handle, and platform authenticators may
  keep only one of them (as with several base aliases today).
* ``PasskeyBackend`` applies ``MNUser.is_login_allowed`` (namespaces plan §5).
* Owners see and can delete sub-users' passkeys (§8.2), but cannot
  register passkeys for them — registration always happens in the
  sub-user's own session.


5. New Django app ``passkeys``
------------------------------

Create ``authserver/passkeys/`` (sibling of ``mailauth`` and ``dockerauth``)
with ``apps.py``, ``models.py``, ``rp.py``, ``backend.py``, ``views.py``,
``forms.py``, ``admin.py``, ``aaguids.py``, ``algorithms.py``, ``migrations/``, ``tests/``. Add
``'passkeys'`` to ``INSTALLED_APPS`` in ``authserver/authserver/settings.py``.
``setup.py`` uses ``find_packages``, so packaging picks the app up
automatically.

The new ``MNUser`` and ``Domain`` fields (§6.1) live in ``mailauth`` and get
one ``mailauth`` migration after the namespaces plan's migration.


6. Data model
-------------

6.1 New fields on existing ``mailauth`` models
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``Domain`` (``authserver/mailauth/models.py``)::

    passkeys_enabled = models.BooleanField(
        "Enable passkey login", default=False,
        help_text="Allow users to register and use passkeys with this domain as the "
                  "WebAuthn relying party ID. Disabling this makes existing passkeys "
                  "for this domain unusable until it is enabled again.")
    passkeys_subdomains = models.BooleanField(
        "Use passkeys for subdomains", default=False,
        help_text="Also act as the passkey relying party for login hosts below this "
                  "domain (e.g. auth.example.com for example.com). Changing this can "
                  "make existing passkeys unusable on those hosts.")
    passkey_rp_name = models.CharField(
        "Passkey site name", max_length=255, blank=True, default="",
        help_text="Name some authenticators show when creating or using a passkey. "
                  "Leave empty to use the domain name.")

``MNUser``:

* ``max_passkeys_per_domain`` (§3.3).
* ``webauthn_user_handle = models.BinaryField(null=True, blank=True,
  unique=True, editable=False)`` — 32 random bytes
  (``secrets.token_bytes(32)``), generated **lazily** on the user's first
  passkey registration (inside the same locked transaction), never changed
  afterwards. Lazy generation avoids a data migration and keeps
  non-passkey users free of it. Not the ``uuid``: the ``uuid`` is the OIDC
  ``sub`` handed to every relying party; the handle is only seen by passkey
  stores.

6.2 ``WebAuthnCredential``
~~~~~~~~~~~~~~~~~~~~~~~~~~

``passkeys/models.py``::

    class WebAuthnCredential(models.Model):
        user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE,
                                 related_name="passkeys")
        rp_id = models.CharField(max_length=255, db_index=True)
        credential_id = models.BinaryField(unique=True)
        public_key = models.BinaryField()                 # COSE-encoded, up to ~2.6 kB for ML-DSA-87
        algorithm = models.IntegerField(db_index=True)      # COSE algorithm identifier (§3.5)
        sign_count = models.PositiveBigIntegerField(default=0)
        transports = ArrayField(models.CharField(max_length=32), default=list, blank=True)
        aaguid = models.UUIDField(null=True, blank=True)
        backup_eligible = models.BooleanField(default=False)   # BE flag: synced passkey possible
        backup_state = models.BooleanField(default=False)      # BS flag: currently synced
        name = models.CharField(max_length=100)             # user-editable label
        user_name = models.CharField(max_length=255)        # WebAuthn user.name sent at registration
        created_at = models.DateTimeField(auto_now_add=True)
        last_used_at = models.DateTimeField(null=True, blank=True)

        class Meta:
            indexes = [models.Index(fields=["user", "rp_id"])]

Notes:

* ``credential_id`` uniqueness is global, not per RP ID — authenticators
  generate random IDs, and a collision indicates an attack or a bug.
* ``BinaryField`` is fine on PostgreSQL (``bytea``). Look up by
  ``credential_id=bytes_value``.
* Update ``backup_state`` on every successful login (it can change).
* ``user_name`` records the account name the authenticator stored (the alias
  the user was logged in with at registration, §7.1). It is shown in the
  dashboard so users can match server-side entries to what their device's
  passkey picker shows, and it becomes the session's login alias after a
  passkey login (§7.3).
* **Sign counter rule:** if both the stored and the received counter are
  non-zero and ``received <= stored``, reject the login and log a warning
  (possible cloned authenticator). Synced passkeys always report 0; that is
  accepted. py_webauthn performs this check given
  ``credential_current_sign_count``; verify that its behavior matches this
  rule.


7. Server flows
---------------

All endpoints live in ``passkeys/views.py`` and are wired in
``authserver/authserver/urls.py``. Protocol endpoints are JSON in, JSON out.
All are POST and CSRF-protected (JS sends the ``X-CSRFToken`` header from the
``csrftoken`` cookie / a ``{% csrf_token %}`` field). All call
``resolve_rp(request)`` first and return 404 when passkeys are unavailable on
the host.

Challenges are stored in the session under
``passkeys_registration_state`` / ``passkeys_authentication_state`` as
``{"challenge": <b64url>, "rp_id": ..., "created": <epoch>, ...}``.
``verify`` **pops** the state (single use) and rejects it if older than 5
minutes or if ``rp_id`` differs from the current request.

7.1 Login alias in the session
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The passkey's account name is the alias the user is logged in with, so the
session must remember it:

* ``SelfServiceLoginView.form_valid`` stores the submitted, normalized
  username (``form.cleaned_data["username"]``, lower-cased) in
  ``request.session["authserver_login_alias"]``.
* The passkey login (§7.3) stores the credential's ``user_name``.
* Sessions created before this change (no key) fall back to the user's
  delivery mailbox address, then to ``user.identifier``.
* Before use, re-check that the alias still belongs to the user
  (``EmailAlias`` with ``user=request.user``); if it was deleted or moved,
  use the fallback. Put this in one helper,
  ``passkeys.rp.get_login_alias(request) -> str``.

7.2 Registration (logged-in, non-staff users incl. sub-users)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Views use ``SelfServiceAccessMixin`` (rejects anonymous, service-user
sessions and staff).

``POST /passkeys/register/options/`` — body: ``{"password": "...",
"replaces": <optional pk>}``

1. **Re-authentication:** check ``hashers.check_password(password,
   request.user.password)``. On failure return 403 ``{"error": "..."}``.
   Rate limit: ``ratelimit(key='user', rate='10/h')``. This prevents a
   hijacked session from silently adding a persistent credential.
2. Enforce the limit (§3.3). With ``replaces``, the passkey must belong to the
   user and the current RP ID (else 404); it doesn't count towards the limit
   and is left out of ``exclude_credentials``, so the same store can overwrite
   it.
3. ``generate_registration_options(rp_id=rp.rp_id, rp_name=rp.rp_name,
   user_id=<user's webauthn_user_handle, generated if missing — persist it
   only in verify, keep the generated value in the session state>,
   user_name=get_login_alias(request), user_display_name=user.fullname or
   user_name, exclude_credentials=[user's credentials for rp_id],
   supported_pub_key_algs=<enabled algorithms, §3.5>,
   authenticator_selection=..., attestation=NONE, timeout=300000)``.
4. Store state (including ``user_name``, the user handle used and
   ``replaces``), return
   ``options_to_json(...)``.

``POST /passkeys/register/verify/`` — body: ``{"credential": <JSON from
browser>, "name": "<optional>"}``

1. Pop and validate state.
2. ``verify_registration_response(credential=..., expected_challenge=...,
   expected_rp_id=rp_id, expected_origin=expected_origin,
   require_user_verification=True, supported_pub_key_algs=<enabled
   algorithms>)``, then check that the key's curve matches its algorithm (§3.5).
3. Inside ``transaction.atomic()`` with ``select_for_update`` on the user:
   if ``webauthn_user_handle`` is still NULL, store the state's handle;
   if it is set and differs from the state's handle (parallel
   registration), reject. Re-check the limit, then create
   ``WebAuthnCredential``. Default ``name``: the user-supplied name if
   given, else the AAGUID lookup (``passkeys/aaguids.py``, §8.4), else
   ``"Passkey"``, suffixed with the creation date. Store the state's
   ``user_name`` and the key's algorithm on the credential. If the state has
   ``replaces``, delete that credential in the same transaction and carry over
   its name unless a new one was given. The old passkey is only deleted once
   the new one is verified.
4. ``messages.success(...)``; return ``{"redirect": get_dashboard_url("passkeys")}``.

``POST /passkeys/<int:pk>/rename/`` and ``POST /passkeys/<int:pk>/delete/``
are ordinary form posts (like the alias views), using
``get_object_or_404(WebAuthnCredential, pk=pk, user=request.user)``, and
redirect back to the passkeys tab. Deleting needs no re-authentication — the
password login always remains available.

``POST /logins/<uuid:user_id>/passkeys/<int:pk>/delete/`` — owner deletes a
sub-user's passkey: ``get_object_or_404(WebAuthnCredential, pk=pk,
user__uuid=user_id, user__namespace_alias__user=request.user)``.

7.3 Login (anonymous)
~~~~~~~~~~~~~~~~~~~~~

``POST /action/passkey/options/`` — no body.

* Rate limit ``ratelimit(key='ip', rate='30/m')``.
* ``generate_authentication_options(rp_id=rp_id, allow_credentials=[],
  user_verification=REQUIRED, timeout=300000)``; store state; return JSON.

``POST /action/passkey/verify/`` — body: ``{"credential": ..., "next": "..."}``

* Rate limit ``ratelimit(key='ip', rate='20/m')``.
* Pop and validate state.
* ``user = authenticate(request, passkey_credential=..., passkey_state=...)``
  — see §7.4. On ``None`` return 401 with a generic error ("This passkey
  could not be used to sign in.") — never reveal *why*.
* ``login(request, user, backend="passkeys.backend.PasskeyBackend")``.
* Clear ``SERVICE_USER_SESSION_KEY`` / ``SERVICE_USER_USERNAME_SESSION_KEY``
  (mirror ``SelfServiceLoginView.form_valid``).
* Set ``request.session["authserver_login_alias"]`` to the credential's
  ``user_name`` (§7.1). The backend attaches the matched credential to the
  returned user object (e.g. ``user._passkey_credential``) so the view can
  read it without a second lookup.
* Set ``request.session["authserver_login_method"] = "passkey"`` (and
  ``"password"`` in ``SelfServiceLoginView.form_valid``) for the optional
  ``amr`` claim (§10).
* Compute the redirect target exactly as ``SelfServiceLoginView`` does:
  validate ``next`` with ``url_has_allowed_host_and_scheme(next,
  allowed_hosts={request.get_host()}, require_https=True)``, fall back to the
  dashboard. Factor the shared logic into a helper used by both views rather
  than duplicating it. Return ``{"redirect": target}``.

7.4 Authentication backend
~~~~~~~~~~~~~~~~~~~~~~~~~~

``passkeys/backend.py``::

    class PasskeyBackend:
        def authenticate(self, request, passkey_credential=None, passkey_state=None, **kwargs):
            if passkey_credential is None or passkey_state is None:
                return None
            ...

Steps:

1. Parse the credential; look up ``WebAuthnCredential`` by raw ID
   (``select_related("user", "user__namespace_alias__user")``). Not found →
   ``None``.
2. ``cred.rp_id != passkey_state["rp_id"]`` or ``cred.algorithm`` is disabled
   (§3.5) → ``None`` (log the disabled algorithm at info level).
3. ``user.is_login_allowed`` (namespaces plan §5) must be True and **``user.is_staff``
   must be False** → otherwise ``None`` (log at info level).
4. If the response carries a ``userHandle``, it must equal
   ``user.webauthn_user_handle``.
5. ``verify_authentication_response(credential=..., expected_challenge=...,
   expected_rp_id=..., expected_origin=..., credential_public_key=cred.public_key,
   credential_current_sign_count=cred.sign_count, require_user_verification=True)``.
   ``InvalidAuthenticationResponse`` → ``None``.
6. Update ``sign_count``, ``backup_state``, ``last_used_at`` with
   ``save(update_fields=[...])``.
7. Return the user.

``get_user`` delegates to ``MNUser.objects.get(uuid=...)`` (same as
``MNUserAuthenticationBackend``).

Register it in ``settings.AUTHENTICATION_BACKENDS`` **after**
``mailauth.auth.MNUserAuthenticationBackend``. Since it only reacts to the
``passkey_credential`` kwarg, it never interferes with password logins,
``checkpassword``, or the admin login.


8. Frontend
-----------

8.1 Login page (``registration/login.html`` and the anonymous view of ``registration/home.html``)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

* Context flag ``passkeys_available`` (from ``resolve_rp``) added in
  ``AuthPageContextMixin.build_auth_page_context``. Render nothing new when
  False.
* The **password form stays first and unchanged in behavior.** Below it, a
  divider ("or") and a secondary button **"Sign in with a passkey"**.
* Add ``autocomplete="username webauthn"`` to the username widget in
  ``SelfServiceAuthenticationForm`` (only matters to browsers with passkey
  autofill; harmless elsewhere).
* On page load, if ``PublicKeyCredential.isConditionalMediationAvailable``
  resolves to true, start a conditional request
  (``navigator.credentials.get({mediation: "conditional", publicKey})``) so
  passkeys appear in the username field's autofill. The button triggers a
  modal request. Abort the pending conditional request (``AbortController``)
  before starting the modal one, and when the password form is submitted.
* Errors (no passkey, verification failed) are shown in the existing error
  box style; cancellation (``NotAllowedError``) shows nothing.

8.2 Dashboard
~~~~~~~~~~~~~

"Passkeys" tab (all non-staff users, including sub-users):

* Add ``DASHBOARD_TAB_PASSKEYS = "passkeys"`` to ``VALID_DASHBOARD_TABS`` and
  a tab button/panel in ``dashboard.html``. Context: **all** of the user's
  credentials, grouped by ``rp_id`` (current domain first);
  ``passkey_limit``; ``passkeys_available``; ``current_rp_id``.
* Table: name, account name (``user_name``), kind (``backup_eligible`` →
  "Synced passkey", else "Device-bound (e.g. security key)"), created, last
  used, algorithm (friendly label: "Post-quantum", "Standard" for ES384,
  "Older" for legacy ones, with the technical name as tooltip; "Switched off,
  can't be used to sign in" if disabled); per row: rename (inline form) and delete (confirm). Rename/delete
  work for every domain; adding only for the current one.
* "Add passkey" button and, secondarily, "Add security key" (same flow, but
  passes ``hints: ["security-key"]`` to steer the browser straight to the
  USB/NFC prompt where supported). Both open a small dialog asking for the
  current password and an optional name, then run the registration flow.
  Disable both with an explanatory note when the limit for the current
  domain is reached or passkeys are unavailable on this host.
* Passkeys with a legacy or disabled algorithm get a "Replace" action, which
  runs the registration flow with ``replaces``. The provider decides which
  algorithm it supports, so the new passkey may use the same one again; say so
  afterwards instead of treating it as an error. No nagging or deadlines.
* Help text, neutral and short: passkeys are optional and work alongside the
  password; register more than one (e.g. a phone and a security key); each
  password manager / device / security key holds one passkey per login;
  hardware keys need a FIDO2 PIN set; a passkey is only valid on its domain.
* If the user's passkeys for the current domain are a **single** device-bound
  one (``backup_eligible=False``), show a hint suggesting a second one. No
  other nagging.

"Logins" tab (namespace owners, namespaces plan §8): per sub-user, a collapsible list of
its passkeys (same columns, read-only except delete).

8.3 JavaScript
~~~~~~~~~~~~~~

* One static file ``authserver/authserver/static/js/passkeys.js`` (~150 lines,
  no dependencies, no build step), included only on the login page and the
  dashboard.
* Use ``PublicKeyCredential.parseCreationOptionsFromJSON`` /
  ``parseRequestOptionsFromJSON`` and ``credential.toJSON()`` when present;
  otherwise fall back to a small base64url encode/decode helper for
  ``challenge``, ``user.id``, ``excludeCredentials[].id`` and the response
  ``ArrayBuffer`` fields.
* Signal API (phase 2, feature-detected, never required): signals only reach
  the passkey store(s) available in the current browser, so send them
  **repeatedly** — on every dashboard load and after every passkey login —
  for the current RP ID:

  - ``signalAllAcceptedCredentials({rpId, userId, allAcceptedCredentialIds})``
    with the user's handle and all credential IDs for that RP ID, so stores
    hide deleted passkeys;
  - ``signalUnknownCredential({rpId, credentialId})`` when a login fails
    with an unknown credential ID (the verify endpoint returns a flag for
    this case only — no other detail).

  Do **not** call ``signalCurrentUserDetails``: it sets one name for all
  passkeys of a user handle, which would overwrite the per-alias account
  names of a user with several base aliases.
* No inline event handlers, so a CSP can be added later without changes.

8.4 AAGUID names
~~~~~~~~~~~~~~~~

``passkeys/aaguids.py``: a small vendored dict ``{UUID: "Name"}`` covering
common authenticators (YubiKey 5 series, Security Key by Yubico, iCloud
Keychain, Google Password Manager, Windows Hello, 1Password, Bitwarden,
KeePassXC, Dashlane, Proton Pass). Source: the community
``passkey-authenticator-aaguids`` list on GitHub. Only used for default
names; zero/unknown AAGUID → generic name. Do not fetch anything at runtime.


9. Admin
--------

* ``DomainAdmin`` (``authserver/mailauth/admin.py``): add a "Passkeys"
  fieldset with ``passkeys_enabled``, ``passkeys_subdomains`` and
  ``passkey_rp_name``.
* ``MNUserAdmin``: add ``max_passkeys_per_domain`` to a "Passkeys" fieldset.
* Add a ``WebAuthnCredentialInline`` (``TabularInline``) to ``MNUserAdmin``
  showing ``rp_id``, ``name``, ``user_name``, ``algorithm``, ``backup_eligible``,
  ``created_at``, ``last_used_at`` read-only; ``can_delete=True``, no add.
  This lets an administrator remove a lost authenticator for a user. Because
  ``mailauth`` must not import ``passkeys`` at module level in a way that
  creates a cycle, register the inline from ``passkeys/admin.py`` by
  re-registering ``MNUserAdmin`` with the extra inline, or have
  ``MNUserAdmin.inlines`` be extended in
  ``passkeys.apps.PasskeysConfig.ready()``. Pick whichever is simpler and
  document it in a comment.
* Management command ``passkeys algorithms``: number of passkeys and users per
  algorithm, and how many users have only legacy ones, to judge the effect
  before switching an algorithm off.
* No passkey UI for staff themselves anywhere.
* Optional: extend the ``user`` management command with
  ``max_passkeys_per_domain`` and the ``domain`` command with the three
  passkey ``Domain`` fields, for configuration-management use.


10. Optional: OIDC ``amr``
--------------------------

In ``ClientPermissionValidator.get_additional_claims``
(``authserver/mailauth/oauth2.py``) add ``"amr": ["hwk", "user"]`` when
``request.session.get("authserver_login_method") == "passkey"`` and
``["pwd"]`` otherwise (RFC 8176 values). Requires access to the Django
request/session from the oauthlib request — verify how DOT exposes it before
implementing; if not readily available, drop this section. This is purely
informational for relying parties and does not change any access decision
inside authserver.


11. Security checklist
----------------------

* ``require_user_verification=True`` on both verify calls.
* Exact expected origin; RP ID from ``Domain``; credential's stored
  ``rp_id`` must match.
* Single-use, time-limited challenges bound to the session.
* Disabled algorithms rejected at registration **and** login; the key's curve
  must match its algorithm identifier.
* Staff users, inactive users and sub-users of inactive owners rejected in
  the backend, not only in the UI.
* User handle is random and never derived from the OIDC ``sub``.
* Generic error messages on login failures; no account enumeration (empty
  ``allowCredentials``; options endpoint does not take a username).
* Rate limits on all four protocol endpoints; password re-auth before
  registration rate-limited per user.
* Registration limit and user handle assignment inside a locked
  transaction.
* Owners can only touch passkeys of their own sub-users (queryset filter on
  ``user__namespace_alias__user=request.user``).
* Service-user session markers cleared on passkey login; passkeys never
  authenticate as a service user.
* Log registration, deletion (including by owner/admin) and login events at
  info level with user identifier and credential row ID (never key
  material).
* Password login, password reset, ``checkpassword``, spapi and service users
  unchanged by this plan — verify with the existing test suites.


12. Tests (``authserver/passkeys/tests/``)
------------------------------------------

Write a small **software authenticator** test helper
(``passkeys/tests/softauthn.py``) that, given an RP ID, origin and
challenge, creates a key with ``cryptography`` (P-256 by default; also P-384,
Ed25519 and ML-DSA) and produces valid
registration (``fmt: "none"`` attestation object via ``cbor2``) and
authentication responses (authenticatorData with UP/UV/BE/BS flags and
counter, clientDataJSON, signature). Make flags, counter, origin, RP ID and
user handle overridable so negative tests are easy.

Cover at least:

1. Registration happy path; credential stored with correct ``rp_id``, flags,
   name and ``user_name`` = the alias used for the password login; a
   session without a stored alias falls back to the delivery mailbox; an
   alias deleted after login falls back too; ``rp_name`` uses
   ``passkey_rp_name`` when set, else the ``Domain`` name.
2. User handle: generated on first registration, 32 bytes, stable for later
   registrations, different from ``uuid.bytes``, different per user.
3. Registration requires correct current password; wrong password → 403;
   anonymous → redirect to login; staff → redirected to ``/admin/``;
   service-user session → logged out.
4. Limit: default 5 blocks the 6th on the same RP ID; a 6th on a *different*
   RP ID succeeds; raising ``max_passkeys_per_domain`` allows more; ``0``
   blocks registration but existing passkeys still log in.
5. ``excludeCredentials`` lists only the current RP ID's credentials of the
   current user.
6. Login happy path → session authenticated, redirect to ``next``
   (including an ``/o2/authorize/...`` target), service-user session keys
   cleared, ``authserver_login_alias`` set to the credential's
   ``user_name``.
7. Login rejected for: staff user, inactive user, sub-user of an inactive
   owner, UV flag missing, wrong origin, credential from another RP ID,
   replayed challenge, expired challenge, unknown credential, mismatching
   user handle, decreasing non-zero sign counter. Sign counter 0/0
   accepted.
8. Sub-users: can register and log in with passkeys; owner sees and can
   delete them; another main user cannot (404); owner cannot register for
   them.
9. Unsafe ``next`` (other host, ``http://``) falls back to the dashboard.
10. RP resolution (``find_passkey_domain``): passkey endpoints 404 on a
    host with no ``Domain`` and on a host whose ``Domain`` has
    ``passkeys_enabled=False``; a subdomain host resolves to an enabled
    parent only with ``passkeys_subdomains=True``; a non-enabled more
    specific ``Domain`` is skipped in favor of an enabled parent; an enabled
    more specific ``Domain`` wins over an enabled parent.
11. Rename/delete only for own credentials (404 for someone else's).
12. Dashboard lists credentials of all RP IDs grouped by domain.
13. Login page renders the passkey button only when ``passkeys_available``.
14. Algorithms: registration and login work for ML-DSA-44, ML-DSA-65,
    ML-DSA-87, ES384, EdDSA, ES256 and RS256; the options list them in the
    order of §3.5; the stored ``algorithm`` matches the key. A disabled
    algorithm is missing from the options and rejected at registration and at
    login, and works again when re-enabled. A P-256 key labelled ``ES384`` is
    rejected. Unknown names and disabling everything raise
    ``ImproperlyConfigured``.
15. Replace: works at the limit, keeps the name, deletes the old passkey only
    after successful verification, and gives 404 for someone else's passkey or
    another RP ID.
16. Existing password login tests still pass unchanged.


Phasing
-------

1. **Phase 1 (passkey MVP):** dependency, ``passkeys`` app, model +
   migrations (``max_passkeys_per_domain``, ``webauthn_user_handle``,
   ``Domain`` passkey fields), login-alias session key, ``rp.py``, backend,
   signature algorithms including the setting, "Replace" and the ``passkeys
   algorithms`` command (§3.5), the four protocol endpoints, rename/delete
   (own + owner), login button
   (modal flow only), dashboard tab, admin field + inline, tests.
2. **Phase 2:** conditional mediation (autofill) on the login page, AAGUID
   names, "Add security key" hint button, Signal API calls.
3. **Phase 3 (optional):** ``amr`` claim, management-command support for
   the passkey fields.


Differences in the implementation
---------------------------------

* **Tab (§8.2):** the "Passkeys" tab is hidden if passkeys are unavailable on the
  host and the user has none.
* **Password check (§7.2):** only wrong passwords count towards the 10 per hour,
  so users can register several passkeys in a row. All registration requests
  together are limited to 60 per hour.
* **Sign counter (§6.2):** py_webauthn follows the WebAuthn specification, which
  is stricter than the rule here: a counter that falls back to 0 is rejected too.
* **Staff (§7.4):** ``PasskeyBackend.get_user`` also ends existing passkey
  sessions of users who become staff.
* **Model (§6.2):** no separate indexes on ``rp_id`` and ``algorithm``, because no
  frequent query uses them. ``user_name`` allows 511 characters, enough for every
  alias.
* **Session (§7.3):** ``authserver_login_method`` isn't stored. Only the optional
  ``amr`` claim (§10) needs it.
* **Overlapping requests (§6.2, §7):** a challenge is removed from the session row
  under a lock, so only one request can use it. A login is rejected if the
  passkey's counter changed while it was being verified.
* **Login challenges (§7.3, §8.1):** login pages request a challenge when they're
  opened, for the autofill menu. So the session keeps one challenge per open page
  (at most 20) instead of a single one, and ``passkeys.js`` requests a new one
  before the 5 minutes are over.
* **Replacing (§3.5, §7.2, §8.2):** there is no "Replace" action. It did the same
  as deleting a passkey and adding a new one, and was hard to explain.
* **Algorithms (§3.5, §8.2):** they aren't classified as "legacy", "Older",
  "Standard" or "Post-quantum" anywhere, only listed in order of preference.
* **Passkey list (§8.2, §8.4):** instead of a friendly algorithm label, the
  dashboard shows the algorithm's name, where the passkey is stored and whether
  it's hardware-backed, as far as the browser and the authenticator report it.
  ``passkeys/aaguids.py`` (planned for phase 2) names the providers there. It
  isn't used for default names and has no security key models.
