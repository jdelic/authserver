Implementation plan: dashext namespaces and sub-users (user-model refactor)
===========================================================================

:Date: 2026-11-30
:Status: IMPLEMENTED (phases 1 and 2)
:Revised: 2026-12-02 — rules 8 and 9 removed (see "Removed rules" in §3)

This plan makes ownership of dashext addresses (``p-x@d``) explicit: the
owner of a base alias ``p@d`` owns the namespace ``p-*@d`` and can create
**sub-users** — separate logins — inside it. It is a **prerequisite** for
the passkey plan (``.agent-docs/passkeys/implementation-plan.rst``), because
passkeys are bound to logins. It can ship on its own.

This document is written so that an implementer with **no prior context** can
execute it. Read sections 1–4 before touching any code. Section references
(§n) point into this document.


Decisions confirmed by Jonas
----------------------------

* Every **base alias** ``p@d`` (prefix without ``-`` or ``+``) owned by an
  ``MNUser`` U makes U the **namespace owner** of ``p-*@d``.
* Inside their namespace, an owner can create **sub-users**: separate
  ``MNUser`` logins (e.g. ``jonas-failsafe@d``) that hold their own
  password, app permissions/groups, service users and passkeys.
* **Mail to any address in the namespace always routes to the owner**
  (this is already what mail routing does today; the plan makes it the
  ownership rule). The owner therefore receives sub-users' password-reset
  mail and can always take over a sub-user — this is intended.
* Nobody can create aliases or sub-users in **another user's** namespace.
* Owners may grant a sub-user only app permissions / groups **the owner has**
  (admins remain unrestricted in the Django admin).
* Sub-users' IMAP/SMTP credentials (and those of their service users)
  **open the owner's mailbox** — a sub-user is a mail delegate of the owner.
* **Every alias of a user is a login name of that user**, as today,
  including dashext aliases the user owns (owner aliases). If a user wants a
  *separate* login (own password, permissions, passkeys) under a dashext
  address, they create a sub-user for it.
* **Lifecycle: CASCADE.** A sub-user hangs off the base alias that defines
  its namespace. Deleting that base alias — or its owner, which deletes the
  owner's aliases — deletes every sub-user in the namespace. Moving or
  renaming a base alias stays blocked while sub-users exist. Deactivating
  the owner is the non-destructive way to suspend all sub-users.
* **No grandfathering.** A single atomic migration links existing dashext
  logins to their namespace where that is unambiguous (claiming a missing
  base as a blacklisted **reserved alias**). Any other row that violates
  the rules makes the migration **fail with an error** listing each row
  and how to fix it; nothing is changed until the data is clean. A
  pre-upgrade check finds these rows before deploying.
* **Owners may hold dashext aliases in their own namespace**, blacklisted
  or not. Such an alias changes nothing for mail except its own
  ``blacklisted`` flag (block a leaked ``p-x@d``) and works as a label; like
  every alias it is a login name of its owner (``blacklisted`` blocks mail,
  not logins). A main user's ``delivery_mailbox`` must be a base alias.
* **``authserver_get_credentials`` returns credentials, the caller decides
  what they are good for.** Both variants return a row for every active
  ``MNUser`` behind the given alias or service user name; the two-argument
  variant only adds the permission check. Which variant a mail server calls
  (with or without a permission) and what it does with a row whose
  ``primary_alias`` is ``NULL`` is the caller's decision, not authserver's.
  There is no separate "mailbox access" flag.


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
  it routes to the owner of ``jonas@d``. This plan turns this existing behavior
  into an explicit ownership model. **Mail routing code does not change.**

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

    envdir <envdir> django-admin test authserver.tests mailauth.tests

  where the envdir sets ``DJANGO_SETTINGS_MODULE=authserver.settings``,
  ``DATABASE_NAME/USER/PASSWORD=authtest``, ``DATABASE_PARENTROLE=authtest``,
  ``SECRET_KEY``. Also run ``mypy`` (``mypy.ini`` at repo root); CI checks it.

* **Dependencies are pinned** in ``requirements.txt`` (read by ``setup.py``).


2. Terminology
--------------

* **Extension separators:** ``-`` (dashext) and ``+`` (plusext). Mail
  routing splits at the first ``-`` (after converting it to ``+``) or ``+``.
* **Base alias:** an ``EmailAlias`` whose ``mailprefix`` contains neither
  ``-`` nor ``+``.
* **Namespace** of a base alias ``p@d``: all addresses ``p-<ext>@d`` and
  ``p+<ext>@d``.
* **Reserved alias:** an ``EmailAlias`` with neither ``user`` nor
  ``forward_to``, always ``blacklisted`` (enforced by a database
  ``CheckConstraint``, §4). It claims a namespace without an
  owner and without a mailbox (e.g. ``ci@maurus.net`` for CI logins
  ``ci-reg-*@maurus.net``). Mail to it and to its namespace is rejected.
* **Namespace owner:** the ``MNUser`` that owns the base alias. Namespaces
  of reserved aliases have no owner and are managed by admins only.
* **Main user:** an ``MNUser`` with ``namespace_alias IS NULL`` (all users
  today).
* **Sub-user:** an ``MNUser`` with ``namespace_alias`` set to a base alias;
  its owner is ``namespace_alias.user`` and its login address is a dashext
  alias in that base alias's namespace.
* **Owner alias:** a dashext alias owned by the namespace owner itself
  (e.g. ``jonas-shop@d`` owned by ``jonas``). Mail to it goes to the owner
  anyway; if it is ``blacklisted``, mail to that exact address is rejected
  (``authserver_resolve_alias`` checks the exact alias's ``blacklisted``
  flag before normalizing). It is a label / block switch and, like every
  alias, a login name of the owner — not a separate login.

3. Rules
--------

1. ``+`` is not allowed in any ``EmailAlias.mailprefix`` (mail routing cuts
   at ``+``, so such an alias could never receive mail).
2. An alias with ``-`` in its prefix (a **dashext alias** ``p-x@d``) may only
   exist if the base alias ``p@d`` exists on the same domain, the base is a
   **user** alias or a **reserved** alias (not a mailing list), and the
   dashext alias is either

   - owned by a **sub-user whose ``namespace_alias`` is that base alias**,
     or
   - an **owner alias**: owned by the base alias's user, blacklisted or
     not (not possible under a reserved base, which has no user).

   Consequently:

   - dashext aliases are never mailing lists;
   - nobody can create a dashext alias in someone else's namespace;
   - a main user's ``delivery_mailbox`` must be a **base** alias (a
     dashext delivery mailbox would give the user a Dovecot mailbox via
     ``authserver_iterate_users`` that never receives mail).

   ``p`` is everything before the **first** ``-`` (``a-b-c@d`` belongs to
   ``a@d``), matching mail routing.
3. A sub-user:

   - has ``namespace_alias`` pointing to a base alias owned by a **main
     user**, or to a reserved alias (one level only; a sub-user cannot own
     sub-users);
   - is never ``is_staff`` or ``is_superuser``;
   - owns **exactly one** ``EmailAlias``, which is its ``delivery_mailbox``
     and is a dashext alias in its owner's namespace (relaxable later if
     needed);
   - cannot create aliases, mailing lists or sub-users.
4. Only the namespace owner (self-service) or an admin creates, edits and
   deletes sub-users.
5. **Lifecycle is CASCADE.** Deleting a base alias deletes all sub-users in
   its namespace. Deleting a main user deletes its aliases
   (``EmailAlias.user`` is already CASCADE) and therefore all its
   sub-users. Deleting a sub-user deletes its alias, service users,
   passkeys and OAuth tokens. A base alias **cannot be moved or renamed**
   (``user``, ``mailprefix`` or ``domain`` changed) while sub-users exist
   under it — otherwise the sub-users, including access to the mailbox,
   would silently pass to whoever owns the alias next. Exception: an admin
   may give a **reserved** alias an owner (it then becomes a normal user
   alias, ``blacklisted`` stays as set); the admin form shows a warning
   naming the sub-users that will now belong to that owner.
6. A sub-user can only authenticate (password, passkey, service user,
   spapi, checkpassword) while **both** the sub-user and its owner (if
   any) are active. Deactivating the owner is the non-destructive
   alternative to deletion.
7. Mail routing is unchanged: everything in the namespace is delivered to
   the owner of the base alias.

**Removed rules** (revision of 2026-12-02; the numbers are not reused):

* *Former rule 8* ("sub-users get mail credentials for the owner's mailbox
  only through the permission-checked ``authserver_get_credentials``
  variant; sub-users of reserved aliases get no mail credentials"). It made
  the two ``authserver_get_credentials`` variants disagree based on an
  assumption about which one the caller *should* use. Both variants now
  return the same rows, the two-argument variant filtered by permission;
  sub-users still map to the owner's mailbox (§6).
* *Former rule 9* ("a dashext address logs in only as the sub-user whose
  delivery mailbox it is; owner aliases are never logins", checked at login
  time in every path). Logins resolve an alias to the user it belongs to,
  as before this plan; the cross-row rules (2, 3) are enforced by
  validation and ``namespaces check`` (§10) reports drift.

4. Data model and validation
----------------------------

``MNUser`` (``authserver/mailauth/models.py``)::

    namespace_alias = models.ForeignKey(
        "EmailAlias", on_delete=models.CASCADE, null=True, blank=True,
        related_name="namespace_members",
        verbose_name="Namespace",
        help_text="If set, this user is a sub-user (separate login) inside the namespace "
                  "of this base alias. All mail to its address is delivered to the alias's "
                  "owner, and its mail credentials open the owner's mailbox. Deleting the "
                  "base alias deletes this user.")

    @property
    def is_subuser(self) -> bool: ...      # namespace_alias_id is not None

    @property
    def namespace_owner(self) -> Optional["MNUser"]: ...   # namespace_alias.user (None if reserved)

``EmailAlias`` — no new field. Add a property and a database constraint
that, for the first time, enforces the existing "user **or** mailing list"
invariant in PostgreSQL and admits reserved aliases as the only third
state::

    @property
    def is_reserved(self) -> bool: ...     # user_id is None and forward_to_id is None

    class Meta:
        constraints = [
            models.CheckConstraint(
                name="emailalias_user_list_or_reserved",
                condition=(
                    Q(user__isnull=False, forward_to__isnull=True)
                    | Q(user__isnull=True, forward_to__isnull=False)
                    | Q(user__isnull=True, forward_to__isnull=True, blacklisted=True)
                ),
            ),
        ]

(``condition=`` — the pinned Django 6.1 no longer accepts ``check=``.)

The FK points at the **base alias**, not at the owning ``MNUser``, because
the namespace *is* the base alias: an owner with ``jonas@d`` and
``info@d`` has two namespaces, and deleting ``info@d`` must remove exactly
the ``info-*@d`` sub-users. Plain Django cascades then cover every
deletion path (including ``QuerySet.delete()``), and the admin's delete
confirmation page lists the affected sub-users automatically. No signals
are needed.

Note the cascade chain this creates together with the existing
``MNUser.delivery_mailbox`` O2O (``on_delete=CASCADE``): deleting a main
user's **delivery alias** already deletes that user today, and now also
every sub-user in all of that user's namespaces.

New module ``authserver/mailauth/namespaces.py`` with the single source of
truth for prefix parsing, used by models, forms, views and the check
command::

    def split_prefix(mailprefix: str) -> tuple[str, Optional[str]]
        # "jonas-shop" -> ("jonas", "shop"); "jonas" -> ("jonas", None)
    def get_base_alias(alias: EmailAlias) -> Optional[EmailAlias]
    def is_in_namespace(alias_or_prefix, domain, owner: MNUser) -> bool
    def owner_base_aliases(owner: MNUser) -> QuerySet[EmailAlias]

Validation:

* ``EmailAlias.clean`` (extend the existing method): the existing "exactly
  one of ``user`` / ``forward_to``" check gains the reserved case
  (neither set) with the same conditions as the ``CheckConstraint`` plus:
  base prefix only (no ``-`` / ``+``), admins only (self-service never
  creates reserved aliases). Rules 1 and 2. Also,
  when an existing **base** alias changes ``user``, ``mailprefix`` or
  ``domain`` (compare against the DB row), reject if
  ``namespace_members`` exist (rule 5).
* Deletion needs no validation: it cascades (rule 5).
* ``MNUser.clean``: rule 3 (``namespace_alias`` is a base alias owned by a
  main user, sub-user is not staff/superuser, delivery mailbox is a dashext
  alias under ``namespace_alias``, no other aliases). Main users: dashext
  aliases only in their own namespaces, ``delivery_mailbox`` is a base
  alias (rule 2, checked from the user side too so the admin shows the
  error on the right form).
* The cross-row rules (2, 3) have **no database constraints**; ``manage.py
  namespaces check`` (§10) detects drift.

Migration: a single atomic ``mailauth`` migration (§10) that adds
``MNUser.namespace_alias``, migrates the data and adds the
``CheckConstraint``.

Check every place that assumes ``EmailAlias.user`` or ``forward_to`` is set
(``__str__``, admin list columns, self-service alias lists, mailing-list
code, ``authserver_get_alias``) and make it handle reserved aliases. Part
B adds its fields in a later migration.

5. Authentication paths
-----------------------

One check applies everywhere a user is resolved for authentication:

* **Owner must be active** (rule 6): ``MNUser.is_login_allowed``
  (``is_active and (namespace_alias is None or
  namespace_alias.user is None or namespace_alias.user.is_active)``).

An email login name resolves to the user its ``EmailAlias`` belongs to,
whatever kind of alias it is (base alias, owner alias or a sub-user's
address); aliases without a user (mailing lists, reserved aliases) are no
logins.

Use it in:

* ``MNUserAuthenticationBackend.authenticate`` (``mailauth/auth.py``) — for
  alias logins, service-user logins and staff identifier logins;
* ``MNUserManager.resolve_user`` when ``require_active=True``;
* ``UserLoginAPIView`` / ``checkpassword`` (via the above);
* ``EmailAgentAuthToken`` validation if it checks ``is_active`` (verify);
* the passkey plan's ``PasskeyBackend`` (``is_login_allowed`` only — the login name
  there is the credential, not an alias);
* the spapi SQL (§6).

Existing sessions are not terminated by the deploy; they expire normally.

No other login behavior changes: sub-users log in with their dashext address
through the existing exact-match lookup. OIDC claims stay as they are —
``sub`` = sub-user's ``uuid``, ``email`` = the sub-user's dashext address
(mail to it reaches the owner, which is intended).

6. spapi changes
----------------

In ``mailauth/management/commands/spapi.py``:

* ``authserver_get_credentials(email)`` and
  ``authserver_get_credentials(email, required_permission)`` resolve a
  login identically; the two-argument variant only adds the permission
  check. Each returns a row for every **active** ``MNUser`` (rule 6: the
  owner of a sub-user must be active, too) with a non-empty password
  behind the given alias or service user name:

  - ``password`` is the user's (or its service user's) own;
  - ``primary_alias`` is the delivery mailbox the login maps to: a main
    user's own delivery mailbox, a sub-user's **owner's** delivery mailbox
    (sub-users and their service users are mail delegates of the owner);
  - ``primary_alias`` is ``NULL`` if there is no such mailbox (a main user
    without delivery mailbox, a sub-user of a reserved alias). The row is
    still returned; whether it is usable is up to the caller. (This also
    drops the ``primary_alias IS NULL`` filter the two-argument variant had
    before this plan.)

  The permission variant checks the **sub-user's** permissions
  (``authserver_check_user_permission`` with the sub-user's id).
  Suggested SQL shape: ``LEFT JOIN mailauth_emailalias AS "ns" ON "ns".id =
  "user".namespace_alias_id``, then ``LEFT JOIN mailauth_mnuser AS "owner"``
  with ``"owner".uuid = CASE WHEN "user".namespace_alias_id IS NULL THEN
  "user".uuid ELSE "ns".user_id END`` and ``LEFT JOIN`` the primary alias
  from ``"owner".delivery_mailbox_id``.
* ``authserver_iterate_users()``: exclude sub-users
  (``"user".namespace_alias_id IS NULL``) — they have no mailbox of their
  own, listing them would create phantom mailboxes.
* ``authserver_resolve_alias`` and the forwarder: **no change** to how
  addresses are routed.
* All functions match mail prefixes ignoring upper/lower case, like the web
  login and the forwarder.
* **Pre-existing issue to verify (separate commit):** in the one-argument
  ``authserver_get_credentials(email)`` the password query for ``@``
  addresses has no ``"user".is_active=TRUE`` filter and the final check only
  tests ``password``, so an inactive user seems to get a credential row
  (with ``primary_alias`` NULL). The two-argument variant filters correctly.
  Write a failing test in ``test_spapi.py`` first; if confirmed, add the
  ``is_active`` filter. Do **not** add a ``primary_alias IS NULL`` check:
  a row without delivery mailbox is valid (see above).

7. Permissions for sub-users
----------------------------

* Self-service: the owner can set a sub-user's ``app_permissions`` and
  ``app_groups``. Offered choices and validation:

  - permissions: ``owner.get_all_app_permissions()`` (direct + via groups);
  - groups: groups the owner is a direct member of (``owner.app_groups``).

  Server-side validation rejects anything outside these sets (never trust
  the submitted choices).
* Django admin: unrestricted (admins may grant anything).
* A sub-user's effective permissions and groups are its own intersected with
  its owner's, in Python and in ``authserver_check_user_permission``. Removing
  a permission from the owner therefore also removes it from the sub-users.

8. Self-service UI
------------------

For **main users** (non-staff):

* ``EmailAliasCreateForm``: reject prefixes containing ``+``. Allow
  prefixes containing ``-`` only under one of the user's own base aliases
  (owner alias). The form explains that such an address is a label / can
  be blocked, mail to it reaches the user anyway, and it is **not** a
  separate login — with a link to the "Logins" tab for that.
* New dashboard tab **"Logins"** (``DASHBOARD_TAB_SUBUSERS = "logins"``):

  - only namespaces of the user's own base aliases appear (never
    reserved ones);
  - list sub-users grouped by base alias: address, full name, active,
    permissions/groups, number of passkeys;
  - create: pick one of the owner's base aliases + extension (validated
    ``[a-z0-9._]`` — no ``-`` or ``+`` inside the extension), full name.
    If the owner already has an owner alias at that address, **reject**
    ("You already use this address; delete the alias first.") — moving it
    would also move its ``blacklisted`` state onto the new login's own
    address;
    a password is generated and shown **once** (reuse ``generate_password``
    from ``mailauth/forms.py`` and the service-user pattern);
  - reset password (generate + show once), activate/deactivate, edit
    permissions (§7), delete (confirm; cascades the sub-user's alias,
    service users, passkeys, tokens);
  - view and delete the sub-user's passkeys (passkey plan).

  All views: ``get_object_or_404(MNUser, pk=...,
  namespace_alias__user=request.user)``.
* **Deleting an alias** that is a base alias with sub-users (or the user's
  delivery mailbox, which deletes the user itself — existing behavior)
  goes through a confirmation page listing everything that will be deleted
  (sub-users and their passkeys/service users). Use
  ``django.contrib.admin.utils.NestedObjects`` or an explicit query to
  build the list. Without confirmation, nothing is deleted. If something
  was added to the list since it was shown, it has to be confirmed again.
  ``emailalias remove`` works the same way.
* Editing a base alias with sub-users (prefix/domain change) is rejected by
  ``EmailAlias.clean`` (rule 5); show the error.

For **sub-users**:

* Hide the "Aliases", "Mailing lists" and "Logins" tabs and reject the
  corresponding POST views (new mixin check ``request.user.is_subuser``).
* Keep "Service users", "Email agent tokens" and (passkey plan) "Passkeys".
* Show a short note: "This login belongs to <owner address>. Mail to this
  address is delivered to that account."

Staff users keep using the admin; sub-users of staff are created there.

9. Admin and management commands
--------------------------------

* ``MNUserAdmin``: add ``namespace_alias`` (autocomplete, limited to base
  user aliases of main users) to the "Personal info" fieldset; show the
  namespace in ``list_display`` and a ``list_filter`` ("is sub-user"). Add a
  read-only list of the user's sub-users (via its base aliases'
  ``namespace_members``) on the owner.
* ``EmailAliasAdmin`` / ``DomainAdmin``: nothing beyond model validation.
  The admin's standard delete confirmation already lists cascaded
  sub-users; verify that in a test. Deleting a ``Domain`` cascades through
  its aliases as before — now including sub-users.
* ``user`` management command: add an option to set/clear
  ``namespace_alias`` (validated via ``full_clean``).
* ``EmailAliasAdmin``: allow creating reserved aliases (no user, no
  mailing list, "Block email" forced on); assigning an owner to a reserved
  alias with sub-users shows the rule-5 warning.
* ``emailalias`` command: no change beyond validation (already calls
  ``full_clean``).

10. Existing data and migration
-------------------------------

There is no grandfathering. The migration fixes what it can decide on its
own and **fails** on everything else, so the rules hold for every row from
the first release on and no exemption code is needed anywhere.

Cases of existing rows (checked in this order):

a) dashext alias whose base alias does not exist;
b) dashext alias owned by a different user than the base owner;
c) dashext alias owned by the base owner itself (valid owner alias,
   unless it is that user's ``delivery_mailbox``);
d) dashext alias that is a mailing list;
e) ``+`` in prefix;
f) alias with neither ``user`` nor ``forward_to`` (invalid today, only
   possible through raw SQL or bulk updates);
g) aliases that differ only in upper/lower case;
h) alias with both ``user`` and ``forward_to`` (like f, only possible
   through raw SQL or bulk updates).

**Migration** (one ``mailauth`` migration, ``atomic=True``; PostgreSQL DDL
is transactional, so a failure leaves the database exactly as before):

1. ``AddField`` ``MNUser.namespace_alias``.
2. ``RunPython`` on historical models, with its **own copy** of the
   prefix-splitting logic (migrations must not import
   ``mailauth.namespaces``):

   - **a → reserved base + link** if every alias in the
     ``(base prefix, domain)`` group is the ``delivery_mailbox`` and only
     alias of a non-staff, non-superuser ``MNUser``: create the base as a
     reserved alias (``blacklisted=True``) and set the users'
     ``namespace_alias``. Mail behavior is identical:
     ``authserver_resolve_alias`` treats a blacklisted base exactly like a
     missing one, and ``redirect_to`` is evaluated before the normalized
     blacklist check. Users keep ``uuid``, password, permissions and
     Docker registry access. (``ci-reg-*@maurus.net`` → reserved
     ``ci@maurus.net``; ``nomad-deploy@maurus.net`` → reserved
     ``nomad@maurus.net``.)
   - **b → link** if the dashext alias is the ``delivery_mailbox`` and only
     alias of a non-staff, non-superuser ``MNUser`` and the base is a user
     alias of a main user. (``jonas-failsafe@maurus.net`` → namespace
     ``jonas@maurus.net``.)
   - **g: aliases that differ only in case** → blocking. Namespace matching
     ignores case, and the ``emailalias_unique_ignoring_case`` constraint
     rejects such aliases from this release on. Prefixes are compared by
     the database's ``UPPER()``, exactly like the constraint does.
   - **c** → nothing to do; it is a valid owner alias — unless it is the
     owner's ``delivery_mailbox`` (blocking, see below).
   - **f with** ``blacklisted=True`` and a base prefix → nothing to do; it
     is now a valid reserved alias.
   - **Everything else** (a/b rows not meeting the conditions, c that is
     the delivery mailbox, d, e, f not blacklisted, h) is collected. If the collection
     is non-empty, raise an exception whose message lists every row with
     its case and the fix, which is always possible **with the currently
     installed version** (admin or ``emailalias`` command):

     - c as delivery mailbox: set the user's delivery mailbox to the base
       alias (only a person can decide which mailbox to keep);
     - d: delete the alias; if it was ``blacklisted``, re-create it owned
       by the base owner (owner alias with "Block email");
     - e: delete or rename the alias (mail to it is undeliverable today);
     - a/b with several aliases or staff: move the extra aliases away or
       use a non-staff user;
     - f: assign a user or mailing list, set "Block email", or delete;
     - h: assign the alias to either the user or the mailing list.

   - Print a summary of reserved aliases created and users linked, naming
     for each linked user whose mailbox its mail credentials will open
     after the migration (the owner's, §6; none for reserved aliases).
   - For each user linked to an owner, also list the permissions and groups it
     loses because the owner doesn't have them, by name and id, and that the
     owner can now manage (reset, deactivate, delete) the login.
3. ``AddConstraint`` ``emailalias_user_list_or_reserved`` and
   ``emailalias_unique_ignoring_case``.

Reverse: remove the constraints, clear ``namespace_alias``, remove the field.
All reserved aliases are kept: the ones the forward step created can't be told
apart from the ones that existed before, and they don't change mail routing.

**Pre-upgrade check.** If code is deployed before ``migrate`` succeeds, the
new code runs against the old schema. So find blocking rows first:

* ``manage.py namespaces check --pre-upgrade`` from the new release reads
  only columns that exist before the migration and prints exactly what
  the migration would do and which rows would block it; exit status
  non-zero if any would. Run it after installing the package and before
  ``migrate``, or run the equivalent SQL below on the old version.
* Deploy order: install package → ``namespaces check --pre-upgrade`` →
  ``migrate`` → ``spapi install`` → restart. Document this in the release
  notes.

After the migration, ``manage.py namespaces check`` (no flag) reports drift
(rows violating rules 1–3 that bulk updates or raw SQL created) and
exits non-zero if it finds any. There is no ``fix`` command: every
remediation is an ordinary admin edit.

11. Tests
---------

``authserver/mailauth/tests/test_namespaces.py`` (plus additions to
``test_spapi.py`` and ``authserver/tests/test_views.py``):

1. ``split_prefix`` incl. multiple dashes and ``+``.
2. ``EmailAlias`` validation: ``+`` rejected; dashext without base rejected;
   dashext under a mailing-list base rejected; dashext owned by a main user
   rejected; dashext owned by a sub-user of a *different* owner rejected;
   valid sub-user alias accepted.
3. Lifecycle: deleting a non-delivery base alias deletes exactly its
   sub-users (not the owner, not sub-users under the owner's other base
   aliases); deleting the owner's delivery alias deletes the owner and all
   its sub-users; deleting the owner deletes all its sub-users; deleting a
   sub-user deletes its alias, service users and passkeys; the same via
   ``QuerySet.delete()``. Moving/renaming a base alias with sub-users is
   rejected; allowed once they are gone.
4. ``MNUser`` validation: ``namespace_alias`` must be a base alias of a
   main user; sub-user not staff; exactly one alias, under
   ``namespace_alias``.
5. Auth: sub-user password login works; fails when sub-user or owner is
   inactive; same for the sub-user's service users and ``checkpassword``.
   An owner alias logs in as the owner (login form, ``checkpassword``,
   ``resolve_user``); an alias moved to another user by
   ``QuerySet.update`` logs in as that user.
6. spapi: ``get_credentials`` for a sub-user and for its service user
   returns the owner's delivery mailbox from **both** variants (the
   two-argument one only with the sub-user's permission); inactive owner or
   sub-user → no row from either variant; an owner alias returns the
   owner's row; a user without delivery mailbox and a sub-user of a
   reserved alias get a row with ``primary_alias`` ``NULL`` from both
   variants; ``iterate_users`` excludes sub-users; mail routing tests
   unchanged.
7. Self-service: owner creates/edits/deletes sub-users only in own
   namespace; cannot create one under someone else's base alias (404/400);
   permission grants limited to owner's set (forged POST rejected);
   ``EmailAliasCreateForm`` rejects ``+`` and ``-`` outside the user's own
   namespaces; creating a sub-user at an address the owner already holds
   as owner alias is rejected; sub-users see no alias /
   mailing-list / logins tabs and their POST views are rejected; deleting
   a base alias with sub-users shows the confirmation listing them.
8. ``namespaces check`` reports drift; ``--pre-upgrade`` reports the same
   blocking rows and planned actions as the migration, using only the old
   schema. Owner aliases: owner can create, block/unblock and delete them
   in self-service; nobody can create one in another user's namespace;
   mail to a blacklisted one is rejected, to an unblocked one delivered to
   the owner; a main user's delivery mailbox cannot be a dashext alias.
   ``CheckConstraint`` rejects a row with neither user nor list
   unless ``blacklisted``.
9. **Data migration** (``django-test-migrations`` style or a
   ``MigrationExecutor`` test): with fixtures for every case — a (several
   ``ci-reg-*`` users, no ``ci@``) → reserved ``ci@`` created and users
   linked, same ``uuid``; b (``jonas-failsafe``) → linked; c (blacklisted
   or not) → untouched; blacklisted orphan f → reserved. Then one fixture
   per blocking case (a-group containing a staff user, c as delivery
   mailbox, d, e, f not blacklisted): the migration raises, the
   message names the row and its fix, and the database is unchanged
   (no column, no constraint, no reserved alias). After a successful
   migration, every pre-existing login (form, ``checkpassword``, both
   spapi variants) behaves as before, except linked sub-users in the
   spapi variants (owner's mailbox, or ``NULL`` for reserved aliases, §6),
   and ``authserver_resolve_alias`` returns the
   same result for every fixture address as before. Reverse migration
   keeps the original rows and all reserved aliases.
10. Reserved aliases: self-service cannot create them; mail to them and
    their namespace is rejected; their sub-users log in to the web/OIDC
    and Docker registry and get spapi rows with ``primary_alias`` ``NULL``.


Phasing
-------

1. **Phase 1:** ``namespaces.py``, ``namespace_alias`` field + migration,
   ``namespaces check``, validation for new/changed rows, auth-path owner
   checks, spapi changes (+ the
   separate ``is_active`` fix if confirmed), admin changes, reserved
   aliases, owner aliases, the migration with ``--pre-upgrade`` check,
   tests. Deploy order as in §10.
2. **Phase 2:** self-service "Logins" tab (create/edit/delete sub-users,
   permission subset), ``EmailAliasCreateForm`` restrictions, sub-user
   dashboard restrictions, owner aliases in self-service.


Open questions
--------------

* **Migration coverage (§10).** Run the diagnostic SQL below against
  production before implementing, to see which rows the migration would
  fix (expected: ``ci-reg-*`` and ``nomad-deploy`` → reserved base + link;
  ``jonas-failsafe`` → link) and which would block it::

    SELECT a.mailprefix || '@' || d.name AS alias, a.user_id, a.forward_to_id,
           a.blacklisted, b.id AS base_id, b.user_id AS base_owner
    FROM mailauth_emailalias a JOIN mailauth_domain d ON d.id = a.domain_id
    LEFT JOIN mailauth_emailalias b ON b.domain_id = a.domain_id
         AND b.mailprefix = split_part(a.mailprefix, '-', 1)
    WHERE a.mailprefix LIKE '%-%' OR a.mailprefix LIKE '%+%'
       OR (a.user_id IS NULL AND a.forward_to_id IS NULL);
* **Sub-users with more than one alias** (rule 3 currently says exactly
  one). Relax later if a use case appears.
