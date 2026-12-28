# -* encoding: utf-8 *-
import hashlib
import secrets
import uuid

from django.contrib.auth import models as auth_models, base_user
from django.conf import settings
from django.contrib.auth.hashers import make_password
from django.contrib.postgres.fields.array import ArrayField
from django.core.exceptions import ValidationError
from django.db import models, transaction
from typing import Any, Dict, Optional, Set, Iterable, List, cast, Union
from uuid import UUID

from django.db.models import Manager, Q
from django.db.models.functions import Upper
from django.db.models.signals import post_delete
from django.dispatch import receiver
from django.utils import timezone
from oauth2_provider import models as oauth2_models
from jwcrypto import jwk

#
# The data model here is:
#     - the org owns D domains
#     - a user account has 1:N email aliases
#     - 1 email alias belongs to 1 domain
#     - a user will be able to authenticate to the app using any of his aliases and his password
#     - the user 'identifier' is meaningless for authentication (except for staff)
#     - the owner of a base alias p@d owns the namespace p-*@d and can create sub-users (separate logins)
#       in it, see mailauth.namespaces
#


class PretendHasherPasswordField(models.CharField[str, str]):
    """
    This just makes sure that no mention of sha256_passlib makes it into the database, even when
    Django sidesteps the Model instance which has a property below and instantiates the Field class
    directly.
    """
    def get_prep_value(self, value: str) -> str:
        # we might get a value previously modified by the password getter below. In that case we remove
        # the unwanted prefix.
        from mailauth.auth import UnixCryptCompatibleSHA256Hasher
        if value.startswith(UnixCryptCompatibleSHA256Hasher.algorithm):
            return value[len(UnixCryptCompatibleSHA256Hasher.algorithm):]
        else:
            return value

    def value_from_object(self, obj: Any) -> str:
        from mailauth.auth import UnixCryptCompatibleSHA256Hasher
        value = super().value_from_object(obj)
        if value.startswith(UnixCryptCompatibleSHA256Hasher.algorithm):
            return value
        else:
            return "%s%s" % (UnixCryptCompatibleSHA256Hasher.algorithm, value)


class DomainManager(Manager['Domain']):
    def find_parent_domain(self, fqdn: str, require_jwt_subdomains_set: bool = True,
                           require_jwt_key: bool = False) -> 'Domain':
        req_domain = None  # type: Optional[Domain]

        # results in ['sub.example.com', 'example.com', 'com']
        parts = fqdn.split(".")
        for domainstr in [".".join(parts[r:]) for r in range(0, len(parts))]:
            try:
                req_domain = self.get(name=domainstr)
            except Domain.DoesNotExist:
                continue
            else:
                if req_domain is None or (req_domain.jwtkey == "" and require_jwt_key):
                    req_domain = None
                    continue

                if (req_domain.jwtkey is not None and req_domain.jwtkey != "") or not require_jwt_key:
                    if domainstr == fqdn or (req_domain.jwt_subdomains and require_jwt_subdomains_set):
                        break
                    elif not require_jwt_subdomains_set:
                        # we have a domain which has a jwtkey and we don't require jwt_subdomains to be True, so
                        # we return the current result
                        break
                    elif require_jwt_subdomains_set and not req_domain.jwt_subdomains:
                        # prevent the case where domainstr is the last str in parts, it matches, has a jwtkey but
                        # is not valid for subdomains. req_domain would be != None in that case and the loop would exit
                        req_domain = None
                        continue

        if req_domain is None:
            raise Domain.DoesNotExist()

        return req_domain

    def find_passkey_domain(self, fqdn: str) -> 'Domain':
        """
        The domain whose name is the WebAuthn relying party ID for logins on ``fqdn``: the most specific domain with
        passkeys enabled that is ``fqdn`` itself or a parent with ``passkeys_subdomains`` set.
        """
        parts = fqdn.split(".")
        names = [".".join(parts[r:]) for r in range(0, len(parts))]
        candidates = self.filter(Q(name=fqdn) | Q(name__in=names, passkeys_subdomains=True), passkeys_enabled=True)
        domain = max(candidates, key=lambda d: len(d.name), default=None)
        if domain is None:
            raise Domain.DoesNotExist()
        return cast(Domain, domain)


class Domain(models.Model):  # type: ignore[django-manager-missing]
    name = models.CharField(max_length=255, unique=True)
    dkimselector = models.CharField(verbose_name="DKIM DNS selector", max_length=255, null=False,
                                                      blank=True, default="default")
    dkimkey = models.TextField(verbose_name="DKIM private key (PEM)", blank=True)
    jwtkey = models.TextField(verbose_name="JWT signing key (PEM)", blank=True)
    jwt_subdomains = models.BooleanField(verbose_name="Use JWT key to sign for subdomains",
                                                              default=False)
    redirect_to = models.CharField(
        verbose_name="Redirect all mail to domain or email",
        max_length=255,
        help_text="Put a domain name here to redirect all email addresses to that domain (xyz@domain.com becomes "
                  "xyz@redirectdomain.com) or put an email address here to redirect all email to that one address "
                  "(catch-all). Leave empty for no redirection.",
        null=False, blank=True, default="")

    can_use_transactional_email = models.BooleanField(
        verbose_name="Can use transactional email relay", default=False,
        help_text="If enabled, this domain can use a transactional email relay configured in mailforwarder for "
                  "outbound, non-forwarded (non-SRS) email. This allows using SES or similar services for sending "
                  "email with higher deliverability. Please note that this flag alone is not enough, mailforwarder "
                  "and your local mail server must have the necessary configuration as well.")

    passkeys_enabled = models.BooleanField(
        verbose_name="Enable passkey login", default=False,
        help_text="Allow users to register passkeys for this domain and log in with them. Passkeys only work on the "
                  "domain they were registered for: if you disable this, or enable passkeys on a subdomain that "
                  "used this domain's passkeys before, they can't be used there until you revert the change.")
    passkeys_subdomains = models.BooleanField(
        verbose_name="Use passkeys for subdomains", default=False,
        help_text="Also use this domain's passkeys when authserver is opened on a subdomain (e.g. auth.example.com "
                  "for example.com). If you disable this, existing passkeys can't be used there until you enable it "
                  "again.")
    passkey_rp_name = models.CharField(
        verbose_name="Passkey site name", max_length=255, null=False, blank=True, default="",
        help_text="The name some devices show when creating or using a passkey. Leave empty to use the domain name.")

    objects = DomainManager()

    def __str__(self) -> str:
        return str(self.name)


class MailingList(models.Model):
    name = models.CharField("Descriptive name", max_length=255)
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL,
                              related_name="managed_mailing_lists", null=True, blank=True)
    addresses = ArrayField(models.EmailField(max_length=255))
    new_mailfrom = models.EmailField(max_length=255, null=False, blank=True, default="")

    def __str__(self) -> str:
        return str(self.name)


class EmailAlias(models.Model):
    class Meta:
        unique_together = (('mailprefix', 'domain'),)
        verbose_name_plural = "Email aliases"
        constraints = [
            # an alias belongs to a user OR is a mailing list OR is a reserved alias (neither, always blocked)
            models.CheckConstraint(
                name="emailalias_user_list_or_reserved",
                condition=(
                    Q(user__isnull=False, forward_to__isnull=True) |
                    Q(user__isnull=True, forward_to__isnull=False) |
                    Q(user__isnull=True, forward_to__isnull=True, blacklisted=True)
                ),
            ),
            # Aliases that differ only in case are the same alias. Upper() is what __iexact lookups use in
            # PostgreSQL, so they can use this constraint's index. unique_together stays for exact lookups.
            models.UniqueConstraint(
                Upper("mailprefix"), "domain",
                name="emailalias_unique_ignoring_case",
                violation_error_message="An alias with this mail prefix and domain already exists (upper and lower "
                                        "case are the same).",
            ),
        ]

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE,
                                                          related_name="aliases", null=True, blank=True)
    domain = models.ForeignKey(Domain, verbose_name="On domain",
                                                                  on_delete=models.CASCADE)
    mailprefix = models.CharField("Mail prefix", max_length=255)
    blacklisted = models.BooleanField(verbose_name="Block email", default=False, help_text="Email to this alias will be rejected.")
    forward_to = models.ForeignKey(MailingList, verbose_name="Forward to list",
                                                                   on_delete=models.CASCADE, null=True, blank=True)

    @property
    def is_reserved(self) -> bool:
        """
        A reserved alias has neither a user nor a mailing list and is always blocked. It claims a
        namespace without an owner and without a mailbox (e.g. for CI logins).
        """
        return self.user_id is None and self.forward_to_id is None

    @property
    def is_dashext(self) -> bool:
        """
        True for addresses like p-x@d, which lie in the namespace of the base alias p@d.
        """
        from mailauth import namespaces
        return namespaces.is_dashext_prefix(self.mailprefix)

    @property
    def address(self) -> str:
        return "%s@%s" % (self.mailprefix, self.domain.name if self.domain_id is not None else "")

    def clean(self) -> None:
        from mailauth import namespaces

        if self.forward_to_id is not None and self.user_id is not None:
            raise ValidationError({'forward_to': "An email alias can't be associated with a user and be a mailing list "
                                                 "at the same time"})

        if self.forward_to_id is None and self.user_id is None:
            if not self.blacklisted:
                raise ValidationError({'user': "An email alias must either be a mailing list, be associated with a "
                                               "user or be a reserved alias (no user, no mailing list and 'Block "
                                               "email' set)."})
            if not namespaces.is_base_prefix(self.mailprefix):
                raise ValidationError({'mailprefix': "Reserved aliases can't contain '-' or '+' in their mail "
                                                     "prefix."})

        if namespaces.PLUSEXT_SEPARATOR in self.mailprefix:
            raise ValidationError({'mailprefix': "'+' is not allowed in a mail prefix. Mail routing cuts addresses "
                                                 "at '+', so this alias could never receive email."})

        self._clean_namespace_membership()
        self._clean_base_alias_change()
        self._clean_delivery_mailbox_change()

    def _clean_namespace_membership(self) -> None:
        """
        Rule 2: a dashext alias p-x@d needs the base alias p@d (a user or reserved alias) and must belong
        to a sub-user of that namespace or to the namespace owner. Rule 3: a sub-user owns exactly one alias,
        a dashext alias in its namespace.
        """
        from mailauth import namespaces

        if self.domain_id is None or self.mailprefix == "":
            # field validation reports these
            return

        user = self.user if self.user_id is not None else None
        address = self.address

        if not namespaces.is_dashext_prefix(self.mailprefix):
            if user is not None and user.namespace_alias_id is not None:
                raise ValidationError({'user': "%s is a sub-user and can only own its address in the namespace of "
                                               "%s." % (user.identifier, cast(EmailAlias, user.namespace_alias).address)})
            return

        base_prefix, _ = namespaces.split_prefix(self.mailprefix)
        base = namespaces.find_base_alias(self.mailprefix, self.domain_id, exclude_pk=self.pk)
        base_address = "%s@%s" % (base_prefix, self.domain.name)
        if base is None:
            raise ValidationError({'mailprefix': "%s lies in the namespace of %s, which doesn't exist. Create the "
                                                 "base alias %s first." % (address, base_address, base_address)})

        if base.forward_to_id is not None:
            raise ValidationError({'mailprefix': "%s lies in the namespace of %s, which is a mailing list. Mailing "
                                                 "lists have no namespace." % (address, base_address)})

        if self.forward_to_id is not None:
            raise ValidationError({'forward_to': "Addresses containing '-' can't be mailing lists: mail to %s is "
                                                 "delivered to the owner of %s." % (address, base_address)})

        if user is None:
            # reserved dashext aliases are rejected in clean()
            return

        if user.namespace_alias_id is not None and user.namespace_alias_id == base.pk:
            if EmailAlias.objects.filter(user_id=user.pk).exclude(pk=self.pk).exists():
                raise ValidationError({'user': "%s is a sub-user and can only own one alias (its delivery "
                                               "mailbox)." % user.identifier})
            return

        if base.user_id is not None and base.user_id == user.pk:
            # an owner alias: a label / block switch in the user's own namespace (and a login name of the user)
            return

        if base.user_id is None:
            reason = "is a reserved namespace"
        else:
            reason = "belongs to another user"
        raise ValidationError({'user': "%s lies in the namespace of %s, which %s. Only the namespace owner or a "
                                       "sub-user of that namespace can own it." % (address, base_address, reason)})

    def _clean_base_alias_change(self) -> None:
        """
        Rule 5: a base alias can't be moved, renamed, given to another user or turned into a mailing list
        while its namespace contains sub-users or owner aliases. An admin may give a reserved alias an owner.
        """
        from mailauth import namespaces

        if self.pk is None:
            return

        old = EmailAlias.objects.filter(pk=self.pk).select_related("domain").first()
        if old is None or not namespaces.is_base_prefix(old.mailprefix):
            return

        if (old.user_id == self.user_id and old.forward_to_id == self.forward_to_id and
                old.mailprefix == self.mailprefix and old.domain_id == self.domain_id):
            return

        if (old.is_reserved and self.user_id is not None and self.forward_to_id is None and
                old.mailprefix == self.mailprefix and old.domain_id == self.domain_id):
            # assigning an owner to a reserved alias: its sub-users now belong to that owner
            return

        members = [str(a.address) for a in namespaces.namespace_aliases(old).select_related("domain")]
        members += ["%s (sub-user without address)" % u.identifier
                    for u in MNUser.objects.filter(namespace_alias_id=old.pk, delivery_mailbox__isnull=True)]
        if members:
            raise ValidationError(
                "%s can't be moved, renamed, given to another user or turned into a mailing list while its "
                "namespace contains addresses or sub-users (%s). Delete them first." %
                (old.address, ", ".join(sorted(members)))
            )

    def _clean_delivery_mailbox_change(self) -> None:
        if self.pk is None:
            return

        holders = MNUser.objects.filter(delivery_mailbox_id=self.pk)
        if self.user_id is not None:
            holders = holders.exclude(pk=self.user_id)
        holder = holders.first()
        if holder is not None:
            raise ValidationError({'user': "%s is the delivery mailbox of %s. Change that user's delivery mailbox "
                                           "first." % (self.address, holder.identifier)})

    def __str__(self) -> str:
        s = "%s@%s" % (self.mailprefix, self.domain,)
        if self.user is not None:
            s = "%s (Belongs to: %s)" % (s, self.user.identifier,)
        elif self.forward_to is not None:
            s = "%s (List: %s)" % (s, self.forward_to.name,)
        else:
            s = "%s (Reserved)" % s
        return s


class MNApplicationPermission(models.Model):
    class Meta:
        verbose_name = "application permissions"
        verbose_name_plural = "Application permissions"

    name = models.CharField("Human readable name", max_length=255, blank=True, null=False)
    permission_name = models.CharField("Permission identifier", max_length=255, blank=False, null=False, unique=True)

    def __str__(self) -> str:
        return "%s (%s)" % (self.name, self.permission_name)


class MNGroup(models.Model):
    class Meta:
        verbose_name = "OAuth2/CAS Groups"
        verbose_name_plural = "OAuth2/CAS Groups"

    name = models.CharField("Group name", max_length=255, unique=True)

    group_permissions = models.ManyToManyField(
        MNApplicationPermission,
        verbose_name="Application permissions",
        blank=True,
        help_text="Permissions for OAuth2/CAS applications",
        related_name='group_set',
        related_query_name='group',
    )

    def __str__(self) -> str:
        return self.name


class UnresolvableUserException(Exception):
    pass


class MNUserManager(base_user.BaseUserManager):
    # serializes Manager into migrations. I set this here because it's set on the default UserManager
    use_in_migrations = True

    def _create_user(self, identifier: str, fullname: str, password: Optional[str], **extrafields: Any) -> 'MNUser':
        if not identifier:
            raise ValueError("MNUserManager._create_user requires set identifier")

        user = MNUser(identifier=MNUser.normalize_username(identifier), fullname=fullname,
                      **extrafields)
        user.set_password(password)
        user.save(using=self._db)
        return user

    # create_superuser MUST require a password
    # see https://docs.djangoproject.com/en/1.10/topics/auth/customizing/#extending-the-existing-user-model
    def create_superuser(self, identifier: str, fullname: str, password: str, **extrafields: Any) -> 'MNUser':
        extrafields["is_superuser"] = True
        extrafields["is_staff"] = True
        return self._create_user(identifier, fullname, password, **extrafields)

    def create_user(self, identifier: str, fullname: str, password: Optional[str]=None, **extrafields: Any) -> 'MNUser':
        extrafields.setdefault("is_superuser", False)
        extrafields.setdefault("is_staff", False)
        return self._create_user(identifier, fullname, password, **extrafields)

    def resolve_user(self, username: str, require_active: bool = True) -> 'MNUser':
        """
        :param username: the username to find (service user name, identifier or email alias)
        :param require_active: if True, only return users that may log in right now
                               (``MNUser.is_login_allowed``)
        :raises UnresolvableUserException: When no user can be found
        :return: The user
        """
        if "@" not in username or username.count("@") > 1:
            query = (Q(user__is_active=True) if require_active else Q()) & Q(username=username)
            try:
                service_user = MNServiceUser.objects.get(query)
            except (MNServiceUser.DoesNotExist, ValidationError):
                query = (Q(is_active=True) if require_active else Q()) & Q(identifier=username)
                try:
                    user = MNUser.objects.get(query)
                except MNUser.DoesNotExist as e:
                    raise UnresolvableUserException() from e
            else:
                # It's a valid MNServiceUser
                user = service_user.user
        else:
            mailprefix, domain = username.split("@")

            try:
                Domain.objects.get(name=domain)
            except Domain.DoesNotExist as e:
                raise UnresolvableUserException() from e

            try:
                alias = EmailAlias.objects.select_related("user").get(mailprefix__iexact=mailprefix,
                                                                      domain__name=domain)
            except EmailAlias.DoesNotExist as e:
                raise UnresolvableUserException() from e

            if alias.user is None:
                raise UnresolvableUserException()

            user = alias.user

        if require_active and not user.is_login_allowed:
            raise UnresolvableUserException()

        return user


class PasswordMaskMixin:
    def _get_sha256_password(self) -> str:
        # pretend to return a Django crypt format password string
        from mailauth.auth import UnixCryptCompatibleSHA256Hasher
        attr = super().__getattribute__('password')
        if isinstance(attr, str):
            if attr.startswith(UnixCryptCompatibleSHA256Hasher.algorithm):
                return attr
            else:
                return "%s%s" % (UnixCryptCompatibleSHA256Hasher.algorithm, attr)
        return attr

    def _set_sha256_password(self, value: Any) -> None:
        # pretend to be a standard CharField
        from mailauth.auth import UnixCryptCompatibleSHA256Hasher
        if isinstance(value, str):
            if value.startswith(UnixCryptCompatibleSHA256Hasher.algorithm):
                # call superclass __setattr__ to avoid infinite recursion
                super().__setattr__('password', value[len(UnixCryptCompatibleSHA256Hasher.algorithm):])
                return
        super().__setattr__('password', value)

    # hacky hacky this will breaky at some point in the future
    # but it's the solution that allows the most code reuse from django.contrib.auth
    # without having two password columns in the database table
    def __setattr__(self, key: str, value: Any) -> None:
        if key == "password":
            self._set_sha256_password(value)
        else:
            super().__setattr__(key, value)

    def __getattribute__(self, item: str) -> Any:
        if item == "password":
            return self._get_sha256_password()
        else:
            return super().__getattribute__(item)


# mypy skips oauth2_provider, so it doesn't know the managers of MNApplication
class MNUser(base_user.AbstractBaseUser, PasswordMaskMixin,  # type: ignore[django-manager-missing]
             auth_models.PermissionsMixin):
    class Meta:
        verbose_name_plural = "User accounts"

    uuid = models.UUIDField("Shareable ID", default=uuid.uuid4, editable=False, primary_key=True)
    identifier = models.CharField("User ID", max_length=255, unique=True, db_index=True)
    password = PretendHasherPasswordField("Password", max_length=128)
    fullname = models.CharField("Full name", max_length=255)
    delivery_mailbox = models.OneToOneField(EmailAlias, on_delete=models.CASCADE, null=True, blank=True)
    namespace_alias = models.ForeignKey(
        EmailAlias, on_delete=models.CASCADE, null=True, blank=True,
        related_name="namespace_members",
        verbose_name="Namespace",
        help_text="If set, this user is a sub-user (separate login) inside the namespace of this base alias. All "
                  "mail to its address is delivered to the alias's owner, and its mail credentials open the "
                  "owner's mailbox. Deleting the base alias deletes this user.")

    pgp_key_id = models.CharField("PGP Key ID", max_length=64, blank=True, default="")
    yubikey_serial = models.CharField("Yubikey Serial", max_length=64, blank=True, default="")

    max_passkeys_per_domain = models.PositiveSmallIntegerField(
        "Max. passkeys per domain", default=5,
        help_text="How many passkeys this user can register for each domain. 0 prevents new passkeys; existing ones "
                  "keep working.")
    # Identifies the account to passkey stores. Random, because the uuid is known to every OpenID Connect client. Set
    # when the first passkey is registered and never changed.
    webauthn_user_handle = models.BinaryField(null=True, blank=True, unique=True, editable=False)

    USERNAME_FIELD = 'identifier'
    # password and USERNAME_FIELD are autoadded to REQUIRED_FIELDS.
    REQUIRED_FIELDS = ['fullname', ]

    is_staff = models.BooleanField(
        "Staff status",
        default=False,
        help_text="Designates whether the user can log into this admin site.",
    )

    is_active = models.BooleanField(
        "Active",
        default=True,
        help_text="Designates whether this user should be treated as active. "
                  "Unselect this instead of deleting accounts.",
    )

    app_permissions = models.ManyToManyField(
        MNApplicationPermission,
        verbose_name="OAuth2/CAS Application permissions",
        blank=True,
        help_text="Permissions for networkapplications",
        related_name='user_set',
        related_query_name='user',
    )

    app_groups = models.ManyToManyField(
        MNGroup,
        verbose_name="OAuth2/CAS Groups",
        blank=True,
        related_name="user_set",
        related_query_name='user',
    )

    objects = MNUserManager()

    def get_full_name(self) -> str:
        return self.fullname

    def get_short_name(self) -> str:
        return self.identifier

    @property
    def is_subuser(self) -> bool:
        return self.namespace_alias_id is not None

    @property
    def namespace_owner(self) -> Optional['MNUser']:
        """
        The owner of the namespace this sub-user lives in. None for main users and for sub-users of reserved
        aliases.
        """
        if self.namespace_alias_id is None:
            return None
        return cast(Optional[MNUser], cast(EmailAlias, self.namespace_alias).user)

    @property
    def is_login_allowed(self) -> bool:
        """
        A user may authenticate if it is active and, for sub-users, if the namespace owner (if any) is active.
        """
        if not self.is_active:
            return False
        if self.namespace_alias_id is None:
            return True
        owner = self.namespace_owner
        return owner is None or owner.is_active

    def clean(self) -> None:
        super().clean()
        from mailauth import namespaces

        errors = {}  # type: Dict[str, List[str]]

        def add_error(field: str, message: str) -> None:
            errors.setdefault(field, []).append(message)

        adding = self._state.adding
        if self.namespace_alias_id is not None:
            ns = cast(EmailAlias, self.namespace_alias)
            if not namespaces.is_base_prefix(ns.mailprefix):
                add_error('namespace_alias', "%s is not a base alias (it contains '-' or '+'). Choose the alias "
                                             "that defines the namespace." % ns.address)
            elif ns.forward_to_id is not None:
                add_error('namespace_alias', "%s is a mailing list and has no namespace." % ns.address)
            elif ns.user_id is not None:
                if ns.user_id == self.pk:
                    add_error('namespace_alias', "A user can't be a sub-user in its own namespace.")
                elif cast(MNUser, ns.user).namespace_alias_id is not None:
                    add_error('namespace_alias', "%s belongs to a sub-user. Sub-users can't have sub-users." %
                              ns.address)

            if self.is_staff or self.is_superuser:
                add_error('is_staff', "Sub-users can't be staff users or superusers.")

            if not adding:
                own_aliases = list(EmailAlias.objects.filter(user_id=self.pk).select_related("domain"))
                if len(own_aliases) > 1:
                    add_error('namespace_alias', "Sub-users can only own one alias (their delivery mailbox). This "
                                                 "user owns %s." % ", ".join(sorted(a.address for a in own_aliases)))
                for alias in own_aliases:
                    base_prefix, ext = namespaces.split_prefix(alias.mailprefix)
                    if ext is None or base_prefix.lower() != ns.mailprefix.lower() or alias.domain_id != ns.domain_id:
                        add_error('namespace_alias', "%s is not in the namespace of %s." % (alias.address, ns.address))

            if self.delivery_mailbox_id is not None:
                dm = cast(EmailAlias, self.delivery_mailbox)
                base_prefix, ext = namespaces.split_prefix(dm.mailprefix)
                if dm.user_id != self.pk:
                    add_error('delivery_mailbox', "The delivery mailbox must be an alias owned by this user.")
                elif ext is None or base_prefix.lower() != ns.mailprefix.lower() or dm.domain_id != ns.domain_id:
                    add_error('delivery_mailbox', "A sub-user's delivery mailbox must be an address in the "
                                                  "namespace of %s (e.g. %s-name@%s)." %
                              (ns.address, ns.mailprefix, ns.domain.name))
        else:
            mailbox = self.delivery_mailbox if self.delivery_mailbox_id is not None else None
            if mailbox is not None and not namespaces.is_base_prefix(mailbox.mailprefix):
                add_error('delivery_mailbox', "A user's delivery mailbox must be a base alias (without '-' or '+'). "
                                              "To log in with %s, create a sub-user for it." % mailbox.address)

            if not adding:
                for alias in EmailAlias.objects.filter(user_id=self.pk, mailprefix__contains="-"):
                    base = namespaces.get_base_alias(alias)
                    if base is None or base.user_id != self.pk:
                        add_error('namespace_alias', "%s is not in one of this user's namespaces." % alias.address)

        if errors:
            raise ValidationError(errors)

    def _get_own_app_permissions(self) -> Set[MNApplicationPermission]:
        return set(MNApplicationPermission.objects.filter(
            models.Q(user=self) | models.Q(group__user=self)
        ).distinct())

    def get_all_app_permissions(self) -> Set[MNApplicationPermission]:
        """
        The effective permissions of this user: direct permissions and permissions via groups. For sub-users,
        these are intersected with the namespace owner's permissions, so revoking a permission from the owner
        also revokes it from all their sub-users.
        """
        user_permissions = self._get_own_app_permissions()
        owner = self.namespace_owner
        if owner is not None:
            user_permissions &= owner._get_own_app_permissions()
        return user_permissions

    def get_identity_claims(self) -> Dict[str, Any]:
        """
        The claims that id tokens and the user info endpoint have in common.
        """
        now = int(timezone.now().timestamp())
        return {
            "sub": str(self.uuid),
            "email": cast(EmailAlias, self.delivery_mailbox).address,
            "groups": [str(g.name) for g in self.get_effective_app_groups()],
            "email_verified": True,
            "scopes": self.get_all_app_permission_strings(),
            "nbf": now - 5,
            "exp": now + 3600,
        }

    def get_effective_app_groups(self) -> List[MNGroup]:
        """
        The groups this user is a member of. For sub-users, only groups the namespace owner is a direct member
        of are effective.
        """
        groups = list(self.app_groups.all())
        owner = self.namespace_owner
        if owner is not None:
            owner_group_ids = set(owner.app_groups.values_list("pk", flat=True))
            groups = [g for g in groups if g.pk in owner_group_ids]
        return groups

    def get_ineffective_app_permissions(self) -> Set[MNApplicationPermission]:
        """
        Permissions assigned to this sub-user (directly or via groups) that have no effect because the
        namespace owner doesn't have them.
        """
        return self._get_own_app_permissions() - self.get_all_app_permissions()

    def get_ineffective_app_groups(self) -> List[MNGroup]:
        effective = set(g.pk for g in self.get_effective_app_groups())
        return [g for g in self.app_groups.all() if g.pk not in effective]

    def get_all_app_permission_strings(self) -> List[str]:
        return cast(List[str], [p.permission_name for p in self.get_all_app_permissions()])

    def has_app_permission(self, perm: str) -> bool:
        return perm in self.get_all_app_permission_strings()

    def has_app_permissions(self, perms: Iterable[str]) -> bool:
        return set(self.get_all_app_permission_strings()).issuperset(set(perms))

    @property
    def id(self) -> UUID:
        return self.uuid

    @property
    def is_anonymous(self) -> bool:  # type: ignore[override]
        return self.uuid == "00000000-0000-0000-0000-000000000001"

    @staticmethod
    def get_anonymous_user() -> 'MNUser':
        anon = MNUser()
        anon.uuid = "00000000-0000-0000-0000-000000000001"
        anon.identifier = "anonymous"
        return anon


@receiver(post_delete, sender=EmailAlias)
def delete_owner_aliases_with_base_alias(sender: Any, instance: EmailAlias, **kwargs: Any) -> None:
    """
    Deleting a base alias deletes its owner's aliases in its namespace (owner aliases). Sub-users are
    deleted through the ``namespace_alias`` foreign key's CASCADE.
    """
    from mailauth import namespaces

    if instance.user_id is None or not namespaces.is_base_prefix(instance.mailprefix):
        return

    namespaces.owner_aliases(instance).delete()


class MNServiceUser(PasswordMaskMixin, models.Model):
    """
    Service users are usernames and passwords that alias a valid user. This is useful when usernames
    and passwords must be shared with a service that doesn't support OAuth2/OpenID connect or requires
    the Resource Owner flow, but isn't always used from a trustworthy client.
    """
    class Meta:
        verbose_name = "Service User"
        verbose_name_plural = "Service Users"

    user = models.ForeignKey(MNUser, on_delete=models.CASCADE, null=False, blank=False)
    username = models.CharField("Username", default=uuid.uuid4, max_length=64)
    password = PretendHasherPasswordField("Password", max_length=128)
    description = models.CharField(max_length=255, blank=True, null=False, default='')

    def set_password(self, raw_password: str) -> None:
        self.password = make_password(raw_password)

    def clean(self) -> None:
        # use user_id instead of self.user to avoid an ObjectDoesNotExist exception when self.user is None
        if self.user_id is not None and self.user.delivery_mailbox is None:
            raise ValidationError("Service users can only be added for users with a delivery mailbox")

    def __str__(self) -> str:
        return "%s (%s)" % (self.username, self.user.identifier,)


class EmailAgentAuthTokenManager(Manager["EmailAgentAuthToken"]):
    @staticmethod
    def hash_token(raw_token: str) -> str:
        return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    def get_by_raw_token(
        self,
        raw_token: str,
        *,
        lock_for_update: bool = False,
    ) -> Optional["EmailAgentAuthToken"]:
        raw_token = raw_token.strip()
        if not raw_token:
            return None

        queryset = self.select_related("creator")
        if lock_for_update:
            queryset = queryset.select_for_update()

        try:
            return queryset.get(token_digest=self.hash_token(raw_token))
        except self.model.DoesNotExist:
            return None

    def issue_token(self, creator: MNUser, token_bytes: int = 16) -> tuple["EmailAgentAuthToken", str]:
        raw_token = secrets.token_hex(token_bytes)
        token = self.model(
            creator=creator,
            token=raw_token,
            token_digest=self.hash_token(raw_token),
            token_hint=raw_token[:12],
        )
        token.full_clean()
        token.save()
        return token, raw_token

    def check_token(self, raw_token: str) -> Optional["EmailAgentAuthToken"]:
        token = self.get_by_raw_token(raw_token)
        if token is None or token.burned or not token.creator.is_login_allowed:
            return None
        return token

    @transaction.atomic
    def burn_token(self, raw_token: str) -> Optional["EmailAgentAuthToken"]:
        token = self.get_by_raw_token(raw_token, lock_for_update=True)
        if token is None:
            return None

        if not token.burned:
            token.burn()
        return token

    @transaction.atomic
    def validate_and_burn(self, raw_token: str) -> Optional["EmailAgentAuthToken"]:
        token = self.get_by_raw_token(raw_token, lock_for_update=True)
        if token is None:
            return None

        # tokens of users who may not log in (inactive, or a sub-user of an inactive owner) are rejected but not
        # burned, so they work again if the user is reactivated
        if token.burned or not token.creator.is_login_allowed:
            return None

        token.burn()
        return token


class EmailAgentAuthToken(models.Model):
    class Meta:
        ordering = ("-created_at",)
        verbose_name = "Email Agent Auth Token"
        verbose_name_plural = "Email Agent Auth Tokens"

    creator = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="email_agent_auth_tokens",
    )
    token = models.CharField(max_length=32, editable=False, blank=True, default="")
    token_digest = models.CharField(max_length=64, unique=True, editable=False, db_index=True)
    token_hint = models.CharField(max_length=12, editable=False)
    burned = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    used_at = models.DateTimeField(null=True, blank=True)

    objects = EmailAgentAuthTokenManager()

    def burn(self) -> bool:
        if self.burned:
            return False

        self.burned = True
        self.used_at = timezone.now()
        self.save(update_fields=["burned", "used_at"])
        return True

    def __str__(self) -> str:
        return f"{self.creator.identifier} / {self.token_hint}"


class MNApplication(oauth2_models.AbstractApplication):
    """
    Add permissions to applications. They are permissions that applications are *allowed to request
    as scopes*.
    """

    class Meta:
        verbose_name_plural = "OAuth2 Applications"

    pkce_enforced = models.BooleanField(
        "PKCE Required",
        default=True,
    )

    required_permissions = models.ManyToManyField(
        MNApplicationPermission,
        verbose_name="required permissions",
        blank=True,
        help_text="Permissions required for this application",
        related_name='application_set',
        related_query_name='application',
    )

    domain = models.ForeignKey(Domain, on_delete=models.DO_NOTHING, null=True,
                               help_text="To enable OpenID Connect, the application must "
                                         "be connected to (and served under) a domain instance "
                                         "with a JWT signing key or a parent domain with a "
                                         "JWT signing key and subdomain signing turned on.")

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)

    @property
    def jwk_key(self) -> Union[jwk.JWK, None]:
        dom = self.domain
        if self.domain and not self.domain.jwtkey:
            dom = Domain.objects.find_parent_domain(self.domain.name, True, True)

        if dom and dom.jwtkey:
            key = jwk.JWK.from_pem(dom.jwtkey.encode('utf-8'))
            return key
        return None

    @property
    def algorithm(self) -> str:
        # force RSA, we don't want to use HMACs
        return self.RS256_ALGORITHM
