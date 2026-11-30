import logging
from collections import OrderedDict
from typing import Tuple, Dict, Optional

from django.contrib.auth import hashers
from django.core.exceptions import ValidationError
from django.http import HttpRequest
from django.utils.translation import gettext_lazy as _

from mailauth import namespaces
from mailauth.models import Domain, EmailAlias, MNUser, MNServiceUser
# noinspection PyUnresolvedReferences
from passlib.hash import sha256_crypt


_log = logging.getLogger(__name__)


class UnixCryptCompatibleSHA256Hasher(hashers.BasePasswordHasher):
    """
    This uses passlib to implement a Django password hasher that encodes passwords using
    the Debian mkpasswd supported "lowest common denominator but still secure" password
    storage algorithm SHA256_crypt. **Unlike** Django's hashers, however, this hasher
    stores the password string in modular crypt format, this way making the database
    entry compatible with other tools reading directly from the database.
    """

    # double the default
    rounds = 1070000  # type: int
    # algorithm must be non-empty for hackish compatibility with django.contrib.auth.hashers so
    # identify_hasher can find us
    algorithm = "sha256_passlib"  # type: str

    def _split_encoded(self, encoded: str) -> Tuple[int, str, str]:
        _, five, rounds, salt, hash = encoded.split("$")

        if five != "5":
            raise ValueError("Not a SHA256 crypt hash %s" % encoded)

        if not rounds.startswith("rounds="):
            raise ValueError("Rounds parameter not found or garbled %s" % encoded)

        roundcount = int(rounds[len("rounds="):])

        return roundcount, salt, hash

    def salt(self) -> str:
        """
        Generates a cryptographically secure nonce salt in ASCII
        """
        return super().salt()[0:16]

    def verify(self, password: str, encoded: str) -> bool:
        """
        Checks if the given password is correct
        """
        # we get passed the value modified by the password getter in MNUser, so we need to remove
        # the fake algorithm identification string
        if encoded.startswith(self.algorithm):
            encoded = encoded[len(self.algorithm):]
        return sha256_crypt.verify(password, encoded)

    def decode(self, encoded: str) -> Dict[str, str]:
        """
        Return a decoded database value.

        The result is a dictionary and should contain `algorithm`, `hash`, and
        `salt`. Extra keys can be algorithm specific like `iterations` or
        `work_factor`.
        """
        _, salt, hash = self._split_encoded(encoded)
        return {
            "algorithm": self.algorithm,
            "hash": hash,
            "salt": salt,
        }

    def encode(self, password: str, salt: str) -> str:
        """
        Creates an encoded database value

        The result is normally formatted as "algorithm$salt$hash" and
        must be fewer than 128 characters.
        """
        return sha256_crypt.encrypt(password, salt=salt, rounds=UnixCryptCompatibleSHA256Hasher.rounds)

    def safe_summary(self, encoded: str) -> Dict[str, str]:
        """
        Returns a summary of safe values

        The result is a dictionary and will be used where the password field
        must be displayed to construct a safe representation of the password.
        """
        roundcount, salt, hash = self._split_encoded(encoded)
        return OrderedDict([
            (_('algorithm'), self.algorithm),
            (_('iterations'), str(roundcount)),
            (_('salt'), hashers.mask_hash(salt)),
            (_('hash'), hashers.mask_hash(hash)),
        ])

    def must_update(self, encoded: str) -> bool:
        return False

    def harden_runtime(self, password: str, encoded: str) -> None:
        """
        Bridge the runtime gap between the work factor supplied in `encoded`
        and the work factor suggested by this hasher.

        Taking PBKDF2 as an example, if `encoded` contains 20000 iterations and
        `self.iterations` is 30000, this method should run password through
        another 10000 iterations of PBKDF2. Similar approaches should exist
        for any hasher that has a work factor. If not, this method should be
        defined as a no-op to silence the warning.
        """
        roundcount, salt, hash = self._split_encoded(encoded)
        extra_rounds = UnixCryptCompatibleSHA256Hasher.rounds - roundcount
        if extra_rounds > 0:
            sha256_crypt.encrypt(password, salt=salt, rounds=extra_rounds)


class MNUserAuthenticationBackend(object):
    def authenticate(self, request: HttpRequest, username: str=None, password: str=None) -> Optional[MNUser]:
        # the argument names must be 'username' and 'password' because the authenticator interface is tightly coupled
        # to the parameter names between login forms and authenticators

        if username is None or password is None:
            return None

        user = None  # type: Optional[MNUser]
        tocheck_password = None  # type: Optional[str]
        # Rule 9 of the namespaces model: dashext addresses are only login names of sub-users. A login that
        # breaks it fails exactly like a wrong password (we still run the password hasher).
        valid_login_name = True
        if "@" not in username or username.count("@") > 1:
            try:
                service_user = MNServiceUser.objects.select_related("user").get(username=username)
            except (MNServiceUser.DoesNotExist, ValidationError):
                try:
                    user = MNUser.objects.get(identifier=username)
                except MNUser.DoesNotExist:
                    _log.debug("No user found %s for identifier login", username)
                    return None

                # if the user is a staff user, they may also log in using their identifier
                if not user.is_staff:
                    _log.debug("Must provide an email address. %s is not an email address", username)
                    return None

                _log.debug("User %s is staff, allowing identifier login", username)
                tocheck_password = user.password
            else:
                # It's a valid MNServiceUser
                _log.debug("Logging in service user %s as %s", service_user.username, service_user.user.identifier)
                tocheck_password = service_user.password
                user = service_user.user
        else:
            _log.debug("logging in email alias %s", username)
            mailprefix, domain = username.split("@")

            if Domain.objects.filter(name=domain).count() == 0:
                _log.debug("Domain %s does not exist", domain)
                return None

            try:
                alias = EmailAlias.objects.select_related("user").get(mailprefix__iexact=mailprefix,
                                                                      domain__name=domain)
            except EmailAlias.DoesNotExist:
                return None

            if alias.user is None:
                _log.debug("Alias %s does not belong to a user", username)
                return None

            user = alias.user
            tocheck_password = user.password
            valid_login_name = namespaces.is_valid_login_alias(alias)

        if user is None or tocheck_password is None or not hashers.check_password(password, tocheck_password):
            _log.debug("Incorrect password for %s", username)
            return None

        if not valid_login_name:
            _log.debug("%s is not a valid login name (dashext address that is not a sub-user's address)", username)
            return None

        if not user.is_login_allowed:
            _log.debug("User %s (or its namespace owner) is deactivated", user.identifier)
            return None

        return user

    def get_user(self, user_id: str) -> Optional[MNUser]:
        try:
            user = MNUser.objects.select_related("namespace_alias__user").get(uuid=user_id)
        except MNUser.DoesNotExist:
            return None
        # end existing sessions of deactivated users and of sub-users of deactivated owners
        return user if user.is_login_allowed else None
