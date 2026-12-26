import logging
from typing import Iterable, Set

from mailauth.models import MNApplication, MNUser, MNApplicationPermission


_log = logging.getLogger(__name__)


def find_missing_permissions(app: MNApplication, user: MNUser) -> Set[MNApplicationPermission]:
    """
    returns a list of ``Permission`` objects that the user doesn't have, but that the
    app requires. Consequently, if this returns an empty list, the user is authorized
    to connect to the app.
    :param app: the application in question
    :param user: the user object of this request
    :return: a list of missing permissions or an empty list if the user has all necessary permissions
    """
    reqs = set(app.required_permissions.all())

    user_permissions = user.get_all_app_permissions()

    _log.debug("combined user permissions: %s; application permissions: %s" %
               (",".join([perm.permission_name for perm in user_permissions if perm.permission_name is not None]),
                ",".join([req.permission_name for req in reqs if req.permission_name is not None])))

    missing_permissions = reqs - user_permissions.intersection(reqs)
    return missing_permissions


def format_permissions(permissions: Iterable[MNApplicationPermission]) -> str:
    return ", ".join(sorted(perm.permission_name for perm in permissions))


def log_rejection(rejected: str, app: MNApplication, user: MNUser,
                  missing_permissions: Iterable[MNApplicationPermission]) -> None:
    _log.info(
        "Rejecting %s for client %s (%s): missing permissions for user %s: %s",
        rejected, app.name, app.client_id, user.identifier, format_permissions(missing_permissions),
    )
