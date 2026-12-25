import argparse

import sys
from django.core.management.base import BaseCommand, CommandParser
from typing import Any, Sequence

from django.db import connection, transaction
from django.db.backends.utils import CursorWrapper


class Command(BaseCommand):
    requires_migrations_checks = True

    spapi_signatures = [
        "authserver_check_domain(varchar)",
        "authserver_resolve_alias(varchar, boolean)",
        "authserver_get_credentials(varchar)",
        "authserver_get_credentials(varchar, varchar)",
        "authserver_iterate_users()"
    ]

    @transaction.atomic
    def _install(self, **options: Any) -> None:
        # Mail prefixes are matched ignoring case, with UPPER() like Django's __iexact lookups, so the queries use
        # the index of the emailalias_unique_ignoring_case constraint.
        cur = connection.cursor()  # type: CursorWrapper
        cur.execute("""
            CREATE OR REPLACE FUNCTION authserver_get_alias(in_mailprefix varchar, in_domain_name varchar)
                              RETURNS TABLE (id integer, user_id uuid, domain_id integer,
                                             forward_to_id integer, mailprefix varchar, blacklisted boolean) AS $$
            BEGIN
                RETURN QUERY SELECT "alias".id, "alias".user_id, "alias".domain_id,
                                     "alias".forward_to_id, "alias".mailprefix, "alias".blacklisted
                    FROM
                        mailauth_emailalias AS "alias",
                        mailauth_domain AS "domain"
                    WHERE
                        "alias".domain_id="domain".id AND
                        UPPER("alias".mailprefix)=UPPER(in_mailprefix) AND
                        "domain".name=in_domain_name;
            END;
            $$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;
            REVOKE EXECUTE ON FUNCTION authserver_get_alias(varchar, varchar) FROM PUBLIC;
            CREATE OR REPLACE FUNCTION authserver_resolve_alias(email varchar,
                                                                resolve_to_virtmail boolean DEFAULT FALSE)
                              RETURNS TABLE (alias varchar) AS $$
            DECLARE
                user_mailprefix varchar;
                user_domain varchar;
                original_mailprefix varchar;
                primary_email varchar;
                the_alias record;
                the_domain record;
            BEGIN
                SELECT split_part(email, '@', 1) INTO user_mailprefix;
                SELECT split_part(email, '@', 2) INTO user_domain;
                original_mailprefix := user_mailprefix;

                SELECT * INTO the_alias FROM
                        authserver_get_alias(original_mailprefix, user_domain);

                IF the_alias.blacklisted IS TRUE THEN
                    RETURN;
                END IF;

                -- handle dashext by resolving it to plusext
                IF position('-' in user_mailprefix) > 0 THEN
                    user_mailprefix := split_part(user_mailprefix, '-', 1) || '+' ||
                                       split_part(user_mailprefix, '-', 2);
                END IF;

                -- handle plusext by cutting it and querying aliases
                IF position('+' in user_mailprefix) > 0 THEN
                    user_mailprefix := split_part(user_mailprefix, '+', 1);
                END IF;

                SELECT domain.* INTO the_domain FROM
                        mailauth_domain AS "domain"
                    WHERE
                        "domain".name=user_domain;

                IF the_domain.redirect_to IS NOT NULL AND the_domain.redirect_to != '' THEN
                    IF resolve_to_virtmail IS TRUE THEN
                        RETURN QUERY SELECT 'virtmail'::varchar;
                        RETURN;
                    ELSE
                        IF position('@' in the_domain.redirect_to) > 0 THEN
                            RETURN QUERY SELECT the_domain.redirect_to::varchar;
                            RETURN;
                        ELSE
                            RETURN QUERY SELECT ('@' || the_domain.name)::varchar;
                            RETURN;
                        END IF;
                    END IF;
                END IF;

                -- block if the normalized alias is explicitly blacklisted
                SELECT * INTO the_alias FROM
                        authserver_get_alias(user_mailprefix, user_domain);

                IF the_alias.blacklisted IS TRUE THEN
                    RETURN;
                END IF;

                IF NOT FOUND THEN
                    RETURN;
                END IF;

                -- check for mailing lists (foreign keys to mailauth_mailinglist)
                IF the_alias.forward_to_id IS NOT NULL THEN
                    IF resolve_to_virtmail IS TRUE THEN
                        RETURN QUERY SELECT 'virtmail'::varchar;
                        RETURN;
                    ELSE
                        RETURN QUERY SELECT unnest(addresses) FROM mailauth_mailinglist WHERE
                                        id=the_alias.forward_to_id;
                        RETURN;
                    END IF;
                END IF;

                SELECT primary_alias.mailprefix || '@' || primary_domain.name INTO primary_email FROM
                        mailauth_emailalias AS "primary_alias",
                        mailauth_domain AS "primary_domain",
                        mailauth_mnuser AS "user"
                    WHERE
                        "primary_alias".user_id="user".uuid AND
                        "primary_domain".id="primary_alias".domain_id AND
                        "user".delivery_mailbox_id="primary_alias".id AND
                        "user".uuid=the_alias.user_id AND
                        "user".is_active=TRUE;

                IF UPPER(primary_email) = UPPER(email) AND resolve_to_virtmail IS TRUE THEN
                    RETURN QUERY SELECT 'virtmail'::varchar;  -- primary email aliases are directed to delivery
                    RETURN;
                ELSE
                    IF primary_email IS NULL THEN
                        RETURN;
                    ELSE
                        RETURN QUERY SELECT primary_email;
                        RETURN;
                    END IF;
                END IF;
            END;
            $$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;
            REVOKE EXECUTE ON FUNCTION authserver_resolve_alias(varchar, boolean) FROM PUBLIC;
        """)
        # Credential lookups for Dovecot/OpenSMTPD. A login (service user name or email alias) resolves to the
        # MNUser it belongs to ("user"); both variants return a row for every active user with a password, the
        # two-argument variant additionally checks the user's permission. primary_alias is the delivery mailbox
        # the login maps to and may be NULL: for main users it's their own delivery mailbox, sub-users
        # ("user".namespace_alias_id set) map to their namespace owner's delivery mailbox ("owner"). Sub-users of
        # reserved aliases have no owner, so their primary_alias is NULL. Whether a row without primary_alias
        # is usable is up to the caller.
        credential_joins = """
                        LEFT JOIN mailauth_emailalias AS "ns" ON "ns".id="user".namespace_alias_id
                        LEFT JOIN mailauth_mnuser AS "owner" ON "owner".uuid=(
                            CASE WHEN "user".namespace_alias_id IS NULL THEN "user".uuid ELSE "ns".user_id END)
                        LEFT JOIN mailauth_emailalias AS "primary_alias"
                            ON "primary_alias".id="owner".delivery_mailbox_id
                        LEFT JOIN mailauth_domain AS "primary_domain" ON "primary_domain".id="primary_alias".domain_id
        """
        # MNUser.is_login_allowed: the user and its namespace owner (if any) must be active
        credential_conditions = """
                        "user".is_active=TRUE AND
                        ("owner".uuid IS NULL OR "owner".is_active=TRUE)
        """
        cur.execute("""
            CREATE OR REPLACE FUNCTION authserver_user_has_own_permission(in_user_id uuid, in_permission varchar)
                RETURNS boolean AS $$
            BEGIN
                RETURN EXISTS(
                    SELECT 1
                    FROM mailauth_mnapplicationpermission AS "permission"
                    WHERE
                        "permission".permission_name=in_permission AND
                        (
                            EXISTS(
                                SELECT 1
                                FROM mailauth_mnuser_app_permissions AS "user_permission"
                                WHERE
                                    "user_permission".mnuser_id=in_user_id AND
                                    "user_permission".mnapplicationpermission_id="permission".id
                            ) OR EXISTS(
                                SELECT 1
                                FROM
                                    mailauth_mnuser_app_groups AS "user_group",
                                    mailauth_mngroup_group_permissions AS "group_permission"
                                WHERE
                                    "user_group".mnuser_id=in_user_id AND
                                    "group_permission".mngroup_id="user_group".mngroup_id AND
                                    "group_permission".mnapplicationpermission_id="permission".id
                            )
                        )
                );
            END;
            $$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;
            REVOKE EXECUTE ON FUNCTION authserver_user_has_own_permission(uuid, varchar) FROM PUBLIC;
            -- a sub-user's effective permissions are its own permissions intersected with its namespace
            -- owner's (mirrors MNUser.get_all_app_permissions)
            CREATE OR REPLACE FUNCTION authserver_check_user_permission(in_user_id uuid, in_permission varchar)
                RETURNS boolean AS $$
            DECLARE
                owner_id uuid;
            BEGIN
                SELECT "ns".user_id INTO owner_id
                    FROM mailauth_mnuser AS "user", mailauth_emailalias AS "ns"
                    WHERE "user".uuid=in_user_id AND "ns".id="user".namespace_alias_id;

                IF owner_id IS NOT NULL AND
                        authserver_user_has_own_permission(owner_id, in_permission) IS NOT TRUE THEN
                    RETURN FALSE;
                END IF;

                RETURN authserver_user_has_own_permission(in_user_id, in_permission);
            END;
            $$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;
            REVOKE EXECUTE ON FUNCTION authserver_check_user_permission(uuid, varchar) FROM PUBLIC;
            CREATE OR REPLACE FUNCTION authserver_get_credentials(email varchar)
                RETURNS TABLE (username varchar, password varchar, primary_alias varchar) AS $$
            DECLARE
                user_mailprefix varchar;
                user_domain varchar;
                password varchar;
                primary_alias varchar;
            BEGIN
                IF position('@' in email) = 0 THEN
                    SELECT "service_user".password,
                           "primary_alias".mailprefix || '@' || "primary_domain".name
                        INTO password, primary_alias
                    FROM
                        mailauth_mnserviceuser AS "service_user"
                        JOIN mailauth_mnuser AS "user" ON "user".uuid="service_user".user_id
                        {joins}
                    WHERE
                        "service_user".username=email AND
                        {conditions};

                    IF password IS NULL OR password = '' THEN
                        RETURN;
                    ELSE
                        RETURN QUERY SELECT email, password, primary_alias;
                        RETURN;
                    END IF;
                END IF;

                SELECT split_part(email, '@', 1) INTO user_mailprefix;
                SELECT split_part(email, '@', 2) INTO user_domain;
                SELECT "user".password,
                       "primary_alias".mailprefix || '@' || "primary_domain".name
                    INTO password, primary_alias
                FROM
                    mailauth_emailalias AS "alias"
                    JOIN mailauth_domain AS "domain" ON "domain".id="alias".domain_id
                    JOIN mailauth_mnuser AS "user" ON "user".uuid="alias".user_id
                    {joins}
                WHERE
                    UPPER("alias".mailprefix)=UPPER(user_mailprefix) AND
                    "domain".name=user_domain AND
                    {conditions};

                IF password IS NULL OR password = '' THEN
                    RETURN;
                ELSE
                    RETURN QUERY SELECT email, password, primary_alias;
                    RETURN;
                END IF;
            END;
            $$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;
            REVOKE EXECUTE ON FUNCTION authserver_get_credentials(varchar) FROM PUBLIC;
            CREATE OR REPLACE FUNCTION authserver_get_credentials(email varchar, required_permission varchar)
                RETURNS TABLE (username varchar, password varchar, primary_alias varchar) AS $$
            DECLARE
                user_mailprefix varchar;
                user_domain varchar;
                user_id uuid;
                password varchar;
                primary_alias varchar;
            BEGIN
                -- the permission check uses the user's effective permissions (for sub-users intersected with
                -- their namespace owner's)
                IF position('@' in email) = 0 THEN
                    SELECT "service_user".password,
                           "primary_alias".mailprefix || '@' || "primary_domain".name,
                           "user".uuid
                        INTO password, primary_alias, user_id
                    FROM
                        mailauth_mnserviceuser AS "service_user"
                        JOIN mailauth_mnuser AS "user" ON "user".uuid="service_user".user_id
                        {joins}
                    WHERE
                        "service_user".username=email AND
                        {conditions};

                    IF password IS NULL OR password = '' OR
                            authserver_check_user_permission(user_id, required_permission) IS NOT TRUE THEN
                        RETURN;
                    ELSE
                        RETURN QUERY SELECT email, password, primary_alias;
                        RETURN;
                    END IF;
                END IF;

                SELECT split_part(email, '@', 1) INTO user_mailprefix;
                SELECT split_part(email, '@', 2) INTO user_domain;
                SELECT "user".password,
                       "user".uuid,
                       "primary_alias".mailprefix || '@' || "primary_domain".name
                    INTO password, user_id, primary_alias
                FROM
                    mailauth_emailalias AS "alias"
                    JOIN mailauth_domain AS "domain" ON "domain".id="alias".domain_id
                    JOIN mailauth_mnuser AS "user" ON "user".uuid="alias".user_id
                    {joins}
                WHERE
                    UPPER("alias".mailprefix)=UPPER(user_mailprefix) AND
                    "domain".name=user_domain AND
                    {conditions};

                IF password IS NULL OR password = '' OR
                        authserver_check_user_permission(user_id, required_permission) IS NOT TRUE THEN
                    RETURN;
                ELSE
                    RETURN QUERY SELECT email, password, primary_alias;
                    RETURN;
                END IF;
            END;
            $$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;
            REVOKE EXECUTE ON FUNCTION authserver_get_credentials(varchar, varchar) FROM PUBLIC;
        """.format(joins=credential_joins, conditions=credential_conditions))
        cur.execute("""
            CREATE OR REPLACE FUNCTION authserver_check_domain(domain varchar) RETURNS varchar AS $$
            DECLARE
                ret varchar;
            BEGIN
                SELECT name INTO ret FROM mailauth_domain WHERE name=domain;
                RETURN ret;
            END;
            $$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;
            REVOKE EXECUTE ON FUNCTION authserver_check_domain(varchar) FROM PUBLIC;
        """)
        cur.execute("""
            CREATE OR REPLACE FUNCTION authserver_iterate_users()
                RETURNS TABLE (userid varchar) AS $$
            BEGIN
                RETURN QUERY SELECT ("alias".mailprefix || '@' || "domain".name)::varchar AS userid FROM
                        mailauth_mnuser AS "user",
                        mailauth_domain AS "domain",
                        mailauth_emailalias AS "alias"
                    WHERE
                        "alias".id="user".delivery_mailbox_id AND
                        "domain".id="alias".domain_id AND
                        "user".is_active=TRUE AND
                        -- sub-users have no mailbox of their own
                        "user".namespace_alias_id IS NULL;
                RETURN QUERY SELECT ('@' || "domain".name)::varchar AS userid FROM
                        mailauth_domain AS "domain"
                    WHERE
                        "domain".redirect_to<>'';
                RETURN;
            END;
            $$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;
            REVOKE EXECUTE ON FUNCTION authserver_iterate_users() FROM PUBLIC;
        """)

        self._report_access()

    def _report_access(self) -> None:
        with connection.cursor() as cur:
            cur.execute("""
                SELECT "role".rolname, COUNT(DISTINCT "proc".oid)
                    FROM pg_proc AS "proc"
                        CROSS JOIN LATERAL aclexplode("proc".proacl) AS "acl"
                        JOIN pg_roles AS "role" ON "role".oid="acl".grantee
                    WHERE "proc".oid=ANY(%s::regprocedure[]) AND "acl".privilege_type='EXECUTE' AND
                          "acl".grantee<>"proc".proowner
                    GROUP BY "role".rolname ORDER BY "role".rolname
            """, [self.spapi_signatures])
            roles = cur.fetchall()

        complete = [name for name, count in roles if count == len(self.spapi_signatures)]
        partial = [name for name, count in roles if count != len(self.spapi_signatures)]
        if complete:
            self.stderr.write("Database users with access to the stored procedure API: %s" % ", ".join(complete))
        if partial:
            self.stderr.write(self.style.WARNING(
                "Database users with access to only some of the functions: %s" % ", ".join(partial)))
        if not roles:
            self.stderr.write(self.style.WARNING(
                "No database user has been granted access to the stored procedure API. Mail servers can't use it until "
                "you run 'spapi grant <database user>'."))

    def _check_install(self, **options: Any) -> None:
        q = ""
        for ix, sig in enumerate(self.spapi_signatures):
            q += "to_regprocedure('{fnsig}') IS NOT NULL AS a{count}{comma}".format(
                    fnsig=sig, count=ix, comma="," if ix < len(self.spapi_signatures) - 1 else "")

        cur = connection.cursor()  # type: CursorWrapper
        cur.execute("""
            SELECT {query}
        """.format(query=q))
        res = cur.fetchone()
        if all(res):
            self.stderr.write(self.style.SUCCESS("SPAPI is installed."))
        else:
            self.stderr.write(self.style.ERROR("SPAPI is NOT installed."))
            sys.exit(1)

    def _check_user(self, user: str, **options: Any) -> None:
        # has_function_privilege() would also be true if everyone can execute the functions
        with connection.cursor() as cur:
            cur.execute("""
                SELECT bool_and(EXISTS(
                        SELECT 1 FROM aclexplode(COALESCE("proc".proacl, acldefault('f', "proc".proowner))) AS "acl"
                            WHERE "acl".privilege_type='EXECUTE' AND "acl".grantee<>0 AND
                                  pg_has_role(%s, "acl".grantee, 'USAGE')))
                    FROM pg_proc AS "proc" WHERE "proc".oid=ANY(%s::regprocedure[])
            """, [user, self.spapi_signatures])
            has_access = cur.fetchone()[0]

        if has_access:
            self.stderr.write(self.style.SUCCESS("User {user} has access to the stored procedure API.".format(
                user=user
            )))
        else:
            self.stderr.write(self.style.ERROR("User {user} does NOT have access to the stored procedure API.".format(
                user=user
            )))
            sys.exit(1)

    def _grant(self, user: Sequence[str], **options: Any) -> None:
        cur = connection.cursor()  # type: CursorWrapper
        for u in user:
            for sig in self.spapi_signatures:
                cur.execute("""
                    GRANT EXECUTE ON FUNCTION {fnsignature} TO "{username}";
                """.format(fnsignature=sig, username=u))

    def _revoke(self, user: Sequence[str], **options: Any) -> None:
        cur = connection.cursor()  # type: CursorWrapper
        for u in user:
            for sig in self.spapi_signatures:
                cur.execute("""
                    REVOKE EXECUTE ON FUNCTION {fnsignature} FROM "{username}";
                """.format(fnsignature=sig, username=u))

    def add_arguments(self, parser: CommandParser) -> None:
        class SubCommandParser(CommandParser):
            def __init__(self, **kwargs: Any) -> None:
                super().__init__(**kwargs)

        subparsers = parser.add_subparsers(
            dest='scmd',
            title="subcommands",
            parser_class=SubCommandParser
        )  # type: argparse._SubParsersAction

        inst_sp = subparsers.add_parser("install", help="Create stored procedure API in the database")
        grant_sp = subparsers.add_parser("grant", help="Grant access to the stored procedure API to a database user")
        grant_sp.add_argument(
            "user", nargs="+",
            help="The names of the database users to grant access to the stored procedures. 'install' must have been "
                 "called before and the users must already have been created in PostgreSQL"
        )
        revoke_sp = subparsers.add_parser("revoke", help="Revoke access to the stored procedure API from a database "
                                                         "user")
        revoke_sp.add_argument("user", nargs="+", action="append", default=[],
                               help="The names of the database users to revoke access from")
        check_sp = subparsers.add_parser("check", help="Check whether the spapi is installed or a user as access")
        check_sp_g = check_sp.add_mutually_exclusive_group(required=True)
        check_sp_g.add_argument("--installed", dest="check_installed", action="store_true", default=False)
        check_sp_g.add_argument("--grant", dest="user", type=str)

    def handle(self, *args: Any, **options: Any) -> None:
        if options["scmd"] == "install":
            self._install(**options)
        elif options["scmd"] == "grant":
            self._grant(**options)
        elif options["scmd"] == "revoke":
            self._revoke(**options)
        elif options["scmd"] == "check":
            if options["check_installed"]:
                self._check_install(**options)
            elif options["user"]:
                self._check_user(**options)
        else:
            self.stderr.write("Please specify a command.\n")
            self.stderr.write("Use django-admin.py spapi --settings=authserver.settings --help to get help.\n\n")
