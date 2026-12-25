import argparse

import sys
from django.core.management.base import BaseCommand, CommandParser
from typing import Any, List, Sequence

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
        # Don't DROP the functions before replacing them: that would also drop who may execute them.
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
                        "alias".mailprefix=in_mailprefix AND
                        "domain".name=in_domain_name;
            END;
            $$ LANGUAGE plpgsql SECURITY DEFINER;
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

                IF primary_email = email AND resolve_to_virtmail IS TRUE THEN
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
            $$ LANGUAGE plpgsql SECURITY DEFINER;
        """)
        cur.execute("""
            CREATE OR REPLACE FUNCTION authserver_check_user_permission(in_user_id uuid, in_permission varchar)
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
            $$ LANGUAGE plpgsql SECURITY DEFINER;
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
                        mailauth_mnserviceuser AS "service_user",
                        mailauth_mnuser AS "user",
                        mailauth_emailalias AS "primary_alias",
                        mailauth_domain AS "primary_domain"
                    WHERE
                        "service_user".username=email AND
                        "user".uuid="service_user".user_id AND
                        "user".delivery_mailbox_id="primary_alias".id AND
                        "primary_domain".id="primary_alias".domain_id AND
                        "user".is_active=TRUE;

                    IF password IS NULL OR password = '' THEN
                        RETURN;
                    ELSE
                        RETURN QUERY SELECT email, password, primary_alias;
                        RETURN;
                    END IF;
                END IF;

                SELECT split_part(email, '@', 1) INTO user_mailprefix;
                SELECT split_part(email, '@', 2) INTO user_domain;
                SELECT "user".password INTO password FROM
                        mailauth_mnuser AS "user",
                        mailauth_domain AS "domain",
                        mailauth_emailalias AS "alias"
                    WHERE
                        "user".uuid="alias".user_id AND
                        "domain".name=user_domain AND
                        "alias".mailprefix=user_mailprefix AND
                        "alias".domain_id="domain".id;

                SELECT "primary_alias".mailprefix || '@' || "primary_domain".name INTO primary_alias FROM
                        mailauth_mnuser AS "user",
                        mailauth_domain AS "domain",
                        mailauth_domain AS "primary_domain",
                        mailauth_emailalias AS "alias",
                        mailauth_emailalias AS "primary_alias"
                    WHERE
                        "alias".mailprefix=user_mailprefix AND
                        "domain".name=user_domain AND
                        "user".uuid="alias".user_id AND
                        "alias".domain_id="domain".id AND
                        "primary_alias".id="user".delivery_mailbox_id AND
                        "primary_domain".id="primary_alias".domain_id AND
                        "user".is_active=TRUE;

                IF password IS NULL OR password = '' THEN
                    RETURN;
                ELSE
                    RETURN QUERY SELECT email, password, primary_alias;
                    RETURN;
                END IF;
            END;
            $$ LANGUAGE plpgsql SECURITY DEFINER;
            CREATE OR REPLACE FUNCTION authserver_get_credentials(email varchar, required_permission varchar)
                RETURNS TABLE (username varchar, password varchar, primary_alias varchar) AS $$
            DECLARE
                user_mailprefix varchar;
                user_domain varchar;
                user_id uuid;
                password varchar;
                primary_alias varchar;
            BEGIN
                IF position('@' in email) = 0 THEN
                    SELECT "service_user".password,
                           "primary_alias".mailprefix || '@' || "primary_domain".name,
                           "user".uuid
                        INTO password, primary_alias, user_id
                    FROM
                        mailauth_mnserviceuser AS "service_user",
                        mailauth_mnuser AS "user",
                        mailauth_emailalias AS "primary_alias",
                        mailauth_domain AS "primary_domain"
                    WHERE
                        "service_user".username=email AND
                        "user".uuid="service_user".user_id AND
                        "user".delivery_mailbox_id="primary_alias".id AND
                        "primary_domain".id="primary_alias".domain_id AND
                        "user".is_active=TRUE;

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
                SELECT "user".password, "user".uuid INTO password, user_id FROM
                        mailauth_mnuser AS "user",
                        mailauth_domain AS "domain",
                        mailauth_emailalias AS "alias"
                    WHERE
                        "user".uuid="alias".user_id AND
                        "domain".name=user_domain AND
                        "alias".mailprefix=user_mailprefix AND
                        "alias".domain_id="domain".id AND
                        "user".is_active=TRUE;

                SELECT "primary_alias".mailprefix || '@' || "primary_domain".name INTO primary_alias FROM
                        mailauth_mnuser AS "user",
                        mailauth_domain AS "domain",
                        mailauth_domain AS "primary_domain",
                        mailauth_emailalias AS "alias",
                        mailauth_emailalias AS "primary_alias"
                    WHERE
                        "alias".mailprefix=user_mailprefix AND
                        "domain".name=user_domain AND
                        "user".uuid="alias".user_id AND
                        "alias".domain_id="domain".id AND
                        "primary_alias".id="user".delivery_mailbox_id AND
                        "primary_domain".id="primary_alias".domain_id AND
                        "user".is_active=TRUE;

                IF password IS NULL OR password = '' OR primary_alias IS NULL OR
                        authserver_check_user_permission(user_id, required_permission) IS NOT TRUE THEN
                    RETURN;
                ELSE
                    RETURN QUERY SELECT email, password, primary_alias;
                    RETURN;
                END IF;
            END;
            $$ LANGUAGE plpgsql SECURITY DEFINER;
        """)
        cur.execute("""
            CREATE OR REPLACE FUNCTION authserver_check_domain(domain varchar) RETURNS varchar AS $$
            DECLARE
                ret varchar;
            BEGIN
                SELECT name INTO ret FROM mailauth_domain WHERE name=domain;
                RETURN ret;
            END;
            $$ LANGUAGE plpgsql SECURITY DEFINER;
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
                        "user".is_active=TRUE;
                RETURN QUERY SELECT ('@' || "domain".name)::varchar AS userid FROM
                        mailauth_domain AS "domain"
                    WHERE
                        "domain".redirect_to<>'';
                RETURN;
            END;
            $$ LANGUAGE plpgsql SECURITY DEFINER;
        """)

        self._restrict_functions(cur)
        self._report_access()

    def _restrict_functions(self, cur: CursorWrapper) -> None:
        """
        The functions run with their owner's rights. So only let database users execute them that have been granted
        access ("spapi grant"), and always use authserver's own tables, no matter what the caller's search_path is.
        Includes the functions that are only called by the other functions.
        """
        cur.execute("""
            DO $$
            DECLARE
                fn regprocedure;
                table_schema name;
            BEGIN
                SELECT "ns".nspname INTO STRICT table_schema
                    FROM pg_class AS "table" JOIN pg_namespace AS "ns" ON "ns".oid="table".relnamespace
                    WHERE "table".oid='mailauth_emailalias'::regclass;
                FOR fn IN
                    SELECT "proc".oid FROM pg_proc AS "proc"
                        WHERE "proc".pronamespace=current_schema()::regnamespace AND
                              starts_with("proc".proname, 'authserver_') AND "proc".prosecdef
                LOOP
                    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', fn);
                    -- pg_temp is searched first unless it's listed
                    EXECUTE format('ALTER FUNCTION %s SET search_path = %I, pg_temp', fn, table_schema);
                END LOOP;
            END;
            $$;
        """)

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

    def _uses_default_access(self, user: str) -> List[str]:
        """
        The functions ``user`` can only execute because everyone can.
        """
        with connection.cursor() as cur:
            cur.execute("""
                SELECT "proc".oid::regprocedure::text
                    FROM pg_proc AS "proc"
                    WHERE "proc".oid=ANY(%s::regprocedure[]) AND
                          has_function_privilege(%s, "proc".oid, 'execute') AND
                          NOT pg_has_role(%s, "proc".proowner, 'USAGE') AND
                          NOT EXISTS(
                              SELECT 1 FROM aclexplode("proc".proacl) AS "acl"
                                  WHERE "acl".privilege_type='EXECUTE' AND "acl".grantee<>0 AND
                                        pg_has_role(%s, "acl".grantee, 'USAGE'))
                    ORDER BY 1
            """, [self.spapi_signatures, user, user, user])
            return [row[0] for row in cur.fetchall()]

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

    def _check_user(self, user: Sequence[str], **options: Any) -> None:
        q = ""
        for ix, sig in enumerate(self.spapi_signatures):
            q += "has_function_privilege('{user}', '{fnsig}', 'execute') AS a{count}{comma}".format(
                    user=user, fnsig=sig, count=ix, comma="," if ix < len(self.spapi_signatures) - 1 else "")

        cur = connection.cursor()  # type: CursorWrapper
        cur.execute("""
            SELECT {query}
        """.format(query=q))
        res = cur.fetchone()
        if all(res):
            self.stderr.write(self.style.SUCCESS("User {user} has access to the stored procedure API.".format(
                user=user
            )))
            if self._uses_default_access(str(user)):
                self.stderr.write(self.style.WARNING(
                    "This is only because every database user has access at the moment. 'spapi install' removes that, "
                    "so run 'spapi grant {user}' first.".format(user=user)))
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
