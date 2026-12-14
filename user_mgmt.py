"""Self-service user management inside a PDB, with a policy and an audit trail.

Every function takes an open cursor of the DELEGATED account (USER_MGR) and the policy dict from
ora_common.load_policy(). Identifiers are validated against the policy and then written into the SQL text
(DDL cannot use bind variables); passwords are checked for characters that could break out of the quotes.
"""
import oracledb

import ora_common as oc


class PolicyError(ValueError):
    """The request breaks the policy; nothing was sent to the database."""


def check_name(name, policy):
    name = (name or "").strip().upper()
    if not policy["name_re"].match(name):
        raise PolicyError(f"User name {name or '(empty)'} does not match the rule {policy['name_pattern']}")
    return name


def check_password(password):
    if not password or len(password) < 8:
        raise PolicyError("The password must have at least 8 characters.")
    if '"' in password or "\x00" in password:
        raise PolicyError("The password must not contain a double quote.")
    return password


def check_privileges(privileges, policy):
    chosen = [p.strip().upper() for p in privileges]
    bad = [p for p in chosen if p not in policy["privileges"]]
    if bad:
        raise PolicyError("Not allowed by the policy: " + ", ".join(bad))
    return chosen


def exists(cur, name):
    return bool(oc.run_query(cur, "SELECT 1 FROM dba_users WHERE username = :n", {"n": name}))


def manageable_users(cur, policy):
    """Users this tool may manage: the ones matching the naming rule."""
    rows = oc.run_query(cur, "SELECT username, account_status, profile, default_tablespace, "
                             "TO_CHAR(created, 'YYYY-MM-DD') created FROM dba_users ORDER BY username")
    users = [r for r in rows if policy["name_re"].match(r["USERNAME"])]
    for user in users:
        privs = oc.run_query(cur, "SELECT privilege FROM dba_sys_privs WHERE grantee = :u ORDER BY privilege", {"u": user["USERNAME"]})
        user["PRIVILEGES"] = ", ".join(p["PRIVILEGE"] for p in privs)
    return users


def create_user(cur, policy, name, password, tablespace, quota_mb, profile, privileges):
    name, password = check_name(name, policy), check_password(password)
    tablespace, profile = tablespace.upper(), profile.upper()
    if tablespace in ("SYSTEM", "SYSAUX"):
        raise PolicyError(f"Tablespace {tablespace} is reserved for the database itself.")
    if tablespace not in policy["tablespaces"]:
        raise PolicyError(f"Tablespace {tablespace} is not available in this PDB; choose one of: {', '.join(policy['tablespaces']) or '(none: create one in the Tablespace self-service tab first)'}")
    if profile not in policy["profiles"]:
        raise PolicyError(f"Profile {profile} is not allowed; allowed: {', '.join(policy['profiles'])}")
    quota_mb = int(quota_mb)
    if not 0 <= quota_mb <= policy["max_quota_mb"]:
        raise PolicyError(f"Quota must be between 0 and {policy['max_quota_mb']} MB")
    privileges = check_privileges(privileges, policy)
    if exists(cur, name):
        raise PolicyError(f"User {name} already exists.")
    statements = [f'CREATE USER {name} IDENTIFIED BY "{password}" DEFAULT TABLESPACE {tablespace} '
                  f'QUOTA {quota_mb}M ON {tablespace} PROFILE {profile}']
    statements += [f"GRANT {p} TO {name}" for p in privileges]
    for sql in statements:
        cur.execute(sql)
    return [s.replace(password, "********") for s in statements]


def change_privileges(cur, policy, name, grant, revoke):
    name = check_name(name, policy)
    grant, revoke = check_privileges(grant, policy), check_privileges(revoke, policy)
    if set(grant) & set(revoke):
        raise PolicyError("The same privilege is in both the grant and the revoke list.")
    if not exists(cur, name):
        raise PolicyError(f"User {name} does not exist.")
    statements = [f"GRANT {p} TO {name}" for p in grant] + [f"REVOKE {p} FROM {name}" for p in revoke]
    if not statements:
        raise PolicyError("Choose at least one privilege to grant or revoke.")
    for sql in statements:
        cur.execute(sql)
    return statements


def reset_password(cur, policy, name, password, unlock):
    name, password = check_name(name, policy), check_password(password)
    if not exists(cur, name):
        raise PolicyError(f"User {name} does not exist.")
    sql = f'ALTER USER {name} IDENTIFIED BY "{password}"' + (" ACCOUNT UNLOCK" if unlock else "")
    cur.execute(sql)
    return [sql.replace(password, "********")]


def objects_owned(cur, name):
    return int(oc.run_query(cur, "SELECT COUNT(*) n FROM dba_objects WHERE owner = :o", {"o": name})[0]["N"])


def drop_user(cur, policy, name, typed_name):
    name = check_name(name, policy)
    if (typed_name or "").strip().upper() != name:
        raise PolicyError("The typed name does not match: nothing was dropped.")
    if not exists(cur, name):
        raise PolicyError(f"User {name} does not exist.")
    count = objects_owned(cur, name)
    sql = f"DROP USER {name} CASCADE"
    cur.execute(sql)
    return [f"{sql}   -- also removed {count} object(s) owned by the user"]


def install_delegate(admin_conn, policy, password):
    """Run ONCE per PDB by the DBA (connected as SYSDBA to that PDB): create the delegated account with only
    what the self-service tab needs. Privileges to hand out are held WITH ADMIN OPTION, so the database
    refuses to grant anything else."""
    password = check_password(password)
    delegate = policy["delegated_user"]
    cur = admin_conn.cursor()
    done = []
    if not exists(cur, delegate):
        cur.execute(f'CREATE USER {delegate} IDENTIFIED BY "{password}"')          # owns nothing, so no tablespace or quota is needed
        done.append(f"created {delegate}")
    else:
        cur.execute(f'ALTER USER {delegate} IDENTIFIED BY "{password}"')
        done.append(f"{delegate} already existed: password reset")
    for p in ("CREATE SESSION", "CREATE USER", "ALTER USER", "DROP USER"):
        cur.execute(f"GRANT {p} TO {delegate}")
    for p in policy["privileges"]:
        cur.execute(f"GRANT {p} TO {delegate} WITH ADMIN OPTION")
    for view in ("DBA_USERS", "DBA_SYS_PRIVS", "DBA_OBJECTS"):
        cur.execute(f"GRANT SELECT ON {view} TO {delegate}")
    done.append(f"granted CREATE/ALTER/DROP USER, read access to 3 dictionary views, and WITH ADMIN OPTION: {', '.join(policy['privileges'])}")
    return done
