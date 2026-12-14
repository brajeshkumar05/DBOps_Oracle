"""Shared helpers for the Oracle automation scripts: settings, targets and connections."""
import configparser
import os
import re
from pathlib import Path

import oracledb

HERE = Path(__file__).parent
oracledb.defaults.fetch_lobs = False      # CLOBs (plan reports, SQL Monitor) come back as plain strings


def load_env(path=HERE / ".env"):
    """Tiny .env reader: KEY=VALUE lines; real environment variables win."""
    if path.exists():
        for line in path.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                os.environ.setdefault(key.strip(), value.strip())


def load_targets(path=HERE / "targets.ini"):
    """Return {name: settings dict} from targets.ini (the [DEFAULT] section fills the gaps)."""
    parser = configparser.ConfigParser()
    parser.read(path)
    return {name: dict(parser[name]) for name in parser.sections()}


CONTAINER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_$#]{0,127}$")   # a PDB name as v$containers shows it


def connect_explicit(host, port, service, user, password, timeout=5.0, call_timeout=None, action=None, sysdba=False, container=None):
    """Open a thin-mode connection from explicit values (used by the UI). Raises oracledb.Error.
    The session is tagged module DBOPS so a DBA can see (and stop) it in v$session; call_timeout (milliseconds) cancels a statement that runs too long.
    sysdba=True logs in AS SYSDBA (needs the password file on the server: remote_login_passwordfile = EXCLUSIVE, the default).
    container = a PDB name: after logging in to the root service the session switches into that PDB (ALTER SESSION SET CONTAINER), so no
    PDB service name has to be known or registered. Needs a common user with SET CONTAINER (SYS and SYSTEM have it)."""
    kwargs = {"mode": oracledb.AUTH_MODE_SYSDBA} if sysdba else {}
    conn = oracledb.connect(user=user, password=password, dsn=f"{host}:{port}/{service}", tcp_connect_timeout=float(timeout), **kwargs)
    conn.module = "DBOPS"
    if action:
        conn.action = action
    if container:
        try:
            set_container(conn, container)
        except (oracledb.Error, ValueError):
            conn.close()
            raise
    if call_timeout:
        conn.call_timeout = int(call_timeout)
    return conn


def set_container(conn, container):
    """Switch an open root session into a PDB. The name is checked first: DDL-like statements cannot take bind variables."""
    if not CONTAINER_RE.match(container or ""):
        raise ValueError(f"Unexpected container name: {container!r}")
    conn.cursor().execute(f'ALTER SESSION SET CONTAINER = "{container.upper()}"')


def connect(target):
    """Open a thin-mode connection to one target of targets.ini. Raises oracledb.Error on any failure."""
    password = os.environ.get(target["password_env"])
    if password is None:
        raise RuntimeError(f"environment variable {target['password_env']} is not set")
    return connect_explicit(target["host"], target["port"], target["service"], target["user"],
                            password, target["connect_timeout"],
                            sysdba=str(target.get("sysdba", "no")).lower() in ("yes", "true", "1"))


def run_query(cursor, sql, binds=None):
    """Run a SELECT and return a list of {column: value} dicts (values as text, None as empty)."""
    cursor.execute(sql, binds or {})
    names = [d[0] for d in cursor.description or []]      # no description: no columns came back (SSH mode, empty result)
    return [dict(zip(names, ("" if v is None else str(v) for v in row))) for row in cursor.fetchall()]


HINTS = (  # what we learned in labs 24 and 25: error text -> what to check first
    ("ORA-12514", "The listener is up but does not know this service name. Check the service name and that the service is running (gv$services)."),
    ("ORA-12541", "Nothing is listening on that host and port. Check the port and that the listener is running."),
    ("ORA-12170", "Connect timeout. The host does not answer: check the address, firewall and route."),
    ("DPY-6005", "Could not complete the connection (timed out or refused). Check the host name, the port and the network. Observed in the lab: python-oracledb reports an UNKNOWN SERVICE NAME the same way ('Connection refused'), so check the service name too."),
    ("DPY-4026", "The service name is missing or invalid."),
    ("ORA-01017", "Wrong user or password, or the user does not exist in this container (a PDB user cannot log in to the root service)."),
    ("ORA-28009", "SYS must log in AS SYSDBA: tick 'Connect as SYSDBA'."),
    ("ORA-01031", "Insufficient privileges. AS SYSDBA over the network needs the password file (remote_login_passwordfile = EXCLUSIVE) and SYS in it; "
                  "switching into a PDB needs SET CONTAINER (SYS and SYSTEM have it)."),
    ("ORA-65090", "This is not a container database (non-CDB): there are no PDBs to switch into."),
    ("ORA-28000", "The account is locked."),
    ("ORA-28001", "The password has expired."),
)


def hint_for(message):
    """Return the first matching hint for an error message, or an empty string."""
    for code, text in HINTS:
        if code in message:
            return text
    return ""


# ---------------------------------------------------------------- multitenant helpers (UI)

NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,29}$")          # PDB name, admin user name
DIR_RE = re.compile(r"^[A-Za-z0-9_./\-]+$")                    # directory on the DB server
ALWAYS_PROTECTED = {"PDB$SEED", "CDB$ROOT"}                    # never dropped; more are listed in policy.ini


def connect_admin(host, port, service, user, password, sysdba, timeout=10.0):
    """Connection for an administrative action (optionally AS SYSDBA)."""
    kwargs = {"mode": oracledb.AUTH_MODE_SYSDBA} if sysdba else {}
    return oracledb.connect(user=user, password=password, dsn=f"{host}:{port}/{service}",
                            tcp_connect_timeout=float(timeout), **kwargs)


def default_pdb_directory(cur, pdb_name):
    """Default datafile directory for a new PDB: a sibling of the seed directory, named after the PDB.
    Returns None when Oracle Managed Files is on (db_create_file_dest set): then no clause is needed."""
    omf = run_query(cur, "SELECT value FROM v$parameter WHERE name = 'db_create_file_dest'")
    if omf and omf[0]["VALUE"]:
        return None
    seed = run_query(cur, "SELECT name FROM v$datafile WHERE con_id = 2 AND ROWNUM = 1")[0]["NAME"]
    seed_dir = seed.rsplit("/", 1)[0]
    return seed_dir.rsplit("/", 1)[0] + "/" + pdb_name.upper() + "/"


def tablespace_spec(ts_name, size_mb, autoextend, max_mb, directory):
    """Validated 'DATAFILE ... SIZE ... AUTOEXTEND ...' text for a new tablespace. directory None = Oracle Managed Files."""
    if not NAME_RE.match(ts_name or ""):
        raise ValueError("Tablespace name: letters, digits and _ only, starting with a letter.")
    size_mb, max_mb = int(size_mb), int(max_mb)
    if not 10 <= size_mb <= 100000:
        raise ValueError("Tablespace size must be between 10 and 100000 MB.")
    if autoextend and max_mb < size_mb:
        raise ValueError("The maximum size must not be smaller than the initial size.")
    file_part = f"'{directory}{ts_name.lower()}01.dbf' " if directory else ""
    auto = f"AUTOEXTEND ON NEXT 10M MAXSIZE {max_mb}M" if autoextend else "AUTOEXTEND OFF"
    return f"DATAFILE {file_part}SIZE {size_mb}M {auto}"


def build_create_pdb(cur, name, admin_user, admin_password, directory, tablespace=None):
    """Validate the inputs and return (sql, seed_dir, target_dir).
    tablespace = None (no default tablespace: new users would go to SYSTEM) or a dict
    {name, size_mb, autoextend, max_mb}. Raises ValueError with a readable reason."""
    if not NAME_RE.match(name or ""):
        raise ValueError("PDB name: letters, digits and _ only, starting with a letter, up to 30 characters.")
    if not NAME_RE.match(admin_user or ""):
        raise ValueError("PDB admin user: letters, digits and _ only, starting with a letter.")
    if not admin_password or '"' in admin_password:
        raise ValueError("PDB admin password is required and must not contain a double quote.")
    if run_query(cur, "SELECT 1 FROM v$pdbs WHERE name = :n", {"n": name.upper()}):
        raise ValueError(f"A PDB named {name.upper()} already exists.")
    sql = (f'CREATE PLUGGABLE DATABASE {name.upper()} ADMIN USER {admin_user.upper()} '
           f'IDENTIFIED BY "{admin_password}"')
    if directory.strip():
        target = directory.strip()
        if not DIR_RE.match(target):
            raise ValueError("File location: use only letters, digits and _ . / - (a directory on the database server).")
        if not target.endswith("/"):
            target += "/"
    else:
        target = default_pdb_directory(cur, name)
    if tablespace:
        spec = tablespace_spec(tablespace["name"], tablespace["size_mb"], tablespace["autoextend"], tablespace["max_mb"], target)
        sql += f" DEFAULT TABLESPACE {tablespace['name'].upper()} {spec}"
    seed_dir = None
    if target is not None:
        seed = run_query(cur, "SELECT name FROM v$datafile WHERE con_id = 2 AND ROWNUM = 1")[0]["NAME"]
        seed_dir = seed.rsplit("/", 1)[0] + "/"
        sql += f" FILE_NAME_CONVERT = ('{seed_dir}', '{target}')"
    return sql, seed_dir, target


# ---------------------------------------------------------------- one-time tokens: open a PDB in a new window
import json
import secrets
import threading
import time as _time

_TOKENS = {}
_TOKEN_LOCK = threading.Lock()
TOKEN_TTL_SECONDS = 4 * 3600


def register_connection(conn):
    """Keep a connection's settings in this server process and return a random token for a link.
    The password never goes into a URL; the token only works while this process runs and for 4 hours."""
    token = secrets.token_urlsafe(18)
    with _TOKEN_LOCK:
        now = _time.time()
        for old in [t for t, (_, born) in _TOKENS.items() if now - born > TOKEN_TTL_SECONDS]:
            del _TOKENS[old]
        _TOKENS[token] = (dict(conn), now)
    return token


def lookup_connection(token):
    with _TOKEN_LOCK:
        entry = _TOKENS.get(token)
        if entry and _time.time() - entry[1] <= TOKEN_TTL_SECONDS:
            return dict(entry[0])
    return None


def revoke_connection(token):
    with _TOKEN_LOCK:
        _TOKENS.pop(token, None)


# ---------------------------------------------------------------- policy and audit log
POLICY_PATH = HERE / "policy.ini"
AUDIT_PATH = HERE / "audit.log"


def load_policy():
    parser = configparser.ConfigParser()
    parser.read(POLICY_PATH)
    section = parser["user_management"]
    as_list = lambda key: [item.strip().upper() for item in section.get(key, "").split(",") if item.strip()]
    return {
        "name_re": re.compile(section.get("name_pattern", r"^APP_[A-Z0-9_]{1,25}$")),
        "name_pattern": section.get("name_pattern"),
        "privileges": as_list("allowed_privileges"),
        "tablespaces": as_list("allowed_tablespaces"),
        "any_tablespace": "*" in as_list("allowed_tablespaces"),
        "profiles": as_list("allowed_profiles"),
        "max_quota_mb": int(section.get("max_quota_mb", "1024")),
        "delegated_user": section.get("delegated_user", "USER_MGR").upper(),
    }


def protected_pdbs():
    """PDBs the UI refuses to drop: the seed, the root and the names in policy.ini [pdb_management] protected_pdbs."""
    parser = configparser.ConfigParser()
    parser.read(POLICY_PATH)
    listed = parser.get("pdb_management", "protected_pdbs", fallback="")
    return ALWAYS_PROTECTED | {item.strip().upper() for item in listed.split(",") if item.strip()}


def audit(**entry):
    """Append one JSON line: who asked, what, where, and the outcome. Passwords are never logged."""
    entry["time"] = _time.strftime("%Y-%m-%d %H:%M:%S")
    first = not AUDIT_PATH.exists()
    with AUDIT_PATH.open("a") as handle:
        handle.write(json.dumps(entry) + "\n")
    if first:
        AUDIT_PATH.chmod(0o600)


def read_audit(limit=15):
    if not AUDIT_PATH.exists():
        return []
    lines = AUDIT_PATH.read_text().splitlines()[-limit:]
    rows = []
    for line in reversed(lines):
        item = json.loads(line)
        rows.append({k: str(v) for k, v in item.items()})
    return rows
