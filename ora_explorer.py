"""DBOps (web UI on this Mac only): a read-only troubleshooting console for Oracle databases, single instance or RAC, CDB or non-CDB.

Run:   ./run_ui.sh        then open http://localhost:8501
SSH mode (default): your SSH user and password (and a jump server if needed) -> sudo su - oracle -> pick a database on the server ->
   sqlplus / as sysdba runs the queries (ssh_oracle.py). No database password, no listener access needed.
Listener mode:
1. Enter the server (or localhost and the local port of an SSH tunnel, see tunnel.sh), the listener port, the service name of the CDB root
   (or of the database for a non-CDB) and your account: SYS with "Connect as SYSDBA", SYSTEM, or a monitoring account.
2. Sections: Overview (health of every database), Instances (RAC nodes, Data Guard, redo, FRA, ASM, backups, alert log), Sessions & SQL (live:
   sessions, waits, top SQL, plans, CPU, I/O, blocking), Storage, Users & privileges, Tables & indexes, History (AWR).
Everything is read-only. The create/drop PDB and self-service tabs are hidden; start with ORA_EXPLORER_ADMIN=1 to show them.
The password is kept only in this page's memory until you press Disconnect.
PDBs are read by switching the root session into them (ALTER SESSION SET CONTAINER), so no PDB service name is needed; when the account
cannot switch, the PDB's own service (its name in lower case) is used. RAC-ready: gv$ views, inst_id.
"""
import os
import re
import time

import oracledb
import streamlit as st

import ora_common as oc
import awr_rca as ar
import dba_queries as dq
import health as hl
import hist_queries as hq
import obj_queries as oq
import pi_queries as pq
import repl_queries as rq
import ssh_oracle as so
import ts_mgmt as tm
import user_mgmt as um

ADMIN_MODE = os.environ.get("ORA_EXPLORER_ADMIN") == "1"   # show the create/drop PDB and self-service tabs
MAX_MB_INPUT = 100_000_000      # no policy cap; Oracle itself limits a smallfile datafile to 32 GB (8 KB blocks)

ROOT_QUERIES = {
    "instances": ("SELECT inst_id, instance_name, host_name, version_full, status, database_status, logins, "
                  "TO_CHAR(startup_time, 'YYYY-MM-DD HH24:MI') startup FROM gv$instance ORDER BY inst_id"),
    "database": ("SELECT dbid, name, open_mode, log_mode, database_role, cdb, "
                 "SYS_CONTEXT('USERENV', 'CON_NAME') connected_to FROM v$database"),
    "containers": ("SELECT con_id, name, open_mode, restricted, ROUND(total_size/1048576) size_mb "
                   "FROM v$containers ORDER BY con_id"),
    "services": ("SELECT s.con_id, c.name container, s.inst_id, s.name service FROM gv$services s "
                 "JOIN v$containers c ON c.con_id = s.con_id WHERE s.name NOT IN ('SYS$BACKGROUND', 'SYS$USERS') "
                 "ORDER BY s.con_id, s.name, s.inst_id"),
    "users": ("SELECT c.name container, u.username, u.common, u.account_status, u.profile, u.oracle_maintained, "
              "TO_CHAR(u.created, 'YYYY-MM-DD') created, TO_CHAR(u.last_login, 'YYYY-MM-DD HH24:MI') last_login "
              "FROM cdb_users u JOIN v$containers c ON c.con_id = u.con_id ORDER BY c.con_id, u.username"),
}
DETAIL_QUERIES = {
    "Instances": ROOT_QUERIES["instances"],
    "Database": ("SELECT con_id, name pdb_name, open_mode, restricted, ROUND(total_size / 1048576) size_mb, "
                 "TO_CHAR(creation_time, 'YYYY-MM-DD HH24:MI') created FROM v$pdbs ORDER BY con_id"),
    "Tablespaces": ("SELECT tablespace_name, ROUND(used_space*8192/1048576) used_mb, ROUND(tablespace_size*8192/1048576) size_mb, "
                    "ROUND(used_percent, 1) used_pct FROM dba_tablespace_usage_metrics ORDER BY used_percent DESC"),
    "Users": ("SELECT username, account_status, profile, TO_CHAR(created, 'YYYY-MM-DD') created, "
              "TO_CHAR(last_login, 'YYYY-MM-DD HH24:MI') last_login FROM dba_users WHERE oracle_maintained = 'N' ORDER BY username"),
    "Tables": ("SELECT owner, table_name, num_rows, TO_CHAR(last_analyzed, 'YYYY-MM-DD') last_analyzed FROM dba_tables "
               "WHERE owner IN (SELECT username FROM dba_users WHERE oracle_maintained = 'N') ORDER BY owner, table_name"),
}


def safe_query(cur, sql, binds=None):
    """Rows, or an error text when the view or privilege is not available."""
    try:
        return oc.run_query(cur, sql, binds)
    except oracledb.Error as err:
        return "not available: " + str(err).strip().splitlines()[0]


def show(data, empty="no rows"):
    if isinstance(data, str):
        st.warning(data)
    elif not data:
        st.info(empty)
    else:
        # a column that mixes numbers and text (for example 'n/a') is shown as text, so the table renders cleanly
        mixed = {k for k in data[0] if not all(isinstance(r[k], int) for r in data)}
        st.dataframe([{k: (str(v) if k in mixed else v) for k, v in r.items()} for r in data], width="stretch", hide_index=True)


def error_box(err, context):
    message = str(err).strip()
    st.error(f"{context}: {message}")
    hint = oc.hint_for(message)
    if hint:
        st.info("Hint: " + hint)


# ------------------------------------------------------------------------- discovery
def discover_root(conn):
    with pi_connect(conn, action="DISCOVER") as c:
        cur = c.cursor()
        data = {name: safe_query(cur, sql) for name, sql in ROOT_QUERIES.items()}
        data["server"] = c.version
        data["seen_as"] = oc.run_query(cur, "SELECT SYS_CONTEXT('USERENV','HOST') host, SYS_CONTEXT('USERENV','IP_ADDRESS') ip FROM dual")[0]
        data["con_name"] = oc.run_query(cur, "SELECT SYS_CONTEXT('USERENV','CON_NAME') con FROM dual")[0]["CON"]
    db = data["database"][0] if isinstance(data["database"], list) and data["database"] else {}
    data["is_cdb"] = db.get("CDB", "NO") == "YES"
    # the name the UI uses for "the database you logged in to": CDB$ROOT in a CDB, the container itself in a non-CDB
    data["root_name"] = "CDB$ROOT" if data["is_cdb"] else data["con_name"]
    return data


def is_root_name(conn, name):
    """True for the container the login lands in: CDB$ROOT, or the only container of a non-CDB."""
    return name == "CDB$ROOT" or not conn.get("is_cdb", True)


def service_for(conn, name):
    """What pi_connect needs to reach a container: None for the root, else the PDB name (lower case)."""
    return None if is_root_name(conn, name) else name.lower()


def ssh_container_for_service(conn, service):
    """SSH mode has no listener: find the container that offers this service, and switch into it."""
    with pi_connect(conn, action="DETAILS") as c:
        rows = oc.run_query(c.cursor(), "SELECT DISTINCT c.name FROM gv$services s JOIN v$containers c ON c.con_id = s.con_id "
                                        "WHERE LOWER(s.name) = LOWER(:svc) OR LOWER(s.network_name) = LOWER(:svc)", {"svc": service})
    return rows[0]["NAME"] if rows else None


def discover_service(conn, service):
    """The details window connects through the service itself (a real service name, which may contain dots)."""
    if conn.get("mode") == "ssh":
        name = ssh_container_for_service(conn, service)
        opened = pi_connect(conn, service_for(conn, name) if name else None, action="DETAILS")
    else:
        opened = oc.connect_explicit(conn["host"], conn["port"], service, conn["user"], conn["password"], conn["timeout"], action="DETAILS",
                                     sysdba=conn.get("sysdba", False))
    with opened as c:
        cur = c.cursor()
        data = {name: safe_query(cur, sql) for name, sql in DETAIL_QUERIES.items()}
        data["cdb"] = safe_query(cur, ROOT_QUERIES["database"])
        data["con_name"] = oc.run_query(cur, "SELECT SYS_CONTEXT('USERENV','CON_NAME') con FROM dual")[0]["CON"]
    return data


# ------------------------------------------------------------------------- admin actions
def admin_connection(conn, admin_user, admin_password, sysdba):
    return oc.connect_admin(conn["host"], conn["port"], conn["service"], admin_user, admin_password, sysdba, 20)


def do_create_pdb(conn, admin, name, pdb_admin, pdb_pw, directory, open_after, save_state, tablespace):
    log = []
    with admin_connection(conn, *admin) as c:
        cur = c.cursor()
        if oc.run_query(cur, "SELECT SYS_CONTEXT('USERENV','CON_NAME') con FROM dual")[0]["CON"] != "CDB$ROOT":
            raise ValueError("The administrator connection is not in the CDB root: use the root service name.")
        sql, _, target = oc.build_create_pdb(cur, name, pdb_admin, pdb_pw, directory, tablespace)
        started = time.monotonic()
        cur.execute(sql)
        log.append(f"created {name.upper()} in {time.monotonic() - started:.0f} s; datafiles in {target or 'the Oracle Managed Files location'}")
        if tablespace:
            log.append(f"default tablespace {tablespace['name'].upper()}: {tablespace['size_mb']} MB, "
                       + (f"autoextend up to {tablespace['max_mb']} MB" if tablespace["autoextend"] else "fixed size"))
        else:
            log.append("no default tablespace was created: new users would be stored in SYSTEM")
        log.append(f"applications connect with {conn['host']}:{conn['port']}/{name.lower()} (the service name is the PDB name)")
        if open_after:
            started = time.monotonic()
            cur.execute(f"ALTER PLUGGABLE DATABASE {name.upper()} OPEN")
            log.append(f"opened in {time.monotonic() - started:.0f} s")
            if save_state:
                cur.execute(f"ALTER PLUGGABLE DATABASE {name.upper()} SAVE STATE")
                log.append("state saved (it opens again after a restart)")
    return log


def do_drop_pdb(conn, admin, name):
    log = []
    with admin_connection(conn, *admin) as c:
        cur = c.cursor()
        try:
            cur.execute(f"ALTER PLUGGABLE DATABASE {name.upper()} CLOSE IMMEDIATE")
            log.append("closed")
        except oracledb.Error as err:
            if "ORA-65020" not in str(err):          # 65020 = already closed
                raise
            log.append("was already closed")
        cur.execute(f"DROP PLUGGABLE DATABASE {name.upper()} INCLUDING DATAFILES")
        log.append(f"dropped {name.upper()} including its datafiles")
    return log


# ------------------------------------------------------------------------- the details window (opened by a link)
def render_detail_window(token, service):
    st.set_page_config(page_title=f"DBOps: {service}", layout="wide")
    conn = oc.lookup_connection(token)
    if conn is None:
        st.error("This link has expired or the server was restarted. Go back to the explorer, connect again and click the service again.")
        return
    st.title(f"Service {service}")
    st.caption(f"{conn['host']}:{conn['port']} as {conn['user']}. Read-only. Press the button to read the data again.")
    if st.button("Refresh") or "detail" not in st.session_state:
        try:
            with st.spinner(f"Connecting to {service} ..."):
                st.session_state["detail"] = discover_service(conn, service)
        except (oracledb.Error, ValueError) as err:
            error_box(err, f"Cannot connect to service {service}")
            return
    d = st.session_state["detail"]
    st.success(f"Connected to service {service}: container {d['con_name']}")
    tabs = st.tabs(list(DETAIL_QUERIES))
    for tab, name in zip(tabs, DETAIL_QUERIES):
        with tab:
            if name == "Tables" and isinstance(d[name], list):
                owners = sorted({r["OWNER"] for r in d[name]})
                picked = st.multiselect("Owners", owners, default=owners)
                show([r for r in d[name] if r["OWNER"] in picked])
            elif name == "Database":
                st.subheader("Pluggable database")
                st.caption("The name of the PDB (from v$pdbs). Applications connect to it with its service name.")
                show(d[name])
                st.subheader("Container database (CDB) it lives in")
                st.caption("The physical database (from v$database): one set of files and one instance shared by all its PDBs.")
                show(d["cdb"])
            else:
                show(d[name])


# ------------------------------------------------------------------------- tabs of the main window
STATUS_COLOR = {"OK": "green", "WARN": "orange", "CRIT": "red", "INFO": "blue", "UNKNOWN": "gray"}


def status_chip(status):
    return f":{STATUS_COLOR.get(status, 'gray')}[**{status}**]"


def overview_cached(ss, key, ttl, loader):
    """Cache a loader's result in the session for ttl seconds (the Refresh button clears it)."""
    cache = ss.setdefault("ov_cache", {})
    hit = cache.get(key)
    if hit and time.time() - hit[0] < ttl:
        return hit[1]
    value = loader()
    cache[key] = (time.time(), value)
    return value


def health_card(check):
    with st.container(border=True):
        st.markdown(f"{status_chip(check['status'])} &nbsp; **{check['name']}**")
        st.markdown(f"{md_escape(check['value'])}")
        if check["note"]:
            st.caption(check["note"])
        if check["action"] and check["status"] in ("WARN", "CRIT", "UNKNOWN"):
            st.markdown(f"**Next:** {md_escape(check['action'])}")


def _f_pos(v):
    try:
        return float(v) > 0
    except (TypeError, ValueError):
        return False


def tab_overview(conn, root, ss):
    containers, services = root["containers"], root["services"]
    if isinstance(containers, str):
        show(containers)
        return
    top = st.columns([6, 1])
    top[0].markdown("### Overview")
    if top[1].button("Refresh", key="ov_refresh", help="Read the health checks again"):
        ss.pop("ov_cache", None)

    # ---- the database server
    inst = root["instances"][0] if isinstance(root["instances"], list) and root["instances"] else {}
    dbrow = root["database"][0] if isinstance(root["database"], list) and root["database"] else {}
    try:
        with pi_connect(conn, call_timeout=30000, action="OVERVIEW") as c:
            fl = overview_cached(ss, ("fleet", conn["host"], conn["port"]), 60, lambda: hl.fleet(c.cursor()))
    except oracledb.Error as err:
        error_box(err, "Cannot read the health of the databases")
        return
    k = st.columns(5)
    k[0].metric("Oracle version", inst.get("VERSION_FULL") or root["server"])
    k[1].metric("Instance", f"{inst.get('INSTANCE_NAME', '?')}  ({inst.get('STATUS', '?')})", help=f"on {inst.get('HOST_NAME', '?')}")
    k[2].metric("Up since", inst.get("STARTUP", "?"))
    cpu_said = fl.get("cpu_text") or f"{fl['cpus']:g} CPUs"
    per_node = cpu_said.split("x ")[-1].rstrip(")") if "nodes x" in cpu_said else f"{fl['cpus']:g}"
    k[3].metric("CPUs per node" if "nodes x" in cpu_said else "CPUs", per_node,
                help=f"{cpu_said}. Logical CPUs (threads) from gv$osstat NUM_CPUS, the same as CPU(s) in lscpu. The load checks compare the "
                     "load of all instances with the CPUs of all nodes.")
    k[4].metric("Log mode / role", f"{dbrow.get('LOG_MODE', '?')}", dbrow.get("DATABASE_ROLE"), delta_color="off")
    if isinstance(root["instances"], list) and len(root["instances"]) > 1:
        st.caption("Instances: " + ", ".join(f"{i['INSTANCE_NAME']} ({i['STATUS']})" for i in root["instances"]))

    # ---- all databases at a glance (the quick fleet figures plus the detailed checks of every open database, cached for 2 minutes)
    rows = fl["rows"]
    with st.spinner("Checking every database..."):
        cache = ss.setdefault("ov_cache", {})
        key_of = lambda name: ("health", service_for(conn, name) or conn["service"])
        fresh = lambda name: key_of(name) in cache and time.time() - cache[key_of(name)][0] < 120
        todo = [r["name"] for r in rows if r["open_mode"].startswith("READ") and not fresh(r["name"])]
        failed = set()
        if todo:
            from concurrent.futures import ThreadPoolExecutor

            def _one(name):                      # one connection per database, in parallel
                try:
                    with pi_connect(conn, service_for(conn, name), call_timeout=60000, action="HEALTH") as cx:
                        return name, hl.database_checks(cx.cursor(), is_root_name(conn, name), fl["limits"])
                except (oracledb.Error, ValueError):
                    return name, None
            with ThreadPoolExecutor(max_workers=4) as pool:
                for name, res_ in pool.map(_one, todo):
                    if res_ is None:
                        failed.add(name)
                    else:
                        cache[key_of(name)] = (time.time(), res_)
        for r in rows:
            if not r["open_mode"].startswith("READ"):
                r["attention"] = 0
                continue
            if r["name"] in failed or key_of(r["name"]) not in cache:
                r["status"], r["why"], r["attention"] = hl.worst([r["status"], "WARN"]), "cannot connect to it", 1
                continue
            chk = cache[key_of(r["name"])][1]
            bad_ = [x for x in chk if x["status"] in ("WARN", "CRIT")]
            r["attention"] = len(bad_)
            if bad_:
                r["status"] = hl.worst([r["status"]] + [x["status"] for x in bad_])
                r["why"] = ", ".join(x["name"] for x in bad_[:2]) + (f" and {len(bad_) - 2} more" if len(bad_) > 2 else "")
    overall = hl.worst(r["status"] for r in rows)
    needs = [r for r in rows if r["status"] in ("WARN", "CRIT")]
    (st.success if not needs else st.error if overall == "CRIT" else st.warning)(
        "All databases look healthy." if not needs else f"{len(needs)} of {len(rows)} databases need attention: " + ", ".join(f"{r['name']} ({r['why']})" for r in needs))
    table = ["| Database | Health | Needs attention | Open mode | Size (MB) | Sessions | Active | Blocked | Active sessions now | Fullest tablespace |", "|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        pct = f"{r['worst_tablespace_pct']}%" if r["worst_tablespace_pct"] is not None else "-"
        size = r["size_mb"] if _f_pos(r["size_mb"]) else "-"
        table.append(f"| **{r['name']}** | {status_chip(r['status'])} | {md_escape(r['why']) if r['attention'] or r['status'] != 'OK' else '-'} | {r['open_mode']} | {size} | {r['sessions']} | {r['active']} | {r['blocked']} | {r['aas']:g} | {pct} |")
    st.markdown("\n".join(table))

    # ---- one database in detail
    names = [r["name"] for r in rows]
    default = next((n for n in names if n not in ("CDB$ROOT",)), names[0])
    st.divider()
    db = st.radio("Database", names, index=names.index(default), horizontal=True, key="ov_db", label_visibility="collapsed")
    is_root = is_root_name(conn, db)
    service = service_for(conn, db)
    row = [r for r in rows if r["name"] == db][0]
    st.markdown(f"#### {db} &nbsp; {status_chip(row['status'])}")
    kind = "Container database root" if db == "CDB$ROOT" else ("Database (non-CDB)" if is_root else "Pluggable database")
    st.caption(f"{kind} · {row['open_mode']} · {row['size_mb']} MB")
    if not row["open_mode"].startswith("READ"):
        st.warning("This database is not open, so it cannot be inspected.")
        return
    try:
        with pi_connect(conn, service, call_timeout=60000, action="HEALTH") as c:
            checks = overview_cached(ss, ("health", service or conn["service"]), 120, lambda: hl.database_checks(c.cursor(), is_root, fl["limits"]))
            tablespaces = overview_cached(ss, ("ts", service or conn["service"]), 60, lambda: oc.run_query(c.cursor(), (
                "SELECT tablespace_name, ROUND(used_space * 8192 / 1048576) used_mb, ROUND(tablespace_size * 8192 / 1048576) max_mb, ROUND(used_percent, 1) used_pct "
                "FROM dba_tablespace_usage_metrics ORDER BY used_percent DESC")))
    except oracledb.Error as err:
        error_box(err, f"Cannot read the health of {db}")
        return
    bad = [c_ for c_ in checks if c_["status"] in ("WARN", "CRIT")]
    unk = [c_ for c_ in checks if c_["status"] == "UNKNOWN"]
    summary = f"{len(checks) - len(bad) - len(unk)} checks passed, {len(bad)} need attention" + (f", {len(unk)} could not be read" if unk else "")
    (st.success if not bad else st.error if any(c_["status"] == "CRIT" for c_ in bad) else st.warning)(summary)
    ordered = sorted(checks, key=lambda c_: (-hl.RANK[c_["status"]], c_["group"]))
    for i in range(0, len(ordered), 3):
        cols = st.columns(3)
        for col, check in zip(cols, ordered[i:i + 3]):
            with col:
                health_card(check)

    st.markdown("##### Storage")
    if isinstance(tablespaces, list) and tablespaces:
        st.dataframe([{"Tablespace": t["TABLESPACE_NAME"], "Used (MB)": ar.num(t["USED_MB"]), "Maximum size (MB)": ar.num(t["MAX_MB"]), "Used %": ar.num(t["USED_PCT"])} for t in tablespaces],
                     width="stretch", hide_index=True,
                     column_config={"Used %": st.column_config.ProgressColumn("Used % of maximum", min_value=0, max_value=100, format="%.1f%%")})
    else:
        st.info("No tablespace figures.")
    if not is_root and isinstance(services, list):
        names_ = sorted({r_["SERVICE"] for r_ in services if r_["CON_ID"] == row["con_id"]})
        if names_:
            st.markdown("##### Connect")
            st.caption(f"Applications connect with {conn['host']}:{conn['port']}/{names_[0]}.")
            for svc in names_:
                st.markdown(f'<a href="?token={ss["token"]}&service={svc}" target="_blank" rel="noopener">Open service <b>{svc}</b> in a new window (details)</a>', unsafe_allow_html=True)
    st.caption("Tables, indexes and statistics: section Tables & indexes. Every RAC node: section Instances.")
    with st.expander("Technical details (instances, container database)"):
        show(root["instances"])
        show(root["database"])


def tab_pdb_admin(conn, root, ss):
    containers = root["containers"]
    st.caption("Needs an administrator account for the CDB root (for example SYS as SYSDBA). It is used for this action only and is not stored.")
    if "result" in ss:
        kind, lines = ss["result"]
        (st.success if kind == "ok" else st.error)("\n\n".join(lines))
    mode = st.radio("PDB action", ["Create a PDB", "Drop a PDB"], horizontal=True)
    with st.form("admin"):
        a1, a2, a3 = st.columns([2, 2, 1])
        admin_user = a1.text_input("Administrator user", "sys")
        admin_pw = a2.text_input("Administrator password", type="password")
        sysdba = a3.checkbox("AS SYSDBA", value=True)
        if mode == "Create a PDB":
            st.caption("The CDB keeps its own name (see Overview). A PDB is identified by its name, and that same name is its default "
                       "service name; they cannot differ. To give applications another service name, add a service later.")
            b1, b2, b3 = st.columns(3)
            new_name = b1.text_input("New PDB name (also its database name and service name)", "LABPDB2")
            new_admin = b2.text_input("PDB admin user", "pdbadmin2")
            new_pw = b3.text_input("PDB admin password", type="password")
            directory = st.text_input("Datafile directory on the database server (leave blank for the default location)", "")
            st.markdown("**User tablespace** (a new PDB has none: without it new users are stored in SYSTEM)")
            make_ts = st.checkbox("Create a default tablespace for users", value=True)
            t1, t2, t3, t4 = st.columns(4)
            ts_name = t1.text_input("Tablespace name", "USERS")
            ts_size = t2.number_input("Initial size (MB)", 10, 100000, 100)
            ts_auto = t3.checkbox("Autoextend", value=True)
            ts_max = t4.number_input("Maximum size (MB)", 10, 100000, 2048)
            o1, o2 = st.columns(2)
            open_after = o1.checkbox("Open it after creating", value=True)
            save_state = o2.checkbox("Save state (opens again after a restart)", value=True)
            confirm = st.checkbox("I understand this creates a database and uses disk space on the server")
            go = st.form_submit_button("Create PDB")
        else:
            candidates = [c["NAME"] for c in containers if isinstance(containers, list)
                          and c["NAME"].upper() not in oc.protected_pdbs() and c["CON_ID"] != "1"]
            st.caption("Protected (cannot be dropped here, set in policy.ini): " + ", ".join(sorted(oc.protected_pdbs())))
            drop_name = st.selectbox("PDB to drop", candidates or ["(none available)"])
            typed = st.text_input("Type the PDB name again to confirm")
            confirm = st.checkbox("I understand this deletes the PDB and ALL its data files")
            go = st.form_submit_button("Drop PDB")
    if not go:
        return
    if not admin_pw:
        ss["result"] = ("err", ["Enter the administrator password."])
    elif not confirm:
        ss["result"] = ("err", ["Tick the confirmation box first."])
    elif mode == "Drop a PDB" and (typed.strip().upper() != drop_name.upper() or drop_name == "(none available)"):
        ss["result"] = ("err", ["The typed name does not match the PDB to drop."])
    else:
        try:
            with st.spinner("Working on the database ..."):
                admin = (admin_user.strip(), admin_pw, sysdba)
                if mode == "Create a PDB":
                    tablespace = {"name": ts_name.strip(), "size_mb": ts_size, "autoextend": ts_auto, "max_mb": ts_max} if make_ts else None
                    lines = do_create_pdb(conn, admin, new_name.strip(), new_admin.strip(), new_pw, directory, open_after, save_state, tablespace)
                else:
                    lines = do_drop_pdb(conn, admin, drop_name)
            ss["result"] = ("ok", lines)
            ss["root"] = discover_root(conn)
            ss.pop("storage", None)                          # the storage list must be read again
        except (oracledb.Error, ValueError) as err:
            ss["result"] = ("err", [str(err).strip()])
    st.rerun()


def ensure_storage(conn, ss):
    """The storage data of every PDB (read once from the root, refreshed after changes)."""
    if "storage" not in ss:
        ss["storage"] = fetch_storage(conn)
    return ss["storage"]


def tab_selfservice(conn, root, ss):
    policy = oc.load_policy()
    st.info(f"Application teams can create, change and drop users named like `{policy['name_pattern']}` "
            f"and grant only: {', '.join(policy['privileges'])}. The default tablespace is chosen from the tablespaces of the selected PDB, "
            f"quota up to {policy['max_quota_mb']} MB. Every action is written to the audit log.")
    containers, services = root["containers"], root["services"]
    if isinstance(containers, str) or isinstance(services, str):
        show(containers if isinstance(containers, str) else services)
        return
    skip = {r["CON_ID"] for r in containers if r["NAME"] in ("CDB$ROOT", "PDB$SEED")}
    options = {r["SERVICE"]: r["CONTAINER"] for r in services if r["CON_ID"] not in skip}
    options = dict(sorted(options.items()))
    if not options:
        st.warning("No PDB service is running.")
        return
    st.caption("Only pluggable databases are offered here, never the CDB root.")
    target = st.selectbox("PDB (connects through its service name)", options, format_func=lambda svc: f"{options[svc]}  (service {svc})")
    try:
        ts_names, ts_default = tm.user_tablespaces(ensure_storage(conn, ss), options[target])
    except (oracledb.Error, ValueError) as err:
        ts_names, ts_default = [], None
        st.warning("Could not read the tablespaces of this PDB: " + str(err).strip().splitlines()[0])
    allowed_ts = ts_names if policy["any_tablespace"] else [n for n in ts_names if n in policy["tablespaces"]]
    policy = dict(policy, tablespaces=allowed_ts)                       # the real tablespaces of THIS PDB
    if allowed_ts:
        st.caption(f"Tablespaces in {options[target]} that users can be given: {', '.join(allowed_ts)}. Default for new objects in this PDB: {ts_default}.")
    else:
        st.warning(f"{options[target]} has no ordinary permanent tablespace (its default is {ts_default}, which is reserved for the database), so a user cannot be "
                   "created here yet. Create a tablespace first in the Tablespace self-service tab.")

    with st.expander("One-time setup by the DBA for this PDB"):
        st.caption(f"Creates {policy['delegated_user']} in this PDB with only what this tab needs. Run once per PDB.")
        with st.form("delegate_setup"):
            s1, s2, s3 = st.columns([2, 2, 1])
            setup_user = s1.text_input("Administrator user", "sys", key="su")
            setup_pw = s2.text_input("Administrator password", type="password", key="sp")
            setup_dba = s3.checkbox("AS SYSDBA", value=True, key="sd")
            delegate_pw = st.text_input(f"Password to set for {policy['delegated_user']}", type="password")
            do_setup = st.form_submit_button("Enable self-service in this PDB")
        if do_setup:
            try:
                with oc.connect_admin(conn["host"], conn["port"], target, setup_user.strip(), setup_pw, setup_dba, 20) as admin:
                    lines = um.install_delegate(admin, policy, delegate_pw)
                oc.audit(requested_by="DBA", action="enable self-service", service=target, outcome="ok", detail="; ".join(lines))
                st.success("\n\n".join(lines))
            except (oracledb.Error, ValueError) as err:
                st.error(str(err).strip())

    action = st.radio("Action", ["Create user", "Grant / revoke privileges", "Reset password / unlock", "Drop user"], horizontal=True)
    with st.form("selfservice"):
        d1, d2 = st.columns(2)
        delegated = d1.text_input("Delegated account", policy["delegated_user"])
        delegated_pw = d2.text_input("Delegated account password (empty = use USER_MGR_PASSWORD from .env if set)", type="password")
        r1, r2 = st.columns(2)
        requested_by = r1.text_input("Requested by (your name or team) - required")
        reason = r2.text_input("Reason or reference (optional)")
        user_name = st.text_input("User name")
        grant, revoke, password, typed = [], [], "", ""
        tablespace, quota, profile, unlock = (allowed_ts or [""])[0], 100, policy["profiles"][0], True
        if action == "Create user":
            password = st.text_input("Initial password (min 8 characters)", type="password")
            q1, q2, q3 = st.columns(3)
            tablespace = q1.selectbox("Default tablespace (of this PDB)", allowed_ts or ["(none in this PDB)"],
                                      index=allowed_ts.index(ts_default) if ts_default in allowed_ts else 0)
            quota = q2.number_input("Quota (MB)", 0, policy["max_quota_mb"], min(100, policy["max_quota_mb"]))
            profile = q3.selectbox("Profile", policy["profiles"])
            grant = st.multiselect("Privileges to grant", policy["privileges"], default=["CREATE SESSION"])
        elif action == "Grant / revoke privileges":
            grant = st.multiselect("Grant", policy["privileges"])
            revoke = st.multiselect("Revoke", policy["privileges"])
        elif action == "Reset password / unlock":
            password = st.text_input("New password (min 8 characters)", type="password")
            unlock = st.checkbox("Also unlock the account", value=True)
        else:
            typed = st.text_input("Type the user name again to confirm the drop")
        b1, b2 = st.columns([1, 1])
        go = b1.form_submit_button(action, type="primary", disabled=(action == "Create user" and not allowed_ts))
        listing = b2.form_submit_button("List users I can manage")

    delegated_pw = delegated_pw or os.environ.get(f"{delegated.strip().upper()}_PASSWORD", "")   # optional: kept in .env instead of typed
    if go or listing:
        if not delegated_pw:
            st.error("Enter the delegated account password.")
        elif go and not requested_by.strip():
            st.error("'Requested by' is required: it goes into the audit log.")
        else:
            try:
                with oc.connect_explicit(conn["host"], conn["port"], target, delegated.strip(), delegated_pw, conn["timeout"]) as c:
                    cur = c.cursor()
                    if listing:
                        users = um.manageable_users(cur, policy)
                        st.caption(f"{len(users)} manageable user(s) in {target}")
                        show(users, "No user matches the naming rule yet.")
                    else:
                        if action == "Create user":
                            lines = um.create_user(cur, policy, user_name, password, tablespace, quota, profile, grant)
                        elif action == "Grant / revoke privileges":
                            lines = um.change_privileges(cur, policy, user_name, grant, revoke)
                        elif action == "Reset password / unlock":
                            lines = um.reset_password(cur, policy, user_name, password, unlock)
                        else:
                            lines = um.drop_user(cur, policy, user_name, typed)
                        oc.audit(requested_by=requested_by.strip(), reason=reason.strip(), action=action, service=target,
                                 target_user=user_name.strip().upper(), outcome="ok", detail="; ".join(lines))
                        st.success("Done.\n\n" + "\n\n".join(f"`{line}`" for line in lines))
            except (um.PolicyError, oracledb.Error, ValueError) as err:
                if go:
                    oc.audit(requested_by=requested_by.strip(), reason=reason.strip(), action=action, service=target,
                             target_user=user_name.strip().upper(), outcome="refused", detail=str(err).strip().splitlines()[0])
                st.error(str(err).strip())
                hint = oc.hint_for(str(err))
                if hint:
                    st.info("Hint: " + hint)

    st.subheader("Recent actions (audit log)")
    show(oc.read_audit(15), "No actions recorded yet.")



# ------------------------------------------------------------------------- tablespace self-service
def pdb_service_options(root):
    containers, services = root["containers"], root["services"]
    if isinstance(containers, str) or isinstance(services, str):
        return None
    skip = {r["CON_ID"] for r in containers if r["NAME"] in ("CDB$ROOT", "PDB$SEED")}
    return dict(sorted({r["SERVICE"]: r["CONTAINER"] for r in services if r["CON_ID"] not in skip}.items()))


def fetch_storage(conn):
    """Storage of every PDB, read from the CDB root with the monitoring account (no extra login)."""
    with oc.connect_explicit(conn["host"], conn["port"], conn["service"], conn["user"], conn["password"], conn["timeout"]) as c:
        return tm.load_storage(c.cursor())


def tab_tablespaces(conn, root, ss):
    pol = tm.policy()
    top = st.columns([6, 1])
    top[0].markdown("#### Storage of every pluggable database")
    if top[1].button("Refresh", key="ts_refresh"):
        ss.pop("storage", None)
    if "storage" not in ss:
        try:
            with st.spinner("Reading the storage of every PDB ..."):
                ss["storage"] = fetch_storage(conn)
        except (oracledb.Error, ValueError) as err:
            error_box(err, "Cannot read the storage information")
            return
    storage = ss["storage"]
    st.caption("Read with the monitoring account you connected with; no other login is needed to look. Used and free space are inside the datafiles "
               "(from the data dictionary). Temporary tablespaces show only their size.")
    if "Free" in storage.get("edition", ""):
        st.info("This is Oracle Database Free: a request that pushes the allocated space past its 12 GB limit is refused with ORA-12954, whatever the "
                "size you ask for. Measured in this lab: a single new file of 3 GB was accepted and 3.5 GB was refused, a larger autoextend MAXSIZE was "
                "accepted. Shrinking an over-sized, mostly empty datafile (use 'Extend a datafile' with a smaller total) gives headroom back.")
    if storage["filesystems"] is None:
        st.warning("File-system capacity is not available: the collector has not been installed. A database cannot see the free space of its "
                   "server's file systems, so a small job on the database host stores `df` in the table C##FSMON.FS_USAGE "
                   "(lab: run ./lab/fs_collector.sh setup, then collect or loop).")
    if not storage["pdbs"]:
        st.info("No pluggable database is open.")
        return
    views = {p["CON_ID"]: tm.pdb_view(storage, p["CON_ID"]) for p in storage["pdbs"] if p["OPEN_MODE"].startswith("READ")}
    for pdb in storage["pdbs"]:
        view = views.get(pdb["CON_ID"])
        limit = f"{pdb['LIMIT_MB']} MB" if int(pdb["LIMIT_MB"]) else "none"
        with st.expander(f"{pdb['NAME']}  |  {pdb['OPEN_MODE']}  |  {pdb['TOTAL_MB']} MB  |  Oracle storage limit: {limit}", expanded=True):
            if view is None:
                st.write("This PDB is not open: its tablespaces cannot be read.")
                continue
            st.markdown("**Datafiles** (tablespace, file, used and free space with percentages)")
            show(view["files"])
            st.markdown("**File systems under these files** (total, used and free of the whole file system, with this PDB's share)")
            show(view["filesystems"])

    st.divider()
    st.markdown("#### Add or expand storage (self-service)")
    st.info(f"Application teams can create a tablespace, add a datafile in the same directory as the tablespace's existing files, extend a datafile "
            f"or change its autoextend. For this you sign in with the delegated login {pol['user']}. There is no size cap: limits are shown as warnings. "
            f"The checks run inside the database (package {pol['owner']}.TS_ADMIN) and only ordinary permanent tablespaces can change, "
            f"never SYSTEM, SYSAUX, UNDO or TEMP.")
    options = pdb_service_options(root)
    open_names = {v["pdb"]["NAME"] for v in views.values()}
    options = {svc: name for svc, name in (options or {}).items() if name in open_names}
    if not options:
        st.warning("No open PDB with a running service.")
        return
    target = st.selectbox("PDB (connects through its service name)", options, key="ts_target",
                          format_func=lambda svc: f"{options[svc]}  (service {svc})")
    view = next(v for v in views.values() if v["pdb"]["NAME"] == options[target])
    info = view["info"]

    with st.expander("One-time setup by the DBA for this PDB"):
        st.caption(f"Installs the checking package and the login {pol['user']} (EXECUTE on the package plus read access). "
                   "Optionally sets an Oracle-enforced total size limit for the PDB.")
        with st.form("ts_setup"):
            s1, s2, s3 = st.columns([2, 2, 1])
            setup_user = s1.text_input("Administrator user", "sys", key="ts_su")
            setup_pw = s2.text_input("Administrator password", type="password", key="ts_sp")
            setup_dba = s3.checkbox("AS SYSDBA", value=True, key="ts_sd")
            where = st.multiselect("Install in these PDBs (the login exists per PDB)", list(options), default=[target],
                                   format_func=lambda svc: f"{options[svc]}  (service {svc})")
            delegate_pw = st.text_input(f"Password for {pol['user']} (empty = update the checking package only and keep the existing password)", type="password")
            limit_mb = st.text_input("Oracle storage limit in MB for each chosen PDB (empty = leave unchanged, 0 = remove the limit)", "")
            go_setup = st.form_submit_button("Apply setup")
        if go_setup:
            try:
                lines = []
                if not where:
                    raise ValueError("Choose at least one PDB.")
                for svc in where:
                    with oc.connect_admin(conn["host"], conn["port"], svc, setup_user.strip(), setup_pw, setup_dba, 20) as admin:
                        lines.append(f"== {options[svc]}")
                        lines += tm.install(admin, pol, delegate_pw)
                        if limit_mb.strip():
                            lines.append(tm.set_pdb_storage_limit(admin, None if limit_mb.strip() == "0" else limit_mb.strip()))
                    oc.audit(requested_by="DBA", action="tablespace self-service setup", service=svc, outcome="ok", detail="; ".join(lines[-4:]))
                ss["storage"] = fetch_storage(conn)
                st.success("\n\n".join(lines))
            except (oracledb.Error, ValueError) as err:
                st.error(str(err).strip())

    budget = pol["budgets"].get(target, pol["budgets"].get("default"))
    limit_rows, room = tm.headroom(info, budget)
    m1, m2, m3 = st.columns(3)
    m1.metric("PDB size now (datafiles + tempfiles)", f"{info['total_mb']} MB")
    m2.metric("Still available before the first limit", "no limit known" if room is None else f"{room} MB")
    m3.metric("Oracle's limit for one smallfile datafile", "32 GB (8 KB blocks)")
    show(limit_rows, "No limit is known for this PDB.")
    fs_free = [r["FS_FREE_MB"] for r in view["filesystems"] if r["FS_FREE_MB"] != "n/a"]
    if fs_free:
        st.caption(f"Free space on the file system(s) under this PDB's files: {', '.join(str(x) + ' MB' for x in fs_free)} (from the collector).")
        room_fs = min(int(x) for x in fs_free)
        room = room_fs if room is None else min(room, room_fs)

    st.markdown("**Sign in to change anything**")
    c1, c2 = st.columns(2)
    ts_user = c1.text_input("Delegated login", pol["user"], key="ts_user")
    env_name = f"{pol['user']}_PASSWORD"
    ts_pw = c2.text_input("Delegated login password" + (f" (empty = use {env_name} from .env)" if os.environ.get(env_name) else ""),
                          type="password", key="ts_pw")
    r1, r2 = st.columns(2)
    requested_by = r1.text_input("Requested by (your name or team) - required", key="ts_by")
    reason = r2.text_input("Reason or reference (optional)", key="ts_reason")
    password = ts_pw or os.environ.get(env_name, "")

    if "ts_result" in ss:
        kind, lines = ss.pop("ts_result")
        (st.success if kind == "ok" else st.error)("\n\n".join(lines))

    changeable = [t["TABLESPACE_NAME"] for t in info["tablespaces"]
                  if t["CONTENTS"] == "PERMANENT" and t["TABLESPACE_NAME"] not in ("SYSTEM", "SYSAUX")]
    action = st.radio("Action", ["Create tablespace", "Add a datafile to a tablespace", "Extend a datafile", "Change autoextend of a datafile"],
                      horizontal=True, key="ts_action")
    grow, summary, run, what = 0, "", None, ""
    system_dir = next((f["DIRECTORY"] for f in info["datafiles"] if f["TABLESPACE_NAME"] == "SYSTEM"), "")

    if action == "Create tablespace":
        a1, a2, a3, a4, a5 = st.columns([2, 2, 1, 1, 2])
        name = a1.text_input("Tablespace name", key="ts_c_name")
        size = a2.number_input("Initial size (MB)", 10, MAX_MB_INPUT, 100, key="ts_c_size")
        auto = a3.checkbox("Autoextend", value=True, key="ts_c_auto")
        unl = a4.checkbox("Unlimited", value=False, key="ts_c_unl")
        maxmb = a5.number_input("Maximum size (MB)", 10, MAX_MB_INPUT, 1024, key="ts_c_max", disabled=unl or not auto)
        limit_text = "unlimited" if unl else f"{maxmb} MB"
        default_name = f"{(name or 'name').strip().lower()}01.dbf"
        l1, l2 = st.columns(2)
        man_dir = l1.text_input(f"Datafile directory (optional; empty = {system_dir})", key="ts_c_dir",
                                help=f"Must already exist on the database server and be under {pol['prefix'] or 'any directory'}")
        man_file = l2.text_input(f"Datafile name (optional; empty = {default_name})", key="ts_c_file")
        where = man_dir.strip() or system_dir
        where += "" if where.endswith("/") else "/"
        fname = man_file.strip() or default_name
        fname += "" if fname.lower().endswith(".dbf") else ".dbf"
        grow = int(size)
        summary = f"New file: {where}{fname}, {size} MB" + (f", autoextend up to {limit_text}" if auto else ", fixed size")
        run = lambda cur: tm.call(cur, pol, "create_tablespace", name.strip(), size, "Y" if auto else "N", None if unl else maxmb,
                                  man_dir.strip() or None, man_file.strip() or None)
        what = f"create tablespace {name.strip().upper()}"
    elif action == "Add a datafile to a tablespace":
        addable = [n for n in changeable if next(t for t in info["tablespaces"] if t["TABLESPACE_NAME"] == n)["BIGFILE"] != "YES"]
        bigfiles = [n for n in changeable if n not in addable]
        if bigfiles:
            st.caption("Bigfile tablespaces hold exactly one datafile and cannot get a second one; extend their file instead: " + ", ".join(bigfiles))
        if not addable:
            st.warning("No tablespace here can take another datafile. Create one first (new tablespaces are created as ordinary smallfile tablespaces).")
            return
        picked = st.selectbox("Tablespace", addable, key="ts_a_ts")
        files = [f for f in info["datafiles"] if f["TABLESPACE_NAME"] == picked]
        tsrow = next(t for t in info["tablespaces"] if t["TABLESPACE_NAME"] == picked)
        st.caption(f"{picked} now has {len(files)} datafile(s) totalling {tsrow['FILE_MB']} MB, {tsrow['FREE_IN_FILES_MB']} MB free, in {files[-1]['DIRECTORY']}")
        a1, a2, a3, a4 = st.columns([2, 1, 1, 2])
        size = a1.number_input("Size of the new datafile (MB)", 10, MAX_MB_INPUT, 100, key="ts_a_size")
        auto = a2.checkbox("Autoextend", value=True, key="ts_a_auto")
        unl = a3.checkbox("Unlimited", value=False, key="ts_a_unl")
        maxmb = a4.number_input("Maximum size (MB)", 10, MAX_MB_INPUT, 1024, key="ts_a_max", disabled=unl or not auto)
        limit_text = "unlimited" if unl else f"{maxmb} MB"
        default_dir, default_name = files[-1]["DIRECTORY"], f"{picked.lower()}{len(files) + 1:02d}.dbf"
        l1, l2 = st.columns(2)
        man_dir = l1.text_input(f"Datafile directory (optional; empty = {default_dir}, where the existing files are)", key="ts_a_dir",
                                help=f"Must already exist on the database server and be under {pol['prefix'] or 'any directory'}")
        man_file = l2.text_input(f"Datafile name (optional; empty = {default_name})", key="ts_a_file")
        where = man_dir.strip() or default_dir
        where += "" if where.endswith("/") else "/"
        fname = man_file.strip() or default_name
        fname += "" if fname.lower().endswith(".dbf") else ".dbf"
        grow = int(size)
        summary = (f"New file: {where}{fname}, {size} MB"
                   + (f", autoextend up to {limit_text}" if auto else ", fixed size")
                   + f". {picked} will have {int(tsrow['FILE_MB']) + int(size)} MB in files and {int(tsrow['FREE_IN_FILES_MB']) + int(size)} MB free")
        run = lambda cur: tm.call(cur, pol, "add_datafile", picked, size, "Y" if auto else "N", None if unl else maxmb,
                                  man_dir.strip() or None, man_file.strip() or None)
        what = f"add datafile to {picked}"
    else:
        files = [f for f in info["datafiles"] if f["TABLESPACE_NAME"] in changeable]
        if not files:
            st.warning("No ordinary permanent tablespace exists in this PDB yet. Create one first.")
            return
        labels = {f["FILE_ID"]: f"file {f['FILE_ID']}: {f['TABLESPACE_NAME']} / {f['FILE_NAME']}  ({f['SIZE_MB']} MB)" for f in files}
        file_id = st.selectbox("Datafile", list(labels), format_func=lambda i: labels[i], key="ts_e_file")
        current = next(f for f in files if f["FILE_ID"] == file_id)
        tsrow = next(t for t in info["tablespaces"] if t["TABLESPACE_NAME"] == current["TABLESPACE_NAME"])
        st.caption(f"Directory {current['DIRECTORY']}. Tablespace {tsrow['TABLESPACE_NAME']}: {tsrow['FILE_MB']} MB in files, "
                   f"{tsrow['USED_MB']} MB used, {tsrow['FREE_IN_FILES_MB']} MB free. This file: autoextend {current['AUTOEXTENSIBLE']}, maximum {current['MAX_MB']} MB.")
        size_now = int(current["SIZE_MB"])
        if action == "Extend a datafile":
            e1, e2 = st.columns(2)
            how = e1.radio("Give the change as", ["Add MB", "New total size (MB)"], horizontal=True, key="ts_e_how",
                           help="A smaller 'New total size' shrinks the file. Oracle refuses to shrink below the space already used (ORA-03297).")
            amount = e2.number_input("MB", 1, MAX_MB_INPUT, 100, key="ts_e_amt")
            new_size = size_now + int(amount) if how == "Add MB" else int(amount)
            grow = new_size - size_now
            summary = (f"File goes from {size_now} MB to {new_size} MB (change {grow:+d} MB). {tsrow['TABLESPACE_NAME']} will have "
                       f"{int(tsrow['FREE_IN_FILES_MB']) + grow} MB free in its files." + ("  This SHRINKS the file." if grow < 0 else ""))
            if new_size > 32 * 1024:
                summary += "  >> above 32 GB: Oracle will refuse this for a smallfile datafile"
            run = lambda cur: tm.call(cur, pol, "resize_datafile", int(file_id), new_size)
            what = f"resize datafile {file_id} to {new_size} MB"
        else:
            e1, e2, e3 = st.columns([1, 1, 2])
            auto = e1.checkbox("Autoextend on", value=current["AUTOEXTENSIBLE"] == "YES", key="ts_x_auto")
            unl = e2.checkbox("Unlimited", value=False, key="ts_x_unl")
            maxmb = e3.number_input("Maximum size (MB)", 10, MAX_MB_INPUT, max(size_now, 10), key="ts_x_max", disabled=unl or not auto)
            limit_text = "unlimited" if unl else f"{maxmb} MB"
            summary = f"Autoextend {'ON up to ' + limit_text if auto else 'OFF'} for file {file_id} (now {size_now} MB)"
            run = lambda cur: tm.call(cur, pol, "set_autoextend", int(file_id), "Y" if auto else "N", None if unl else maxmb)
            what = f"change autoextend of datafile {file_id}"

    st.info(summary)
    if room is not None and grow > room:
        st.warning(f"This needs {grow} MB but only {room} MB are still available before the first limit. You can still try: Oracle or the "
                   "operating system will refuse it if it really does not fit.")
    if st.button(action, key="ts_apply"):
        if not requested_by.strip():
            st.error("'Requested by' is required: it goes into the audit log.")
        elif not password:
            st.error("Enter the delegated login password.")
        else:
            try:
                with oc.connect_explicit(conn["host"], conn["port"], target, ts_user.strip(), password, conn["timeout"]) as c:
                    run(c.cursor())
                oc.audit(requested_by=requested_by.strip(), reason=reason.strip(), action="tablespace: " + what, service=target,
                         target_user="", outcome="ok", detail=summary)
                ss["storage"] = fetch_storage(conn)
                ss["ts_result"] = ("ok", [f"Done: {what}.", summary])
            except (oracledb.Error, ValueError) as err:
                oc.audit(requested_by=requested_by.strip(), reason=reason.strip(), action="tablespace: " + what, service=target,
                         target_user="", outcome="refused", detail=str(err).strip().splitlines()[0])
                message = str(err).strip()
                if "PLS-00306" in message or "PLS-00302" in message:
                    message += ("\n\nThe checking package in this PDB is older than this page (it has no optional file location). Open 'One-time setup', "
                                "tick this PDB, leave the password empty and press Apply setup to update it.")
                if "ORA-01017" in message:
                    message += (f"\n\n{pol['user']} may not exist in {target}: the one-time setup creates it separately in every PDB "
                                f"(open 'One-time setup', tick this PDB). Otherwise the password is wrong.")
                ss["ts_result"] = ("err", [message])
            st.rerun()



# ------------------------------------------------------------------------- Performance Insight (PI)
def pi_bind_values(sql, con_id, mins, sql_id=""):
    wanted = {"con": con_id, "mins": mins, "sql_id": sql_id, "inst": st.session_state.get("pi_inst_id", 0)}
    return {name: wanted[name] for name in wanted if f":{name}" in sql}


def pi_query(cursor, sql, con_id, mins, sql_id=""):
    return oc.run_query(cursor, sql, pi_bind_values(sql, con_id, mins, sql_id))


def pi_connect(conn, service=None, call_timeout=None, action=None):
    """Connection to the root (service None) or to one PDB (service = its name in lower case).
    A PDB is reached by logging in to the root service and switching into it (ALTER SESSION SET CONTAINER): no PDB service name or listener
    registration is needed. When the account cannot switch (no SET CONTAINER), the PDB's own service is used instead."""
    if conn.get("mode") == "ssh":                          # sudo su - oracle + sqlplus / as sysdba: SYS can always switch containers
        root = not service or service == conn["service"] or not conn.get("is_cdb", True) or service.upper() == "CDB$ROOT"
        container = None if root else service
        if container and not oc.CONTAINER_RE.match(container):
            raise ValueError(f"Unexpected container name: {container!r}")
        return conn["ssh"].connection(conn["sid"], conn["home"], container, call_timeout)
    args = (conn["host"], conn["port"])
    login = dict(user=conn["user"], password=conn["password"], timeout=conn["timeout"], call_timeout=call_timeout, action=action, sysdba=conn.get("sysdba", False))
    if not service or service == conn["service"] or not conn.get("is_cdb", True) or service.upper() == "CDB$ROOT":
        return oc.connect_explicit(*args, conn["service"], **login)
    if conn.get("switch_ok", True):
        root = oc.connect_explicit(*args, conn["service"], **dict(login, call_timeout=None))
        try:
            oc.set_container(root, service)
            if call_timeout:
                root.call_timeout = int(call_timeout)
            return root
        except (oracledb.Error, ValueError) as err:
            root.close()
            if isinstance(err, ValueError):
                raise
            if "ORA-01031" in str(err):
                conn["switch_ok"] = False                  # this account cannot switch: use the PDB services from now on
            elif "ORA-65011" in str(err):                  # the PDB does not exist (any more)
                raise
    return oc.connect_explicit(*args, service, **login)


def hist_connect(conn, service):
    """History queries read AWR/ASH: tag the session and cancel any statement running longer than 90 seconds."""
    return pi_connect(conn, service, call_timeout=90000, action="HISTORY")


def pi_run(conn, analysis, con_id, mins, sql_id=""):
    with pi_connect(conn) as c:
        rows = pi_query(c.cursor(), analysis["sql"], con_id, mins, sql_id)
    inst = st.session_state.get("pi_inst_id", 0)
    if inst and not analysis.get("all_instances"):
        rows = [r for r in rows if r.get("INST_ID") in (None, str(inst))]
    return rows


def io_latency_now(conn, analysis, con_id, mins):
    """Read the cumulative counters twice, a few seconds apart, and return the latency of just that interval next to the lifetime average."""
    seconds = analysis["delta_seconds"]
    with pi_connect(conn) as c:
        cur = c.cursor()
        first = pi_query(cur, analysis["sql"], con_id, mins)
        t0 = time.time()
        time.sleep(seconds)
        second = pi_query(cur, analysis["sql"], con_id, mins)
        elapsed = max(time.time() - t0, 0.001)
    inst = st.session_state.get("pi_inst_id", 0)
    before = {(r["INST_ID"], r["EVENT"]): r for r in first}
    out = []
    for r in second:
        if inst and r["INST_ID"] != str(inst):
            continue
        b = before.get((r["INST_ID"], r["EVENT"]))
        waits = int(r["TOTAL_WAITS"]) - (int(b["TOTAL_WAITS"]) if b else 0)
        micro = int(r["WAITED_MICRO"]) - (int(b["WAITED_MICRO"]) if b else 0)
        total = int(r["TOTAL_WAITS"])
        out.append({"INST_ID": r["INST_ID"], "EVENT": r["EVENT"], "WAITS_IN_INTERVAL": waits, "WAITS_PER_SEC": round(waits / elapsed, 1),
                    "AVG_MS_NOW": round(micro / waits / 1000, 2) if waits else "no waits",
                    "AVG_MS_SINCE_START": round(int(r["WAITED_MICRO"]) / total / 1000, 2) if total else "",
                    "INTERVAL_SECS": round(elapsed, 1)})
    return out


def compare_verdict(rows):
    """Plain-language reading of the per-instance table."""
    if len(rows) < 2:
        return "info", "Only one instance is up in this cluster, so there is nothing to compare. On a RAC cluster this shows one row per instance."
    load = {r["INST_ID"]: float(r["AVG_ACTIVE_SESSIONS"] or 0) for r in rows}
    top = max(load, key=load.get)
    others = [v for k, v in load.items() if k != top]
    mean_others = sum(others) / len(others)
    cluster = {r["INST_ID"]: int(r["CLUSTER_SECS"] or 0) for r in rows}
    notes = []
    if load[top] >= 0.5 and load[top] > 2 * max(mean_others, 0.1):
        notes.append(f"Instance {top} carries the load: {load[top]} average active sessions against {round(mean_others, 2)} on the others. "
                     "A local problem: check which services and modules run on that instance, then use the Instance box to drill into it.")
    elif max(load.values()) < 0.5:
        notes.append("No instance is busy in this window.")
    else:
        notes.append("The instances are similar, so the problem is database-wide (a shared SQL, a hot object or a plan change) rather than one node.")
    total_cluster = sum(cluster.values())
    total_all = sum(int(r["CPU_SECS"] or 0) + int(r["IO_SECS"] or 0) + int(r["CONCURRENCY_SECS"] or 0) + int(r["CLUSTER_SECS"] or 0)
                    + int(r["COMMIT_SECS"] or 0) + int(r["APPLICATION_SECS"] or 0) for r in rows)
    if total_all and total_cluster / total_all > 0.2:
        notes.append("More than 20% of the time is Cluster waits (gc events): the instances are fighting over the same blocks. See the table below.")
    return "warning", " ".join(notes)


def cpu_verdict(rows):
    """Plain-language reading of the CPU-bound table (one row per instance)."""
    notes, level = [], "info"
    for r in rows:
        cpus, on_cpu, pct = dq.num(r["CPUS"], 0), dq.num(r["AVG_SESSIONS_ON_CPU"], 0), dq.num(r["PCT_TIME_ON_CPU"])
        host = dq.num(r["HOST_CPU_PCT"])
        if pct is None:
            notes.append(f"Instance {r['INST_ID']}: no active sessions in the window.")
            continue
        if pct >= 70 and cpus and (on_cpu >= 0.75 * cpus or (host or 0) >= 85):
            level = "error"
            notes.append(f"Instance {r['INST_ID']} is CPU-bound: {pct:g}% of the active time is on CPU and {on_cpu:g} sessions run on {cpus:g} CPUs"
                         + (f" (host CPU {host:g}%)" if host is not None else "") + ". Find the SQL with Top SQL by CPU, then its cost per execution and plan.")
        elif pct >= 70:
            level = "warning" if level == "info" else level
            notes.append(f"Instance {r['INST_ID']}: the time is mostly on CPU ({pct:g}%), but there is still CPU to spare ({on_cpu:g} of {cpus:g}). "
                         "A slow single SQL burning CPU (bad plan, too many gets per run) rather than a saturated server.")
        else:
            notes.append(f"Instance {r['INST_ID']}: only {pct:g}% of the active time is on CPU: the sessions mostly WAIT. Check Top wait events.")
        if host is not None and host >= 85 and pct < 50:
            notes.append(f"Host CPU on instance {r['INST_ID']} is {host:g}% although the database is not the busy part: something else on the server uses the CPU.")
    return level, " ".join(notes)


def timeline_has_switch(timeline):
    return len({r["PHV"] for r in timeline}) > 1


def shared_cursor_reasons(conn, sql_id, con_id):
    """Why Oracle created each extra child cursor: the columns of gv$sql_shared_cursor that are 'Y', per instance and child."""
    out = {}
    try:
        with pi_connect(conn) as c:
            rows = oc.run_query(c.cursor(), "SELECT * FROM gv$sql_shared_cursor WHERE sql_id = :sql_id AND (:con = 0 OR con_id = :con)", {"sql_id": sql_id, "con": con_id})
    except oracledb.Error:
        return out
    skip = {"INST_ID", "SQL_ID", "ADDRESS", "CHILD_ADDRESS", "CHILD_NUMBER", "CON_ID", "REASON", "CON_DBID"}
    for r in rows:
        why = [k for k, v in r.items() if k not in skip and v == "Y"]
        out[(r["INST_ID"], r["CHILD_NUMBER"])] = ", ".join(why)
    return out


PLAN_FORMATS = {
    "Estimates (TYPICAL)": "TYPICAL +PEEKED_BINDS",
    "Estimates vs actuals, last run (ALLSTATS LAST)": "ALLSTATS LAST +PEEKED_BINDS +COST",
    "Estimates vs actuals, all runs (ALLSTATS)": "ALLSTATS +COST",
    "Everything (ADVANCED: outline, binds)": "ADVANCED",
}
# DBMS_XPLAN.DISPLAY over GV$SQL_PLAN_STATISTICS_ALL reads the cursor of ANY RAC instance (DISPLAY_CURSOR only sees the instance you are on)
GV_PLAN_SQL = "SELECT plan_table_output FROM TABLE(DBMS_XPLAN.DISPLAY('GV$SQL_PLAN_STATISTICS_ALL', NULL, :fmt, :preds))"
SQLMON_RUNS_SQL = """
SELECT inst_id, sql_exec_id, TO_CHAR(sql_exec_start, 'YYYY-MM-DD HH24:MI:SS') started, status, username, module,
       ROUND(elapsed_time / 1e6, 1) elapsed_s, ROUND(cpu_time / 1e6, 1) cpu_s, ROUND(user_io_wait_time / 1e6, 1) io_s,
       ROUND(application_wait_time / 1e6, 1) lock_s, ROUND(concurrency_wait_time / 1e6, 1) concurrency_s, ROUND(cluster_wait_time / 1e6, 1) cluster_s,
       buffer_gets, disk_reads, px_servers_allocated px_servers
FROM   gv$sql_monitor WHERE sql_id = :sql_id AND px_server# IS NULL ORDER BY sql_exec_start DESC FETCH FIRST 10 ROWS ONLY"""
SQLMON_REPORT_SQL = """
SELECT DBMS_SQLTUNE.REPORT_SQL_MONITOR(sql_id => :sql_id, sql_exec_id => :eid, sql_exec_start => TO_DATE(:started, 'YYYY-MM-DD HH24:MI:SS'),
                                       inst_id => :inst, type => 'TEXT', report_level => 'ALL') report FROM dual"""


def plan_lines(cur, sql_id, inst, child, fmt):
    """The plan of one cursor on one instance; falls back to DISPLAY_CURSOR (this instance only) when the GV$ form returns nothing."""
    preds = f"inst_id = {int(inst)} AND sql_id = '{sql_id}' AND child_number = {int(child)}"     # sql_id is checked: 13 letters and digits
    try:
        got = [r["PLAN_TABLE_OUTPUT"] for r in oc.run_query(cur, GV_PLAN_SQL, {"fmt": fmt, "preds": preds})]
    except oracledb.Error:
        got = []
    if not any(l.strip().startswith("Plan hash value") for l in got):
        try:
            got = [r["PLAN_TABLE_OUTPUT"] for r in oc.run_query(cur, "SELECT plan_table_output FROM TABLE(DBMS_XPLAN.DISPLAY_CURSOR(:sql_id, :child, :fmt))",
                                                                {"sql_id": sql_id, "child": int(child), "fmt": fmt})]
        except oracledb.Error:
            got = []
        if any("cannot fetch plan" in l or "could not be found" in l for l in got):
            got = []
    return got


def plan_format_picker():
    label = st.radio("Plan format", list(PLAN_FORMATS), horizontal=True, key="plan_fmt",
                     help="A-Rows, A-Time and Buffers (actuals) exist only when the statement ran with /*+ GATHER_PLAN_STATISTICS */ or "
                          "statistics_level = ALL, or when SQL Monitor captured it (see below). E-Rows far from A-Rows = bad statistics or a bad estimate.")
    return PLAN_FORMATS[label]


def render_plan_and_indexes(conn, sql_id, pdb, fmt=PLAN_FORMATS["Estimates (TYPICAL)"]):
    """Plan of every distinct plan in memory (any instance), then the indexes of the tables in it. Falls back to the newest plan in AWR when the cursor
    is not in memory. Returns False when no plan can be shown at all (for example a PL/SQL block)."""
    st.markdown("**Execution plan** (one per plan hash value, read from the instance that holds the cursor)")
    from_awr = False
    no_actuals = False
    try:
        with pi_connect(conn, service_for(conn, pdb)) as c:
            cur = c.cursor()
            kids = oc.run_query(cur, "SELECT inst_id, child_number c, plan_hash_value phv, executions FROM gv$sql WHERE sql_id = :sql_id "
                                     "ORDER BY last_active_time DESC", {"sql_id": sql_id})
            seen, picked = set(), []
            for k in kids:                       # one child per plan: fifty children with the same plan are one plan to read
                if k["PHV"] not in seen:
                    seen.add(k["PHV"])
                    picked.append(k)
            blocks, missing = [], []
            for k in picked[:4]:
                got = plan_lines(cur, sql_id, k["INST_ID"], k["C"], fmt)
                if got:
                    blocks.append((k, [f"-- instance {k['INST_ID']}, child {k['C']}, plan hash value {k['PHV']}, executions {k['EXECUTIONS']}"] + got))
                    if fmt.startswith("ALLSTATS") and not oc.run_query(cur, "SELECT 1 FROM gv$sql_plan_statistics WHERE inst_id = :i AND sql_id = :sql_id "
                                                                           "AND child_number = :c AND ROWNUM = 1", {"i": int(k["INST_ID"]), "sql_id": sql_id, "c": int(k["C"])}):
                        no_actuals = True
                else:
                    missing.append(k["C"])
            lines = [l for _, got in blocks for l in got + [""]]
            if not blocks:           # not in memory: the newest plan AWR holds
                newest = oc.run_query(cur, "SELECT plan_hash_value phv FROM (SELECT s.plan_hash_value FROM dba_hist_sqlstat s WHERE s.sql_id = :sql_id AND s.dbid = TO_NUMBER(SYS_CONTEXT('USERENV', 'CON_DBID')) "
                                           "ORDER BY s.snap_id DESC) WHERE ROWNUM = 1", {"sql_id": sql_id})
                if newest:
                    lines = [r["PLAN_TABLE_OUTPUT"] for r in oc.run_query(cur, "SELECT plan_table_output FROM TABLE(DBMS_XPLAN.DISPLAY_AWR(:sql_id, :phv, NULL, 'TYPICAL'))",
                                                                          {"sql_id": sql_id, "phv": int(newest[0]["PHV"])})]
                    from_awr = bool(lines)
            idx = oc.run_query(cur, pq.LOOKUP_INDEXES, {"sql_id": sql_id}) if blocks else []
    except (oracledb.Error, ValueError) as err:
        st.info("The plan could not be displayed (the cursor may have aged out, or the account cannot reach that PDB): "
                + str(err).strip().splitlines()[0])
        return False
    if not lines:
        st.caption("No plan in memory or in AWR for this SQL ID.")
        return False
    if from_awr:
        st.caption("The cursor is not in memory (just purged, aged out, or not executed lately): this is the newest plan AWR holds for it (estimates only).")
    elif missing:
        st.caption("Cursor(s) " + ", ".join(missing) + ": no plan available (invalidated or purged); the plan of the other cursor(s) is shown.")
    if no_actuals:
        st.warning("No actual row counts were collected for this cursor, so A-Rows/A-Time/Buffers are empty. To get them: run the statement once with "
                   "/*+ GATHER_PLAN_STATISTICS */ (or ALTER SESSION SET statistics_level = ALL) and look again, or use the SQL Monitor report below "
                   "for a run that took more than 5 seconds or ran in parallel.")
    st.code("\n".join(lines), language="text")
    if not idx:
        st.caption("The table and index list is built from a cursor in memory; none is available now." if from_awr else "The plan reads no table or index.")
        return True
    st.markdown("**Tables in the plan and their indexes** (used_in_plan = YES for the indexes the plan uses; sizes are allocated MB)")
    try:
        with pi_connect(conn, service_for(conn, pdb)) as c:
            by_owner = {}
            for r in idx:
                owner, _, tname = r["TABLE_NAME"].partition(".")
                by_owner.setdefault(owner, set()).update({tname, r.get("INDEX_NAME") or ""})
            sizes = {}
            for owner, names in by_owner.items():
                sizes.update({(owner, k): v for k, v in oq.segment_sizes(oc.run_query, c.cursor(), owner, names).items()})
        for r in idx:
            owner, _, tname = r["TABLE_NAME"].partition(".")
            r["TABLE_MB"] = sizes.get((owner, tname), "")
            r["INDEX_MB"] = sizes.get((owner, r.get("INDEX_NAME") or ""), "")
    except oracledb.Error:
        pass
    show(idx, "the plan reads no table or index")
    st.caption("Read it like this: a column you filter on that is the FIRST column of no index means a full scan; clustering_factor close to the "
               "table's num_rows means the index order does not match the table order (many random reads); close to the table's block count is good.")
    return True


def render_sql_monitor(conn, sql_id, pdb):
    try:
        with pi_connect(conn, service_for(conn, pdb), call_timeout=60000, action="SQLMON") as c:
            cur = c.cursor()
            runs = oc.run_query(cur, SQLMON_RUNS_SQL, {"sql_id": sql_id})
            if not runs:
                st.info("SQL Monitor has no run of this SQL in memory (it records runs that take more than 5 seconds of CPU or I/O, or run in parallel, "
                        "or carry the /*+ MONITOR */ hint).")
                return
            show(runs)
            keys = {f"{r['INST_ID']}/{r['SQL_EXEC_ID']}/{r['STARTED']}": r for r in runs}
            pick = st.selectbox("Run", list(keys), format_func=lambda k: f"instance {keys[k]['INST_ID']}, started {keys[k]['STARTED']}, "
                                                                         f"{keys[k]['STATUS']}, {keys[k]['ELAPSED_S']} s", key=f"sqlmon_pick_{sql_id}")
            if st.toggle("Show the report of this run", key=f"sqlmon_show_{sql_id}"):
                r = keys[pick]
                rep = cur.execute(SQLMON_REPORT_SQL, {"sql_id": sql_id, "eid": int(r["SQL_EXEC_ID"]), "started": r["STARTED"],
                                                      "inst": int(r["INST_ID"])}).fetchone()[0]
                st.code(rep or "(empty report)", language="text")
                st.caption("Read it like a plan with actuals: Rows (Actual) against Rows (Estim), Activity (%) shows the plan line where the time went, "
                           "and Activity Detail the event on that line.")
    except (oracledb.Error, ValueError) as err:
        st.info("SQL Monitor is not available: " + str(err).strip().splitlines()[0])


def render_lookup(conn, sql_id, con_id, mins):
    """Everything known about one SQL ID: full text, child cursors and PHV, executions, waits in the window, plan."""
    sql_id = sql_id.strip().lower()
    if not re.fullmatch(r"[0-9a-z]{13}", sql_id):
        st.warning("A SQL ID has 13 letters and digits, for example 2syktktt0tw1c.")
        return
    with pi_connect(conn) as c:
        cur = c.cursor()
        text = pi_query(cur, pq.LOOKUP_TEXT, con_id, mins, sql_id)
        children = pi_query(cur, pq.LOOKUP_CHILDREN, con_id, mins, sql_id)
        by_plan = pi_query(cur, pq.LOOKUP_BY_PLAN, con_id, mins, sql_id)
        ash = pi_query(cur, pq.LOOKUP_ASH, con_id, mins, sql_id)
        timeline = pi_query(cur, pq.LOOKUP_PHV_TIMELINE, con_id, mins, sql_id)
    if not text and not children:
        st.warning(f"SQL ID {sql_id} is not in memory for the chosen database: it never ran here, or it was aged out of the shared pool "
                   "(statements with literals leave quickly). For older SQL use AWR (Historical playbook).")
        return
    pdb = text[0]["PDB"] if text else children[0]["PDB"]
    st.markdown(f"**SQL ID `{sql_id}`** in **{pdb}**")
    if text:
        shown = text[0]["SQL_TEXT"]
        st.code(shown, language="sql", wrap_lines=True)
        if int(text[0]["TEXT_LENGTH"] or 0) > 4000:
            st.caption(f"The statement has {text[0]['TEXT_LENGTH']} characters; the first 4000 are shown.")
    st.markdown("**Child cursors: plan hash value (PHV), executions and the cost of one run**")
    flags = shared_cursor_reasons(conn, sql_id, con_id)
    for r in children:
        r["WHY_NEW_CURSOR"] = flags.get((r["INST_ID"], r["CHILD"]), "")
    show(children, "no child cursor in memory")
    if len({r["PHV"] for r in by_plan}) > 1:
        st.markdown("**More than one plan has been used** (compare the cost per run of each PHV)")
        show(by_plan)
    if len({r["PHV"] for r in children}) > 1 or timeline_has_switch(timeline):
        st.markdown("**Which plan was running, minute by minute** (ASH): a plan change shows as one plan stopping and another starting")
        show(timeline, "no plan recorded in the window")
        if timeline:
            import pandas as pd
            minutes = sorted({r["MINUTE"] for r in timeline})
            plans = sorted({r["PHV"] for r in timeline})
            table = {p: [0] * len(minutes) for p in plans}
            for r in timeline:
                table[r["PHV"]][minutes.index(r["MINUTE"])] = int(r["DB_SECS"])
            st.bar_chart(pd.DataFrame(table, index=minutes), stack=True)
    st.markdown(f"**What it waited on in the last {mins} minute(s)** (ASH)")
    show(ash, "not seen running in this window")
    fmt = plan_format_picker()
    has_plan = render_plan_and_indexes(conn, sql_id, pdb, fmt)
    with st.expander("SQL Monitor: actual rows, time and waits per plan line (runs over 5 seconds or parallel; Tuning Pack)"):
        render_sql_monitor(conn, sql_id, pdb)
    if not has_plan:
        inner = []
        try:
            with pi_connect(conn) as c:
                inner = pi_query(c.cursor(), pq.LOOKUP_INNER, con_id, mins, sql_id)
        except oracledb.Error as err:
            st.warning("Could not list the inner SQL: " + str(err).strip().splitlines()[0])
        is_block = bool(text) and text[0]["SQL_TEXT"].lstrip().upper().startswith(("DECLARE", "BEGIN", "CALL"))
        if not is_block:
            st.info("This SQL has no plan in memory or in AWR right now (its cursor was purged or aged out and it has not run again yet). Wait for it to run, or look at "
                    "History > Plans for the plans AWR holds.")
            st.caption(pq.LOOKUP_HELP)
            return
        st.markdown("**This statement has no plan of its own** (a PL/SQL block is only a container; the plan belongs to the SQL statements "
                    "it runs). SQL statements run by this block in the window (ASH):")
        show(inner, "no inner SQL seen in this window")
        if inner:
            top = inner[0]["SQL_ID"]
            st.markdown(f"Plan and indexes of the busiest inner SQL, `{top}` (look up any other one by its SQL ID):")
            render_plan_and_indexes(conn, top, pdb, fmt)
    st.caption(pq.LOOKUP_HELP)


def pi_render(conn, category, index, con_id, mins):
    """Run the chosen analysis and draw it. Runs again by itself when auto refresh is on."""
    ss = st.session_state
    spec = pq.CATEGORIES[category]
    analysis = spec["top_sql"] if index == -1 else spec["others"][index]
    stamp = time.strftime("%H:%M:%S")
    st.markdown(f"#### {analysis['icon']} {analysis['title']}")
    st.caption(f"{analysis['help']}  (source: {analysis['section']}; read at {stamp})")
    try:
        if analysis is pq.SQL_LOOKUP:
            ckey = (category, con_id, mins)
            if ss.get("pi_cand_key") != ckey or ss.pop("pi_cand_reload", False):
                rows_c = pi_run(conn, spec["top_sql"], con_id, mins)
                ss["pi_cand"] = {r["SQL_ID"]: f"{r['SQL_ID']}   {(r.get('SQL_TEXT') or '')[:70]}" for r in rows_c if r.get("SQL_ID")}
                ss["pi_cand_key"] = ckey
            labels = dict(ss["pi_cand"])
            current = ss.get("pi_lookup_id")
            if current and current not in labels:
                labels[current] = f"{current}   (looked up)"
            if ss.get("pi_pick") not in labels:
                ss.pop("pi_pick", None)
            with st.form("pi_lookup_form"):
                c1, c2 = st.columns(2)
                pick = c1.selectbox("SQL from the top list (the list stays fixed until you reload it)", list(labels) or ["(no SQL in the window)"],
                                    format_func=lambda k: labels.get(k, k), key="pi_pick")
                typed = c2.text_input("...or type any SQL ID, then press Look up", key="pi_typed")
                b1, b2 = st.columns([1, 4])
                go = b1.form_submit_button("🔎 Look up", type="primary")
                reload_ = b2.form_submit_button("Reload the top list")
            if reload_:
                ss["pi_cand_reload"] = True
                st.rerun(scope="fragment")
            if go:
                ss["pi_lookup_id"] = typed.strip() or (pick if pick in labels else "")
            if ss.get("pi_lookup_id"):
                render_lookup(conn, ss["pi_lookup_id"], con_id, mins)
            else:
                st.info("Pick a SQL from the list or type a SQL ID, then press Look up.")
            return
        if analysis is pq.COMPARE:
            rows = pi_run(conn, analysis, con_id, mins)
            show(rows, "no instance rows")
            level, text = compare_verdict(rows)
            (st.info if level == "info" else st.warning)(text)
            st.markdown("**Cluster (gc) waits per instance**")
            with pi_connect(conn) as c:
                show(pi_query(c.cursor(), pq.COMPARE_CLUSTER_SQL, con_id, mins), "no cluster waits in this window")
            return
        if analysis.get("delta_seconds"):
            with st.spinner(f"Reading the counters twice, {analysis['delta_seconds']} seconds apart..."):
                rows = io_latency_now(conn, analysis, con_id, mins)
            show(rows, "no rows")
            return
        rows = pi_run(conn, analysis, con_id, mins)
        show(rows, "Nothing to show in this window: the system looks quiet for this PDB." if analysis["params"] == ["mins"] else "no rows")
        if rows and "STATUS" in rows[0] and "USERNAME" in rows[0]:
            by = {}
            for r in rows:
                by[r["STATUS"]] = by.get(r["STATUS"], 0) + 1
            st.caption(f"{len(rows)} session(s): " + ", ".join(f"{n} {k}" for k, n in sorted(by.items()))
                       + f"; {len({r['USERNAME'] for r in rows})} distinct user(s).")
        if analysis.get("max_rows") and len(rows) >= analysis["max_rows"]:
            st.warning(f"The list stops at {analysis['max_rows']} rows: there are more. Choose one instance or one PDB to narrow it.")
        if analysis.get("verdict") == "cpu" and rows:
            level, text = cpu_verdict(rows)
            {"error": st.error, "warning": st.warning}.get(level, st.info)(text)
        closer = analysis.get("look_closer", analysis is spec["top_sql"])
        if closer and rows and any(r.get("SQL_ID") for r in rows):
            st.markdown("**Look closer at one of these SQL statements** (full text, plan hash value, cost per run, waits, plan)")
            labels = {r["SQL_ID"]: f"{r['SQL_ID']}   {(r.get('SQL_TEXT') or '')[:70]}" for r in rows if r.get("SQL_ID")}
            pick = st.selectbox("SQL", list(labels), format_func=lambda k: labels[k], key="pi_inspect")
            render_lookup(conn, pick, con_id, mins)
    except (oracledb.Error, ValueError) as err:
        error_box(err, "Cannot run this analysis")


def pi_overview_loader(cur):
    return {"database": safe_query(cur, dq.DATABASE_SQL), "instances": safe_query(cur, dq.INSTANCES_SQL), "pdbs": safe_query(cur, dq.PDBS_SQL)}


def pi_overview(conn, root, ss):
    """Database, every instance and every PDB in one place, above the troubleshooting choices (cached 30 s)."""
    try:
        data = cached_query(ss, ("pi_overview", conn["host"], conn["service"]), 30, conn, None, "OVERVIEW", pi_overview_loader, 60000)
    except (oracledb.Error, ValueError) as err:
        error_box(err, "Cannot read the database and instances")
        return
    db = data["database"][0] if isinstance(data["database"], list) and data["database"] else {}
    inst = data["instances"] if isinstance(data["instances"], list) else []
    pdbs = data["pdbs"] if isinstance(data["pdbs"], list) else []
    up = sum(1 for r in inst if r.get("STATUS") == "OPEN")
    title = (f"Database {db.get('NAME', '?')} ({db.get('DATABASE_ROLE', '?')}, {db.get('OPEN_MODE', '?')}): {up} of {len(inst)} instance(s) open"
             + (f", {len(pdbs)} container(s)" if pdbs else ""))
    with st.expander(title, expanded=ss.get("pi_overview_open", True)):
        if db:
            k = st.columns(6)
            k[0].metric("Database", db.get("NAME", "?"), db.get("DB_UNIQUE_NAME"), delta_color="off")
            k[1].metric("Role", db.get("DATABASE_ROLE", "?"), db.get("OPEN_MODE"), delta_color="off")
            k[2].metric("Version", root.get("server", "?"))
            k[3].metric("Log mode", db.get("LOG_MODE", "?"), "flashback " + str(db.get("FLASHBACK_ON", "?")).lower(), delta_color="off")
            k[4].metric("CDB", db.get("CDB", "?"), f"{len(pdbs)} containers" if pdbs else None, delta_color="off")
            k[5].metric("Platform", (db.get("PLATFORM_NAME") or "?")[:22], f"created {db.get('CREATED', '?')}", delta_color="off")
        if inst:
            st.markdown("**Instances**")
            grid([{"INST": r["INST_ID"], "INSTANCE": r["INSTANCE_NAME"], "HOST": r["HOST_NAME"], "STATUS": r["STATUS"], "STARTED": r["STARTED"],
                   "CPUS": r["CPUS"], "HOST_CPU_%": r["HOST_CPU_PCT"], "AVG_ACTIVE_SESSIONS": r["AAS"], "ON_CPU_NOW": r["ON_CPU_NOW"],
                   "ACTIVE_USER": r["ACTIVE_USER"], "USER_SESSIONS": r["USER_SESSIONS"], "BLOCKED": r["BLOCKED"], "TOP_WAIT_NOW": r["TOP_WAIT_NOW"],
                   "SESSIONS": f"{r['SESSIONS_USED']} / {r['SESSIONS_LIMIT']}"} for r in inst])
        elif isinstance(data["instances"], str):
            st.warning(data["instances"])
        if pdbs:
            st.markdown("**Pluggable databases** (open mode on each instance)")
            grid(pdbs)
        st.caption("Read every 30 seconds at most. The Instances (RAC) section has the full detail (workload, Data Guard, redo, FRA, ASM, clusterware).")


def database_picker(conn, root, ss, col):
    """SSH mode: switch to another database running on the same server. Listener mode: the database you connected to."""
    name = conn.get("sid") or conn.get("service")
    if conn.get("mode") != "ssh":
        col.selectbox("Database", [name], key="pi_dbname", disabled=True)
        return
    running = [d for d in ss.get("ssh_dbs", []) if d["running"]] or [{"sid": name, "home": conn["home"]}]
    sids = [d["sid"] for d in running]
    if name not in sids:
        sids.insert(0, name)
    if ss.get("pi_dbname") not in sids:
        ss["pi_dbname"] = name
    pick = col.selectbox("Database", sids, key="pi_dbname", help=f"Databases running on {conn['host']}. Choosing another one opens it with sqlplus / as sysdba.")
    if pick != name:
        target = next(d for d in running if d["sid"] == pick)
        open_ssh_database(ss, conn["ssh"], target["sid"], target["home"])
        st.rerun()


def tab_pi(conn, root, ss):
    st.caption("When a user says the database is slow: choose the database, instance and PDB, choose the family (Sessions, CPU, I/O, Blocking) and click an icon. "
               "The queries come from the Wait Event playbook and run read-only from the root. Real time = the last few minutes of Active Session History "
               "(Diagnostics Pack).")
    containers = root["containers"]
    if isinstance(containers, str):
        show(containers)
        return
    pi_overview(conn, root, ss)

    # three choices like the playbook's scope: which database, which instance, which container
    c0, c1, c1b, c2, c3 = st.columns([2, 3, 2, 2, 2])
    database_picker(conn, root, ss, c0)
    insts = {}
    try:
        data = cached_query(ss, ("pi_overview", conn["host"], conn["service"]), 30, conn, None, "OVERVIEW", pi_overview_loader, 60000)
        if isinstance(data["instances"], list):
            insts = {int(r["INST_ID"]): f"{r['INSTANCE_NAME']} on {r['HOST_NAME']}" for r in data["instances"]}
    except (oracledb.Error, ValueError):
        pass
    if ss.get("pi_inst") not in [0] + sorted(insts):
        ss.pop("pi_inst", None)                          # another database was opened: its instances differ
    inst_choice = c1.selectbox("Instance", [0] + sorted(insts), format_func=lambda i: "All instances" if i == 0 else f"{i}: {insts[i]}", key="pi_inst")
    ss["pi_inst_id"] = inst_choice
    if root["is_cdb"]:
        pdbs = {"All containers": 0, "CDB$ROOT": 1}
        pdbs.update({c["NAME"]: int(c["CON_ID"]) for c in containers if c["CON_ID"] not in ("1", "2") and c["OPEN_MODE"].startswith("READ")})
    else:
        pdbs = {"All (non-CDB)": 0}
    if ss.get("pi_pdb") not in pdbs:
        ss.pop("pi_pdb", None)
    db = c1b.selectbox("PDB", list(pdbs), key="pi_pdb", help="All containers, the root only (CDB$ROOT) or one PDB. Closed PDBs are not listed.")
    mins = c2.select_slider("Window (minutes)", options=[1, 5, 15, 30, 60], value=5, key="pi_mins")
    auto = c3.checkbox("Refresh by itself", value=False, key="pi_auto")
    every = c3.selectbox("every (seconds)", [5, 10, 30, 60], index=1, key="pi_every", disabled=not auto) if auto else None
    con_id = pdbs.get(db, 0)
    category = st.radio("What to look at", list(pq.CATEGORIES), horizontal=True, key="pi_cat")
    spec = pq.CATEGORIES[category]
    st.caption({"Sessions": "Who is connected and what they do now: active sessions, every session, waits with their parameters, top SQL by DB time, top waits, limits.",
                "CPU": "CPU is high: is it really CPU-bound? Find the SQL burning it, check how the sessions spend their time, then the cost of each run and the plan.",
                "I/O": "I/O is slow or busy: check the latency, find the SQL and the objects behind the reads, and who spills to TEMP.",
                "Blocking": "Sessions are stuck waiting: find the root of the chain, what it holds, how long it has been open, then decide with its owner."}[category])

    if ss.get("pi_selected_for") != (category,):
        ss["pi_selected"] = -1                           # a new category starts with its top SQL
        ss["pi_selected_for"] = (category,)
    cols = st.columns(4)
    if cols[0].button(f"{spec['top_sql']['icon']}  {spec['top_sql']['title']}", key=f"pi_{category}_top", type="primary", width="stretch"):
        ss["pi_selected"] = -1
    for i, analysis in enumerate(spec["others"]):
        if cols[(i + 1) % 4].button(f"{analysis['icon']}  {analysis['title']}", key=f"pi_{category}_{i}", width="stretch"):
            ss["pi_selected"] = i
    st.divider()
    renderer = st.fragment(pi_render, run_every=every if auto else None)
    renderer(conn, category, ss["pi_selected"], con_id, mins)


# ------------------------------------------------------------------------- History (past analysis)
HIST_PROBLEM = ["Last 1 hour", "Last 3 hours", "Last 6 hours", "Last 24 hours", "Yesterday", "Custom"]
HIST_BASELINE = ["Same length, just before the problem", "Same time yesterday", "Same time 7 days ago", "Custom"]


def hist_query(cur, sql, binds):
    wanted = {k: v for k, v in binds.items() if re.search(rf":{k}\b", sql)}
    return oc.run_query(cur, sql, wanted)


def hist_periods(now, problem, baseline, custom):
    """Resolve the two periods (database time) from the presets or the custom boxes."""
    import datetime as dt
    hours = {"Last 1 hour": 1, "Last 3 hours": 3, "Last 6 hours": 6, "Last 24 hours": 24}
    if problem == "Custom":
        p_from, p_to = custom["p_from"], custom["p_to"]
    elif problem == "Yesterday":
        today = now.replace(hour=0, minute=0, second=0, microsecond=0)
        p_from, p_to = today - dt.timedelta(days=1), today
    else:
        p_to, p_from = now, now - dt.timedelta(hours=hours[problem])
    length = p_to - p_from
    if baseline == "Custom":
        b_from, b_to = custom["b_from"], custom["b_to"]
    elif baseline == "Same time yesterday":
        b_from, b_to = p_from - dt.timedelta(days=1), p_to - dt.timedelta(days=1)
    elif baseline == "Same time 7 days ago":
        b_from, b_to = p_from - dt.timedelta(days=7), p_to - dt.timedelta(days=7)
    else:
        b_from, b_to = p_from - length, p_from
    return {"p_from": p_from, "p_to": p_to, "b_from": b_from, "b_to": b_to, "s_from": min(p_from, b_from), "s_to": max(p_to, b_to)}


def hist_numbers(rows, cols):
    """Text values from the database to floats for a chart (empty = 0)."""
    out = []
    for r in rows:
        out.append({c: float(r[c]) if r.get(c) not in (None, "") else 0.0 for c in cols})
    return out


def hist_plans(cur, sql_id, rows):
    """The plan text of every plan hash value, from AWR, and a SQL plan baseline command for the one the user calls good."""
    phvs = [r["PHV"] for r in rows if r.get("FIRST_SNAP")]
    for r in rows:
        if not r.get("FIRST_SNAP"):
            with st.expander(f"Plan {r['PHV']}   (seen in sessions {r['FIRST_SEEN']} to {r['LAST_SEEN']}; no AWR statistics or text)"):
                st.info("AWR never captured this plan, so the text cannot be read back. But the plan hash value is a fingerprint: reproduce the plan, and if the "
                        "'Plan hash value' it prints is " + str(r["PHV"]) + ", it IS this plan. Run the script below as the schema owner (the monitoring account cannot read "
                        "the application tables).")
                text = (oc.run_query(cur, hq.SQL_TEXT_HIST, {"sql_id": sql_id}) or oc.run_query(cur, hq.SQL_TEXT_MEM, {"sql_id": sql_id}) or [{}])[0].get("SQL_TEXT")
                if not text:
                    st.warning("The SQL text is no longer in memory or in AWR.")
                else:
                    st.code(
                        f"-- Goal: reproduce plan hash value {r['PHV']} of SQL {sql_id}. Run as the schema owner in the same database.\n"
                        f"EXPLAIN PLAN FOR\n{text.strip()};\n"
                        "SELECT * FROM TABLE(DBMS_XPLAN.DISPLAY(NULL, NULL, 'TYPICAL'));\n"
                        f"-- Is the 'Plan hash value' line {r['PHV']}?  Yes: that is the plan, and the output above is its text.\n"
                        "-- No: put back the conditions it ran under, ONE at a time, repeating the two lines above after each:\n"
                        "ALTER SESSION SET optimizer_use_invisible_indexes = TRUE;   -- an index that is invisible now (see 'Objects changed' and the index table in PI)\n"
                        "-- a dropped/rebuilt index, new statistics (compare with 'Statistics gathers'), a changed parameter (see 'Parameters that changed')\n"
                        "-- To measure it: SET AUTOTRACE TRACEONLY STATISTICS, run the statement with a typical bind value and note consistent gets and time.\n"
                        "-- To keep it from now on, run it once under those conditions and load it: DBMS_SPM.LOAD_PLANS_FROM_CURSOR_CACHE(sql_id => '" + sql_id + "').",
                        language="sql")
                    if len(text) >= 4000:
                        st.caption("The statement is longer than 4000 characters; only the first 4000 are shown.")
            continue
        with st.expander(f"Plan {r['PHV']}   (seen {r['FIRST_SEEN']} to {r['LAST_SEEN']}, {r['EXECS']} runs, {r['ELA_PER_EXEC_S']} s per run)"):
            lines = oc.run_query(cur, hq.PLAN_TEXT_SQL, {"sql_id": sql_id, "phv": int(r["PHV"])}) \
                or oc.run_query(cur, hq.PLAN_TEXT_SQL_PDB, {"sql_id": sql_id, "phv": int(r["PHV"])})
            if lines:
                st.code("\n".join(x["PLAN_TABLE_OUTPUT"] for x in lines), language="text")
            else:
                st.info("AWR has no plan text for this plan (it was not captured, or has been purged).")
    if len(phvs) > 1:
        st.markdown("**Which plan is better? Pin it (command to review, not run by this page)**")
        measured = [r for r in rows if r.get("FIRST_SNAP") and r.get("ELA_PER_EXEC_S") not in ("", None)]
        enough = [r for r in measured if float(r["EXECS"] or 0) >= 5] or measured
        fastest = min(enough, key=lambda r: float(r["ELA_PER_EXEC_S"])) if enough else None
        leanest = min(enough, key=lambda r: float(r["GETS_PER_EXEC"] or 0)) if enough else None
        if fastest:
            st.markdown(f"Suggested: plan **{fastest['PHV']}**, the lowest time per run ({fastest['ELA_PER_EXEC_S']} s over {fastest['EXECS']} runs). "
                        "The suggestion only ranks the measured elapsed time per run; it does not prove the plan is the cause.")
            if leanest and leanest["PHV"] != fastest["PHV"]:
                st.warning(f"The plans disagree. Plan {fastest['PHV']} is the fastest per run, but plan {leanest['PHV']} does the least work "
                           f"({leanest['GETS_PER_EXEC']} logical reads per run against {fastest['GETS_PER_EXEC']}). A plan that reads fewer blocks but takes longer was probably slowed "
                           "by something else.")
            for r in enough:
                try:
                    share = float(r["WAIT_PER_EXEC_S"]) / float(r["ELA_PER_EXEC_S"])
                except (TypeError, ValueError, ZeroDivisionError):
                    continue
                if share >= 0.5 and float(r["WAIT_PER_EXEC_S"]) >= 0.5:
                    st.warning(f"Plan {r['PHV']}: {r['ELA_PER_EXEC_S']} s per run but only {r['CPU_PER_EXEC_S']} s of it is CPU; about {share * 100:.0f}% is waiting "
                               "(locks, I/O or queuing). Waiting is not caused by the plan: open 'Waits before and now' before pinning anything.")
        default = phvs.index(fastest["PHV"]) if fastest and fastest["PHV"] in phvs else 0
        good = st.selectbox("The plan to keep", phvs, index=default, key="h_good_phv")
        gone = oc.run_query(cur, hq.PLAN_MISSING, {"sql_id": sql_id, "phv": int(good)})
        if gone:
            st.error("Plan " + str(good) + " reads " + ", ".join(f"{g['OBJECT_TYPE'].lower()} {g['OWNER']}.{g['OBJECT_NAME']}" for g in gone)
                     + ", which no longer exists. Loading this plan as a baseline cannot work: the optimizer cannot use an object that is not there. Re-create the object first, "
                       "then (only if needed) pin the plan.")
        row = [r for r in rows if r["PHV"] == good][0]
        st.code(
            "-- test in a non-production copy first. Loads the plan from AWR as an accepted SQL plan baseline, so the optimizer keeps using it.\n"
            "SET SERVEROUTPUT ON\nDECLARE n PLS_INTEGER;\nBEGIN\n"
            f"  n := DBMS_SPM.LOAD_PLANS_FROM_AWR(begin_snap => {row['FIRST_SNAP']}, end_snap => {row['LAST_SNAP']},\n"
            f"         basic_filter => 'sql_id = ''{sql_id}'' AND plan_hash_value = {good}');\n"
            "  DBMS_OUTPUT.PUT_LINE(n || ' plan(s) loaded');\nEND;\n/\n"
            "-- check it:   SELECT sql_handle, plan_name, enabled, accepted FROM dba_sql_plan_baselines WHERE signature IN\n"
            f"--             (SELECT exact_matching_signature FROM gv$sql WHERE sql_id = '{sql_id}');\n"
            "-- if the plan is still in memory, this also works:  DBMS_SPM.LOAD_PLANS_FROM_CURSOR_CACHE(sql_id => '" + sql_id + "', plan_hash_value => " + str(good) + ");\n"
            "--\n"
            "-- A baseline is consulted only when a statement is compiled (hard parse). The cursor already running keeps its bad plan until it is removed, so purge just that cursor.\n"
            "-- Run as SYS in the same database. ADDRESS and HASH_VALUE identify the statement's parent cursor in the shared pool (the hash is computed from the SQL text,\n"
            "-- the address is the memory location of the cursor handle); both normally look the same after the purge, because the same text hashes to the same value.\n"
            f"SELECT address, hash_value FROM v$sqlarea WHERE sql_id = '{sql_id}';\n"
            "EXEC SYS.DBMS_SHARED_POOL.PURGE('<address>,<hash_value>', 'C');     -- put the two values from the query above, comma separated, no spaces\n"
            "-- After the next execution check that the new plan is in use and comes from the baseline:\n"
            f"SELECT child_number, plan_hash_value, sql_plan_baseline FROM v$sql WHERE sql_id = '{sql_id}';   -- plan_hash_value {good}, sql_plan_baseline = the plan name",
            language="sql")


def hist_render(conn, service, analysis, binds, category):
    ss = st.session_state
    st.markdown(f"#### {analysis['title']}")
    st.caption(analysis["help"])
    for need in analysis.get("needs", []):
        if not binds.get(need):
            st.info("This view is about one SQL. Choose a SQL and press Analyse.")
            return
    with hist_connect(conn, service) as c:
        cur = c.cursor()
        sql = analysis["sql"]
        if analysis.get("special") == "timeline":
            hours = (binds["s_to"] - binds["s_from"]).total_seconds() / 3600
            if hours <= 6:
                bucket, binds["bucket_secs"] = "TRUNC(a.sample_time, 'HH24') + FLOOR(EXTRACT(MINUTE FROM a.sample_time) / 10) * 10 / 1440", 600
            else:
                bucket, binds["bucket_secs"] = "TRUNC(a.sample_time, 'HH24')", 3600
            sql = hq.timeline_sql(bucket)
        rows = hist_query(cur, sql, binds)
        if analysis.get("special") == "timeline":
            show(rows, "no activity recorded in this span")
            if rows:
                import pandas as pd
                cols = analysis["chart_cols"]
                frame = pd.DataFrame(hist_numbers(rows, cols), index=[r["BUCKET_START"] for r in rows])
                st.bar_chart(frame, stack=True)
                st.caption(f"Each bar is {int(binds['bucket_secs'] / 60)} minutes. The baseline and the problem period are both in this span; compare their bars.")
            return
        if analysis.get("special") == "plans":
            known = {r["PHV"]: r for r in rows}
            for r in rows:
                r["SOURCE"] = "AWR statistics"
                try:
                    r["WAIT_PER_EXEC_S"] = round(float(r["ELA_PER_EXEC_S"]) - float(r["CPU_PER_EXEC_S"]), 3)
                except (TypeError, ValueError):
                    r["WAIT_PER_EXEC_S"] = ""
            for a in hist_query(cur, hq.PLANS_ASH, binds):
                if a["PHV"] in known:
                    known[a["PHV"]]["ASH_SECS"] = a["ASH_SECS"]
                else:
                    rows.append({"PHV": a["PHV"], "FIRST_SEEN": a["FIRST_SEEN"], "LAST_SEEN": a["LAST_SEEN"], "EXECS": "", "ELA_PER_EXEC_S": "", "CPU_PER_EXEC_S": "",
                                 "GETS_PER_EXEC": "", "READS_PER_EXEC": "", "FIRST_SNAP": "", "LAST_SNAP": "", "SOURCE": "sessions (ASH) only", "ASH_SECS": a["ASH_SECS"]})
            rows.sort(key=lambda r: r["FIRST_SEEN"])
            if any(r["SOURCE"] != "AWR statistics" for r in rows):
                st.warning("A plan marked 'sessions (ASH) only' ran, but AWR has no statistics or text for it: AWR records a SQL only if its cursor is still in memory "
                           "when a snapshot is taken, and this plan was replaced before that. The sessions prove it ran and when. To get its cost, reproduce it "
                           "(for example the PI lookup while it runs, or a test with a hint) and measure gets and time per run; shorter AWR snapshot intervals prevent this next time.")
        show(rows, "Nothing found for this span. Try a wider period, or lower the minimum runs.")
        if analysis in (hq.REGRESSIONS, hq.PLAN_CHANGES) and rows:
            ss["h_cand"] = {r["SQL_ID"]: f"{r['SQL_ID']}   {(r.get('SQL_TEXT') or '')[:70]}" for r in rows}
            st.caption("The SQL IDs above are now in the list under 'Use a SQL ID'.")
        if analysis is hq.SQL_HISTORY and rows:
            import pandas as pd
            best = {}
            for r in rows:
                best[r["SNAP_START"]] = max(best.get(r["SNAP_START"], 0.0), float(r["ELA_PER_EXEC_S"] or 0))
            st.line_chart(pd.DataFrame({"seconds per run": list(best.values())}, index=list(best)))
        if analysis.get("special") == "plans" and rows:
            hist_plans(cur, binds["sql_id"], rows)


SEV_COLOR = {"high": "red", "medium": "orange", "low": "blue", "info": "gray"}
SEV_LABEL = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFO"}


def md_escape(text):
    """Text from the database (SQL text, module names) shown inside markdown."""
    return re.sub(r"([\\`*_{}\[\]<>#|$~])", r"\\\1", str(text))


def hist_trend_chart(trend, ctx):
    """Load over the whole AWR retention, with the two analysed periods shaded."""
    import altair as alt
    import pandas as pd
    rows = [{"time": ar.T(r["SNAP_TIME"]), "Average active sessions": ar.num(r["AAS"]), "DB CPU": ar.num(r["CPU"])} for r in trend]
    if not rows:
        st.info("No load history yet (it needs at least two AWR snapshots).")
        return
    df = pd.DataFrame(rows)
    bands = pd.DataFrame([{"start": ctx["b"]["t0"], "end": ctx["b"]["t1"], "Period": "Baseline"}, {"start": ctx["p"]["t0"], "end": ctx["p"]["t1"], "Period": "Problem"}])
    shade = alt.Chart(bands).mark_rect(opacity=0.22).encode(
        x="start:T", x2="end:T", color=alt.Color("Period:N", scale=alt.Scale(domain=["Baseline", "Problem"], range=["#2e9d5b", "#d94a4a"]), legend=alt.Legend(title=None, orient="top")))
    area = alt.Chart(df).mark_area(opacity=0.35, color="#4c78a8").encode(x=alt.X("time:T", title=None), y=alt.Y("Average active sessions:Q", title="Average active sessions"))
    line = alt.Chart(df).mark_line(color="#d98c1f").encode(x="time:T", y="DB CPU:Q")
    st.altair_chart((shade + area + line).properties(height=200), use_container_width=True)
    st.caption("Blue area: database time per second (average active sessions). Orange line: part of it on CPU. Green and red bands: the periods being compared.")


def hist_kpis(before, now):
    def pct(a, b):
        return f"{(a / b - 1) * 100:+.0f}%" if b else None
    ex_b, ex_p = before["per_s"].get("execute count", 0), now["per_s"].get("execute count", 0)
    lr_b = before["per_s"].get("session logical reads", 0) / max(ex_b, 1e-9)
    lr_p = now["per_s"].get("session logical reads", 0) / max(ex_p, 1e-9)
    sb = before["events"].get("db file sequential read", {}).get("avg_ms", 0)
    sn = now["events"].get("db file sequential read", {}).get("avg_ms", 0)
    hp_b, hp_p = before["per_s"].get("parse count (hard)", 0), now["per_s"].get("parse count (hard)", 0)
    cols = st.columns(6)
    cols[0].metric("Active sessions", f"{now['aas']:.2f}", pct(now["aas"], before["aas"]), delta_color="inverse", help="Database time per second. Baseline: %.2f" % before["aas"])
    cols[1].metric("CPU in use (cores)", f"{now['cpu_aas']:.2f}", pct(now["cpu_aas"], before["cpu_aas"]), delta_color="inverse",
                   help="Database CPU per second; the server has %.0f CPUs. Baseline: %.2f" % (now["cpus"], before["cpu_aas"]))
    cols[2].metric("Executions / s", f"{ex_p:,.1f}", pct(ex_p, ex_b), delta_color="off", help="Baseline: %.1f" % ex_b)
    cols[3].metric("Logical reads / exec", f"{lr_p:,.0f}", pct(lr_p, lr_b), delta_color="inverse", help="Baseline: %.0f" % lr_b)
    cols[4].metric("Read latency (ms)", f"{sn:.2f}", pct(sn, sb), delta_color="inverse", help="db file sequential read. Baseline: %.2f ms" % sb)
    cols[5].metric("Hard parses / s", f"{hp_p:,.1f}", pct(hp_p, hp_b), delta_color="inverse", help="Baseline: %.1f" % hp_b)


def hist_finding_card(i, x):
    ss = st.session_state
    with st.container(border=True):
        st.markdown(f":{SEV_COLOR[x['sev']]}[**{SEV_LABEL[x['sev']]}**] &nbsp;·&nbsp; **{x['area']}** &nbsp;·&nbsp; {md_escape(x['title'])}")
        for e in x["evidence"]:
            st.markdown(f"- {md_escape(e)}")
        c1, c2 = st.columns(2)
        c1.markdown(f"**Likely cause**  \n{md_escape(x['cause'])}")
        c2.markdown(f"**Next step**  \n{md_escape(x['action'])}")
        if x.get("sql_id"):
            st.button("Open this SQL in the SQL analysis", key=f"h_open_{i}", on_click=lambda sid=x["sql_id"]: ss.update(h_sql_id=sid, h_nav="SQL"))
        elif x.get("section") and x["section"] in HIST_SECTIONS:
            st.button(f"Open {x['section']}", key=f"h_open_{i}", on_click=lambda sec=x["section"]: ss.update(h_nav=sec))


HIST_SECTIONS = ["Summary", "Load and waits", "SQL", "Changes", "Blocking"]


def hist_summary(res):
    ctx, findings = res["ctx"], res["findings"]
    st.markdown("#### Conclusion")
    st.info(res["conclusion"])
    hist_kpis(res["before"], res["now"])
    st.markdown("#### Findings, most important first")
    if not findings:
        st.info("Nothing stands out in the AWR counters for these periods.")
    for i, x in enumerate(findings):
        hist_finding_card(i, x)
    report = ar.report_markdown(ctx, res["before"], res["now"], findings, res["conclusion"], res["sql"])
    st.download_button("Download this analysis (Markdown report)", report, file_name=f"awr_analysis_{ctx['db']}_{ctx['p']['t0']:%Y%m%d_%H%M}.md", mime="text/markdown")


def hist_load_and_waits(res):
    before, now = res["before"], res["now"]
    st.markdown("#### Where the database time went (average active sessions by wait class)")
    classes = ar.class_compare(before, now)
    c1, c2 = st.columns([3, 2])
    with c1:
        show(classes, "no wait classes")
    with c2:
        import pandas as pd
        if classes:
            st.bar_chart(pd.DataFrame({"Baseline": [r["Baseline"] for r in classes], "Problem": [r["Problem"] for r in classes]}, index=[r["Class"] for r in classes]))
    st.markdown("#### Wait events with the biggest change")
    show(ar.event_compare(before, now), "no wait events")
    st.caption("Active sessions = time waited divided by the length of the period. Average wait ms is per wait. These come from the cumulative AWR system-event counters between the boundary snapshots.")
    st.markdown("#### Load profile (per second)")
    show(ar.load_profile(before, now))
    st.caption("All counters are differences between the two boundary snapshots of each period divided by the seconds between them, so periods of different length compare fairly.")


def hist_binds(res, ss):
    c = res["ctx"]
    return {"p_from": c["p"]["t0"], "p_to": c["p"]["t1"], "b_from": c["b"]["t0"], "b_to": c["b"]["t1"], "s_from": res["span"]["s_from"], "s_to": res["span"]["s_to"],
            "inst": c["inst"], "min_execs": 1, "sql_id": ss.get("h_sql_id", "")}


def hist_sql(res, conn, service, ss):
    st.markdown("#### SQL ordered by change in database time")
    rows = res["sql"]
    show([{k: v for k, v in r.items() if k not in ("SQL_TEXT",)} | {"SQL_TEXT": (r.get("SQL_TEXT") or "")[:90]} for r in rows], "No SQL statistics in these snapshots.")
    st.caption("From AWR SQL statistics between the boundary snapshots. aas = average active sessions the statement accounts for. NEW_PLAN_NOW = a plan hash value runs now that did not run in the baseline.")
    cand = {r["SQL_ID"]: f"{r['SQL_ID']}   {(r.get('SQL_TEXT') or '')[:70]}" for r in rows}
    current = ss.get("h_sql_id")
    if current and current not in cand:
        cand[current] = f"{current}   (selected)"
    if ss.get("h_pick") not in cand:
        ss.pop("h_pick", None)
    st.markdown("#### Analyse one SQL")
    with st.form("h_sql_form"):
        f1, f2 = st.columns(2)
        pick = f1.selectbox("SQL from the list", list(cand) or ["(no SQL available)"], format_func=lambda k: cand.get(k, k), key="h_pick")
        typed = f2.text_input("...or type a SQL ID", key="h_typed")
        if st.form_submit_button("Analyse", type="primary"):
            value = (typed.strip() or (pick if pick in cand else "")).lower()
            if value and not re.fullmatch(r"[0-9a-z]{13}", value):
                st.warning("A SQL ID has 13 letters and digits, for example 2syktktt0tw1c.")
            else:
                ss["h_sql_id"] = value
    if not ss.get("h_sql_id"):
        st.info("Choose a SQL and press Analyse for its history, plans and waits.")
        return
    st.markdown(f"SQL ID `{ss['h_sql_id']}`")
    view = st.radio("View", ["History by snapshot", "Plans and plan recovery", "Waits before and now", "Other SQL that changed plan"], horizontal=True, key="h_sqlview")
    analysis = {"History by snapshot": hq.SQL_HISTORY, "Plans and plan recovery": hq.PLANS_USED, "Waits before and now": hq.SQL_WAITS,
                "Other SQL that changed plan": hq.PLAN_CHANGES}[view]
    try:
        hist_render(conn, service, analysis, hist_binds(res, ss), None)
    except (oracledb.Error, ValueError) as err:
        error_box(err, "Cannot run this analysis")


def hist_changes(res, conn, service, ss):
    st.markdown("#### Changes between the start of the baseline and the end of the problem period")
    view = st.radio("View", ["Timeline", "Object changes (DDL)", "Statistics gathers", "Tables with new statistics", "Parameter changes", "Restarts and patches", "Baselines and profiles"],
                    horizontal=True, key="h_chgview")
    if view == "Timeline":
        hist_timeline(res)
        return
    if view == "Parameter changes":
        hist_params(res, conn, service, ss)
        return
    analysis = {"Object changes (DDL)": hq.DDL_CHANGES, "Statistics gathers": hq.STATS_OPERATIONS, "Tables with new statistics": hq.STATS_TABLES,
                "Restarts and patches": hq.RESTARTS_PATCHES, "Baselines and profiles": hq.PLAN_CONTROLS}[view]
    try:
        hist_render(conn, service, analysis, hist_binds(res, ss), None)
    except (oracledb.Error, ValueError) as err:
        error_box(err, "Cannot run this analysis")


def hist_timeline(res):
    """All changes in one list, newest first, with a filter on the kind."""
    changes = res["changes"]
    if res.get("missing"):
        st.error("Objects that the baseline plans used and that no longer exist (the dictionary does not record the kind of DDL; AWR's plan text proves the drop): "
                 + "; ".join(f"{m['OBJECT_TYPE'].lower()} {m['OWNER']}.{m['OBJECT_NAME']} (used by {m['SQLS']} SQL)" for m in res["missing"]))
    kinds = sorted({c["kind"] for c in changes})
    show_kinds = st.multiselect("Kinds of change", kinds, default=kinds, key="h_chg_kinds")
    rows = [{"Time": f"{c['at']:%Y-%m-%d %H:%M:%S}", "Kind": c["kind"], "Detail": c["detail"][:200]} for c in sorted(changes, key=lambda c: c["at"], reverse=True) if c["kind"] in show_kinds]
    show(rows[:300], "No changes recorded between the start of the baseline and the end of the problem period.")
    st.caption("Sources: object DDL and statistics (data dictionary), restarts (AWR snapshots), SQL plan baselines, profiles and patches (data dictionary), parameter changes and deadlocks "
               "(alert log). Statistics gathers are listed one per table, so there are often many; use the filter.")
    if res["ctx"].get("alert_note"):
        st.warning("The alert log could not be read (" + res["ctx"]["alert_note"] + "). Run once as SYS, with your monitoring account name: " + ar.ALERT_GRANT)


def hist_params(res, conn, service, ss):
    st.markdown("#### Parameter changes recorded in the alert log (every ALTER SYSTEM, including ones undone within the hour)")
    alert = [c for c in res["changes"] if c["kind"] == "PARAMETER (alert log)"]
    if res["ctx"].get("alert_note"):
        st.warning("The alert log could not be read (" + res["ctx"]["alert_note"] + "). Run once as SYS, with your monitoring account name: " + ar.ALERT_GRANT)
    else:
        show([{"Time": f"{c['at']:%Y-%m-%d %H:%M:%S}", "Statement": c["detail"]} for c in sorted(alert, key=lambda c: c["at"], reverse=True)],
             "No ALTER SYSTEM in the alert log for this span.")
    st.markdown("#### Parameter values AWR saw changing between two snapshots")
    try:
        hist_render(conn, service, hq.PARAM_CHANGES, hist_binds(res, ss), None)
    except (oracledb.Error, ValueError) as err:
        error_box(err, "Cannot run this analysis")
    st.caption("AWR stores each parameter only at snapshot time. A parameter changed and set back between two snapshots, or changed in memory and restored, never appears there; "
               "the alert log above is the complete record of ALTER SYSTEM statements. Changes made by editing a parameter file and restarting show up as the restart plus the new value in AWR.")


def hist_blocking(res, conn, service, ss):
    now, before, ctx = res["now"], res["before"], res["ctx"]
    st.markdown("#### 1. Lock and contention waits: exact AWR counters")
    wanted = lambda n, e: e["class"] in ("Application", "Concurrency", "Cluster") or n.startswith("enq:") or n in ("buffer busy waits", "read by other session",
                                                                                                                    "library cache lock", "library cache pin", "row cache lock")
    names = sorted({n for n, e in now["events"].items() if wanted(n, e)} | {n for n, e in before["events"].items() if wanted(n, e)},
                   key=lambda n: -now["events"].get(n, {}).get("aas", 0))
    try:
        with hist_connect(conn, service) as c:
            ash = {r["EVENT"]: r for r in hist_query(c.cursor(), hq.LOCK_ASH_BY_EVENT, hist_binds(res, ss))}
    except oracledb.Error as err:
        ash = {}
        st.info("The sampled view could not be read: " + str(err).strip().splitlines()[0])
    rows = []
    for n in names[:20]:
        e, b = now["events"].get(n, {}), before["events"].get(n, {})
        awr_secs = e.get("aas", 0) * now["secs"]
        a = ash.get(n)
        ash_secs = ar.num(a["ASH_SECS"]) if a else 0.0
        rows.append({"Event": n, "Class": (e or b).get("class", ""), "Seconds waited, baseline": round(b.get("aas", 0) * before["secs"]), "Seconds waited, problem": round(awr_secs),
                     "Average wait ms": round(e.get("avg_ms", 0), 1), "Seen in ASH samples (s)": round(ash_secs),
                     "ASH coverage": f"{min(ash_secs / awr_secs * 100, 999):.0f}%" if awr_secs >= 1 else "-"})
    show(rows, "No lock or contention waits in either period.")
    st.caption("Seconds waited = the database's own exact counter (dba_hist_system_event), summed over all sessions, so nothing is missed here. 'Seen in ASH samples' is what the sampling "
               "can explain with names; a low coverage means many short waits fell between samples. The disk copy of ASH keeps one sample in ten.")
    st.markdown("#### 2. Enqueue activity: exact AWR counters")
    enq = [{"Type": r["EQ_TYPE"], "Reason": r["REQ_REASON"], "Requests": r["REQUESTS"], "Waits": r["WAITS"], "Wait time (s)": round(ar.num(r["WAIT_MS"]) / 1000, 1)} for r in now.get("enq", [])]
    show(enq, "No enqueue waits in the problem period.")
    st.caption("TX row lock contention = rows locked by another transaction; TX index contention = index block splits; TM = table locks (often an unindexed foreign key); HW = segment growth.")
    dl = now["stats"].get("enqueue deadlocks", 0)
    dl_alert = [c for c in res["changes"] if c["kind"] == "DEADLOCK" and ctx["p"]["t0"] <= c["at"] <= ctx["p"]["t1"]]
    st.markdown("#### 3. Deadlocks")
    if dl or dl_alert:
        st.error(f"{max(int(dl), len(dl_alert))} deadlock(s) in the problem period (AWR counter: {dl:.0f}; alert log entries: {len(dl_alert)}).")
        show([{"Time": f"{c['at']:%Y-%m-%d %H:%M:%S}", "Alert log": c["detail"][:220]} for c in dl_alert], "The counter shows deadlocks but the alert log has no ORA-00060 entry in this span (it may be in another container's log).")
    else:
        st.success("No deadlocks: the AWR counter is 0 and the alert log has no ORA-00060 in the period." if not ctx.get("alert_note") else "The AWR counter shows no deadlocks (the alert log could not be read).")
    st.markdown("#### 4. Who blocked whom (ASH samples)")
    try:
        hist_render(conn, service, hq.PAST_BLOCKING, hist_binds(res, ss), None)
    except (oracledb.Error, ValueError) as err:
        error_box(err, "Cannot run this analysis")
    st.caption("The blocker is the session that held the lock. If it was idle (for example waiting for the user after an UPDATE) ASH does not sample it, so its SQL is not shown; its identity (instance:sid), "
               "module of the waiters, and the locked object are. Samples: every second in memory (the most recent hours), one in ten on disk, so a block shorter than about 10 seconds may be missed on disk "
               "- table 1 tells you how much.")


def hist_context(conn, service, db, inst):
    """What the selection boxes need (instances, now, snapshot list, retention). Cached for 2 minutes per database so a click does not repeat the queries."""
    cache = st.session_state.setdefault("h_ctx_cache", {})
    hit = cache.get(service)
    if hit and time.time() - hit[0] < 120:
        insts, now0, snaps, retention = hit[1]
        return insts, now0 + __import__("datetime").timedelta(seconds=int(time.time() - hit[0])), snaps, retention
    with hist_connect(conn, service) as c:
        cur = c.cursor()
        insts = {int(r["INST_ID"]): f"{r['INSTANCE_NAME']} on {r['HOST_NAME']}" for r in oc.run_query(cur, "SELECT inst_id, instance_name, host_name FROM gv$instance ORDER BY inst_id")}
        now = __import__("datetime").datetime.strptime(oc.run_query(cur, "SELECT TO_CHAR(SYSTIMESTAMP, 'YYYY-MM-DD HH24:MI:SS') now FROM dual")[0]["NOW"],
                                                       "%Y-%m-%d %H:%M:%S")
        snaps = ar.list_snapshots(cur)
        retention = oc.run_query(cur, "SELECT EXTRACT(DAY FROM retention) days, EXTRACT(HOUR FROM snap_interval) * 60 + EXTRACT(MINUTE FROM snap_interval) minutes "
                                      "FROM dba_hist_wr_control WHERE dbid = TO_NUMBER(SYS_CONTEXT('USERENV', 'CON_DBID'))")
    cache[service] = (time.time(), (insts, now, snaps, (retention or [{}])[0]))
    return insts, now, snaps, (retention or [{}])[0]


def tab_history(conn, root, ss):
    import datetime as dt
    st.markdown("### AWR analysis and root cause")
    st.caption("Compare a period when the database was slow with a period when it was fine, using only what AWR recorded. The analysis maps both periods to AWR snapshots, "
               "compares load, waits, SQL and environment changes, and ranks the likely causes with the evidence. Times are the database's time.")
    containers = root["containers"]
    if isinstance(containers, str):
        show(containers)
        return
    names = [c["NAME"] for c in containers if c["OPEN_MODE"].startswith("READ") and c["CON_ID"] != "2"]
    service = None
    with st.container(border=True):
        st.markdown("**1. Choose what to analyse**")
        r1 = st.columns([2, 2, 2, 2])
        db = r1[0].selectbox("Database", names, index=names.index("FREEPDB1") if "FREEPDB1" in names else 0, key="h_db")
        service = service_for(conn, db) or conn["service"]
        try:
            insts, now, snaps, retention = hist_context(conn, service, db, 0)
        except oracledb.Error as err:
            error_box(err, f"Cannot read the history of {db}")
            return
        inst = r1[1].selectbox("Instance", [0] + list(insts), format_func=lambda i: "All instances" if i == 0 else f"{i}: {insts[i]}", key="h_inst")
        problem = r1[2].selectbox("Problem period (slow)", HIST_PROBLEM, index=3, key="h_pp")
        baseline = r1[3].selectbox("Baseline period (fine)", HIST_BASELINE, key="h_bp")
        if len(snaps) < 2:
            st.warning(f"{db} has fewer than two AWR snapshots of its own. Enable PDB-level snapshots with ALTER SYSTEM SET awr_pdb_autoflush_enabled = TRUE in that PDB and wait for "
                       "the next snapshot, or take one with EXEC DBMS_WORKLOAD_REPOSITORY.CREATE_SNAPSHOT.")
            return
        custom = {}
        if problem == "Custom" or baseline == "Custom":
            cols = st.columns(4)
            for i, (label, key, default) in enumerate([("Problem from", "p_from", now - dt.timedelta(hours=3)), ("Problem to", "p_to", now),
                                                       ("Baseline from", "b_from", now - dt.timedelta(hours=6)), ("Baseline to", "b_to", now - dt.timedelta(hours=3))]):
                d = cols[i].date_input(label + " (date)", default.date(), key=f"h_{key}_d")
                t = cols[i].time_input(label + " (time)", default.time().replace(second=0, microsecond=0), key=f"h_{key}_t")
                custom[key] = dt.datetime.combine(d, t)
        periods = hist_periods(now, problem, baseline, custom)
        p = ar.resolve_snapshots(snaps, periods["p_from"], periods["p_to"])
        b = ar.resolve_snapshots(snaps, periods["b_from"], periods["b_to"])
        if not p or not b or periods["p_from"] >= periods["p_to"] or periods["b_from"] >= periods["b_to"]:
            st.error("A period is empty or outside the AWR range. Check the periods.")
            return
        age = (now - snaps[-1]["end"]).total_seconds() / 60
        interval = retention.get("MINUTES") or "?"
        st.caption(f"AWR for {db}: {len(snaps)} snapshots every {interval} min, {snaps[0]['end']:%Y-%m-%d %H:%M} to {snaps[-1]['end']:%Y-%m-%d %H:%M}"
                   f" (retention {retention.get('DAYS', '?')} days). The newest snapshot is {age:.0f} minutes old: activity since then is only in memory (use the PI section).")
        m1, m2 = st.columns(2)
        m1.markdown(f":green[**Baseline**] &nbsp; {b['t0']:%d %b %H:%M} to {b['t1']:%d %b %H:%M} &nbsp;·&nbsp; snapshots {b['bs']} to {b['es']} &nbsp;·&nbsp; {b['secs'] / 3600:.1f} h")
        m2.markdown(f":red[**Problem**] &nbsp; {p['t0']:%d %b %H:%M} to {p['t1']:%d %b %H:%M} &nbsp;·&nbsp; snapshots {p['bs']} to {p['es']} &nbsp;·&nbsp; {p['secs'] / 3600:.1f} h")
        ctx_preview = {"b": b, "p": p}
        try:
            key = (service, inst, snaps[-1]["id"])
            tcache = st.session_state.setdefault("h_trend_cache", {})
            if key not in tcache:
                with hist_connect(conn, service) as c:
                    tcache.clear()
                    tcache[key] = oc.run_query(c.cursor(), ar.TREND_SQL, {"inst": inst})
            hist_trend_chart(tcache[key], ctx_preview)
        except oracledb.Error as err:
            st.info("The load trend could not be read: " + str(err).strip().splitlines()[0])
        run = st.button("Run analysis", type="primary", key="h_run")

    signature = (db, inst, p["bs"], p["es"], b["bs"], b["es"])
    if run:
        try:
            with st.spinner("Reading AWR..."):
                with hist_connect(conn, service) as c:
                    ss["h_res"] = ar.analyze(c.cursor(), db, inst, "all instances" if inst == 0 else insts[inst], snaps, (periods["p_from"], periods["p_to"]),
                                             (periods["b_from"], periods["b_to"]))
                ss["h_sig"] = signature
        except ValueError as err:
            st.error(str(err))
            return
        except oracledb.Error as err:
            error_box(err, "Cannot analyse these periods")
            return
    res = ss.get("h_res")
    if not res:
        st.info("Press Run analysis to compare the two periods.")
        return
    if ss.get("h_sig") != signature:
        st.warning("The selection above changed since this analysis was run. Press Run analysis to refresh it.")
    c = res["ctx"]
    st.markdown(f"**{c['db']}** &nbsp;·&nbsp; baseline {c['b']['t0']:%d %b %H:%M} to {c['b']['t1']:%H:%M} &nbsp;vs&nbsp; problem {c['p']['t0']:%d %b %H:%M} to {c['p']['t1']:%H:%M} &nbsp;·&nbsp; {c['inst_label']}")
    if ss.get("h_nav") not in HIST_SECTIONS:
        ss["h_nav"] = "Summary"
    st.radio("Section", HIST_SECTIONS, horizontal=True, key="h_nav", label_visibility="collapsed")
    res_service = service_for(conn, c["db"]) or conn["service"]
    if ss["h_nav"] == "Summary":
        hist_summary(res)
    elif ss["h_nav"] == "Load and waits":
        hist_load_and_waits(res)
    elif ss["h_nav"] == "SQL":
        hist_sql(res, conn, res_service, ss)
    elif ss["h_nav"] == "Changes":
        hist_changes(res, conn, res_service, ss)
    else:
        hist_blocking(res, conn, res_service, ss)


# ------------------------------------------------------------------------- Table and index details
def render_objects(conn, db):
    """Tables and indexes of one pluggable database: sizes, columns, indexes, foreign keys and observations (shown inside the Overview)."""
    service = service_for(conn, db)
    c2, c3 = st.columns([3, 2])
    try:
        with pi_connect(conn, service, call_timeout=60000, action="OBJECTS") as c:
            cur = c.cursor()
            schemas = oc.run_query(cur, oq.SCHEMAS_SQL)
            if not schemas:
                st.info("No application schemas with tables or indexes in " + db + ".")
                return
            labels = {s["OWNER"]: f"{s['OWNER']}   ({s['TABLES_']} tables, {s['TABLE_MB']} MB; indexes {s['INDEX_MB'] or 0} MB)" for s in schemas}
            owner = c2.selectbox("Schema", list(labels), format_func=lambda k: labels[k], key=f"o_owner_{db}")
            tables = oc.run_query(cur, oq.TABLES_SQL, {"owner": owner})
            if not tables:
                st.info("This schema has no tables with segments.")
                return
            find = c3.text_input("Find a table", key=f"o_find_{db}").strip().upper()
            shown = [t for t in tables if find in t["TABLE_NAME"]] if find else tables
            st.markdown(f"**Tables in {owner}**, largest first ({len(shown)} shown)")
            show([{"TABLE": t["TABLE_NAME"], "SIZE_MB": t["SIZE_MB"], "ROWS": t["NUM_ROWS"], "BLOCKS": t["STATS_BLOCKS"], "ALLOCATED_BLOCKS": t["ALLOCATED_BLOCKS"], "AVG_ROW_BYTES": t["AVG_ROW_LEN"], "INDEXES": t["INDEXES"], "LAST_ANALYZED": t["LAST_ANALYZED"],
                    "STALE": t["STALE"] or "", "CHANGED_%": t["CHANGED_PCT"] or 0, "PARTITIONED": t["PARTITIONED"], "TABLESPACE": t["TABLESPACE_NAME"]} for t in shown], "No table matches.")
            n_stale = sum(1 for t in tables if t["STALE"] == "YES")
            if n_stale:
                st.warning(f"{n_stale} table(s) in {owner} have stale statistics (more than 10% of the rows changed since the last gather): "
                           + ", ".join(t["TABLE_NAME"] for t in tables if t["STALE"] == "YES")
                           + ". Stale statistics are a common cause of a changed plan. Gather them (DBMS_STATS.GATHER_TABLE_STATS) after checking the change was intended.")
            st.caption("STALE = YES when the database counts more than 10% of the rows changed since the last gather. CHANGED_% is inserts + updates + deletes since then as a percentage of the rows; "
                       "the counters are flushed from memory about every 15 minutes, so a very recent bulk change may not show yet.")
            if not shown:
                return
            tlabels = {t["TABLE_NAME"]: f"{t['TABLE_NAME']}   ({t['SIZE_MB']} MB, {t['NUM_ROWS'] or '?'} rows)" for t in shown}
            tbl = st.selectbox("Table", list(tlabels), format_func=lambda k: tlabels[k], key=f"o_table_{db}")
            table = [t for t in tables if t["TABLE_NAME"] == tbl][0]
            stale = (oc.run_query(cur, oq.STALE_SQL, {"owner": owner, "tbl": tbl}) or [{}])[0]
            indexes = oc.run_query(cur, oq.INDEXES_SQL, {"owner": owner, "tbl": tbl})
            idx_cols = oq.index_columns(oc.run_query(cur, oq.INDEX_COLS_SQL, {"owner": owner, "tbl": tbl}))
            fks = oc.run_query(cur, oq.FK_SQL, {"owner": owner, "tbl": tbl})
            child_fks = oc.run_query(cur, oq.CHILD_FK_SQL, {"owner": owner, "tbl": tbl})
            child_idx = oc.run_query(cur, oq.CHILD_INDEX_COLS_SQL, {"owner": owner, "tbl": tbl}) if child_fks else []
            columns = oc.run_query(cur, oq.COLUMNS_SQL, {"owner": owner, "tbl": tbl})
    except oracledb.Error as err:
        error_box(err, "Cannot read the table and index details")
        return

    index_mb = sum(float(i["SIZE_MB"] or 0) for i in indexes)
    k = st.columns(7)
    k[0].metric("Table size", f"{table['SIZE_MB']} MB", help="Allocated segment bytes")
    k[1].metric("Rows (statistics)", f"{int(float(table['NUM_ROWS'])):,}" if table["NUM_ROWS"] else "no statistics")
    k[2].metric("Blocks", f"{int(float(table['STATS_BLOCKS'])):,}" if table["STATS_BLOCKS"] else "no statistics",
                f"{int(float(table['ALLOCATED_BLOCKS'])):,} allocated", delta_color="off",
                help="Blocks below the high-water mark when statistics were gathered, and the blocks the segment has allocated. A full scan reads the blocks below the high-water mark; "
                     "compare an index's clustering factor with this number (close to it = good) and with the rows (close to it = poor).")
    k[3].metric("Indexes", f"{len(indexes)}", f"{index_mb:.1f} MB in total", delta_color="off")
    k[4].metric("Average row", f"{table['AVG_ROW_LEN'] or '?'} bytes")
    k[5].metric("Statistics", table["LAST_ANALYZED"] or "never", "stale" if stale.get("STALE_STATS") == "YES" else None, delta_color="inverse")
    k[6].metric("Changed since analysed", f"{stale.get('PCT_CHANGED') or 0}%", help="Inserts + updates + deletes since the last gather, as a percentage of the rows (counters are flushed about every 15 minutes)")

    notes = oq.observations(table, indexes, idx_cols, fks, child_fks, child_idx)
    if notes:
        st.markdown("**Observations**")
        for level, text in notes:
            {"error": st.error, "warning": st.warning}.get(level, st.info)(text)
    view = st.radio("Details", ["Indexes", "Columns", "Foreign keys"], horizontal=True, key=f"o_view_{db}")
    if view == "Indexes":
        rows = []
        for i in indexes:
            kind = {"P": "primary key", "U": "unique constraint"}.get(i["CONSTRAINT_TYPE"], "")
            rows.append({"INDEX": i["INDEX_NAME"], "COLUMNS (in order)": ", ".join(idx_cols.get(i["INDEX_NAME"], [])), "TYPE": i["INDEX_TYPE"], "UNIQUE": i["UNIQUENESS"], "BACKS": kind,
                         "STATUS": i["STATUS"], "VISIBLE": i["VISIBILITY"], "SIZE_MB": i["SIZE_MB"], "LEVELS": i["BLEVEL"], "LEAF_BLOCKS": i["LEAF_BLOCKS"], "DISTINCT_KEYS": i["DISTINCT_KEYS"],
                         "CLUSTERING_FACTOR": i["CLUSTERING_FACTOR"], "LAST_ANALYZED": i["LAST_ANALYZED"], "ACCESSES": i["ACCESSES"], "LAST_USED": i["LAST_USED"]})
        show(rows, "This table has no indexes.")
        st.caption(f"Clustering factor: compare it with this table's blocks ({table['STATS_BLOCKS'] or '?'}: good, rows are stored in index order) and rows ({table['NUM_ROWS'] or '?'}: poor, about one block per row). Accesses and last used come from "
                   "dba_index_usage: how often the optimizer chose the index since monitoring began. Size is the allocated segment.")
    elif view == "Columns":
        show([{"#": c["COLUMN_ID"], "COLUMN": c["COLUMN_NAME"], "TYPE": c["DATA_TYPE"], "NULLABLE": c["NULLABLE"], "DISTINCT": c["NUM_DISTINCT"], "NULLS": c["NUM_NULLS"], "DENSITY": c["DENSITY"],
               "HISTOGRAM": c["HISTOGRAM"], "AVG_BYTES": c["AVG_COL_LEN"], "INDEXED_IN (position)": c["INDEXED_IN"] or ""} for c in columns], "No columns.")
        st.caption("DISTINCT and DENSITY are optimizer statistics: a column with few distinct values and no histogram is where skewed data fools the optimizer; a filter column with no index "
                   "in INDEXED_IN is a candidate for an index.")
    else:
        st.markdown("**Foreign keys of this table**")
        show([{"CONSTRAINT": f["CONSTRAINT_NAME"], "COLUMNS": f["COLS"], "REFERENCES": f["REFERENCES_TABLE"], "STATUS": f["STATUS"]} for f in fks], "No foreign keys.")
        st.markdown("**Child tables that reference this table**")
        show([{"CHILD_TABLE": f["CHILD_TABLE"], "CONSTRAINT": f["CONSTRAINT_NAME"], "COLUMNS": f["COLS"]} for f in child_fks], "No child tables.")


# ------------------------------------------------------------------------- read-only DBA sections: instances, storage, users, tables
HEALTH_ICON = {"OK": "🟢 OK", "WARN": "🟠 WARN", "CRIT": "🔴 CRIT", "INFO": "🔵 INFO", "UNKNOWN": "⚪ UNKNOWN"}


def grid(rows, empty="no rows", progress=None, height=None):
    """A table that keeps numbers as numbers (so a click on a header sorts by value). progress = {column: label} drawn as a 0-100 bar."""
    if isinstance(rows, str):
        st.warning(rows)
        return
    rows = dq.typed(rows)
    if not rows:
        st.info(empty)
        return
    cols = list(rows[0])
    numeric = {k for k in cols if all(isinstance(r.get(k), (int, float)) or r.get(k) in (None, "") for r in rows)
               and any(isinstance(r.get(k), (int, float)) for r in rows)}
    data = [{k: ((None if r.get(k) == "" else r.get(k)) if k in numeric else ("" if r.get(k) is None else str(r.get(k)))) for k in cols} for r in rows]
    config = {k: st.column_config.ProgressColumn(label, min_value=0, max_value=100, format="%.1f%%") for k, label in (progress or {}).items() if k in numeric}
    kwargs = {"height": height} if height else {}
    st.dataframe(data, width="stretch", hide_index=True, column_config=config, **kwargs)


def container_picker(root, key, include_all=True, include_root=True):
    """(label, con_id) choices from the containers of the root: -1 = all. A non-CDB has one container (con_id 0)."""
    containers = root["containers"] if isinstance(root["containers"], list) else []
    opts = {}
    if include_all and len(containers) > 1:
        opts["All containers"] = -1
    for c in containers:
        if c["NAME"] == "PDB$SEED" or (not include_root and c["NAME"] == "CDB$ROOT"):
            continue
        opts[c["NAME"]] = int(c["CON_ID"])
    if not opts:
        return None, None
    label = st.selectbox("Container", list(opts), key=key)
    return label, opts[label]


def cached_query(ss, key, ttl, conn, service, action, loader, call_timeout=120000):
    """Run loader(cursor) at most every ttl seconds; a cache hit opens no connection at all (Streamlit reruns the page on every click)."""
    cache = ss.setdefault("ov_cache", {})
    hit = cache.get(key)
    if hit and time.time() - hit[0] < ttl:
        return hit[1]
    with pi_connect(conn, service, call_timeout=call_timeout, action=action) as c:
        value = loader(c.cursor())
    cache[key] = (time.time(), value)
    return value


def tab_instances(conn, root, ss):
    top = st.columns([6, 1])
    top[0].markdown("### Instances, redo, backups and recovery")
    if top[1].button("Refresh", key="inst_refresh"):
        for k in [k for k in ss.get("ov_cache", {}) if k[0] == "instances"]:
            ss["ov_cache"].pop(k, None)
    queries = {"instances": dq.INSTANCES_SQL, "database": dq.DATABASE_SQL,
               "backup": dq.BACKUP_SUMMARY_SQL, "fra": dq.FRA_SQL, "fra_usage": dq.FRA_USAGE_SQL, "asm": dq.ASM_SQL, "asm_bad": dq.ASM_BAD_DISKS_SQL,
               "interconnect": dq.INTERCONNECT_SQL, "switches": dq.LOG_SWITCHES_SQL, "redo": dq.REDO_LOGS_SQL}
    try:
        data = cached_query(ss, ("instances", conn["host"], conn["service"]), 30, conn, None, "INSTANCES",
                            lambda cur: {k: safe_query(cur, q) for k, q in queries.items()}, 60000)
    except (oracledb.Error, ValueError) as err:
        error_box(err, "Cannot read the instances")
        return
    db = data["database"][0] if isinstance(data["database"], list) and data["database"] else {}
    if db:
        k = st.columns(6)
        k[0].metric("Database", db.get("NAME", "?"), db.get("DB_UNIQUE_NAME"), delta_color="off")
        k[1].metric("Role", db.get("DATABASE_ROLE", "?"), db.get("OPEN_MODE"), delta_color="off")
        k[2].metric("Log mode", db.get("LOG_MODE", "?"), "force logging" if db.get("FORCE_LOGGING") == "YES" else "no force logging", delta_color="off")
        k[3].metric("Flashback", db.get("FLASHBACK_ON", "?"))
        k[4].metric("Protection", (db.get("PROTECTION_MODE") or "?").replace("MAXIMUM ", "MAX "), f"broker {db.get('DATAGUARD_BROKER', '?')}", delta_color="off")
        k[5].metric("Platform", (db.get("PLATFORM_NAME") or "?")[:22], f"created {db.get('CREATED', '?')}", delta_color="off")

    st.markdown("#### Instances")
    inst = data["instances"]
    if isinstance(inst, str):
        st.warning(inst)
    elif inst:
        findings, verdict = dq.instance_findings(inst)
        worst = hl.worst(f[0] for f in findings.values())
        bad = {i: f for i, f in findings.items() if f[0] != "OK"}
        (st.success if not bad else st.error if worst == "CRIT" else st.warning)(
            f"All {len(inst)} instance(s) look healthy." if not bad else
            "; ".join(f"instance {i}: {', '.join(f[1])}" for i, f in bad.items()))
        if verdict:
            st.info(verdict)
        rows = []
        for r in inst:
            status, why = findings[r["INST_ID"]]
            rows.append({"INST": r["INST_ID"], "INSTANCE": r["INSTANCE_NAME"], "HOST": r["HOST_NAME"], "HEALTH": HEALTH_ICON[status], "NEEDS_ATTENTION": ", ".join(why),
                         "STATUS": r["STATUS"], "LOGINS": r["LOGINS"], "STARTED": r["STARTED"], "CPUS": r["CPUS"], "HOST_CPU_%": r["HOST_CPU_PCT"],
                         "OS_LOAD": r["OS_LOAD"], "AVG_ACTIVE_SESSIONS": r["AAS"], "ON_CPU_NOW": r["ON_CPU_NOW"], "ACTIVE_USER": r["ACTIVE_USER"],
                         "USER_SESSIONS": r["USER_SESSIONS"], "BLOCKED": r["BLOCKED"], "TOP_WAIT_NOW": r["TOP_WAIT_NOW"],
                         "PROCESSES": f"{r['PROCESSES']} / {r['PROCESSES_LIMIT']}", "SESSIONS": f"{r['SESSIONS_USED']} / {r['SESSIONS_LIMIT']}"})
        grid(rows)
        st.markdown("**Workload per instance (last 60 seconds, gv$sysmetric)**")
        grid([{"INST": r["INST_ID"], "EXECS_PER_S": r["EXECS_PER_S"], "TXN_PER_S": r["TXN_PER_S"], "HARD_PARSES_PER_S": r["HARD_PARSES_PER_S"],
               "LOGONS_PER_S": r["LOGONS_PER_S"], "READ_IOPS": r["READ_IOPS"], "SINGLE_BLOCK_READ_MS": r["READ_MS"], "REDO_MB_PER_S": r["REDO_MB_PER_S"],
               "GC_CR_MS": r["GC_CR_MS"], "GC_CURRENT_MS": r["GC_CURRENT_MS"], "PGA_MB": r["PGA_MB"]} for r in inst])
        st.caption("Healthy guide: single-block reads under ~10 ms on disk, ~1 ms on flash; global cache (gc) transfers under ~1-2 ms; "
                   "hard parses a small fraction of executions; logons per second low and steady (a spike = connection storm).")
    if isinstance(data["interconnect"], list) and len(data["interconnect"]) > 0 and isinstance(inst, list) and len(inst) > 1:
        with st.expander("Cluster interconnect in use"):
            grid(data["interconnect"])

    st.caption(f"Data Guard ({db.get('DATABASE_ROLE', '?')}, broker {db.get('DATAGUARD_BROKER', '?')}): transport, apply, lag, "
               "standby redo logs and the broker are in the Data Guard section.")

    st.markdown("#### Backups (RMAN, from the control file)")
    b = data["backup"][0] if isinstance(data["backup"], list) and data["backup"] else {}
    if b:
        k = st.columns(4)
        k[0].metric("Last database backup", b.get("LAST_DB_BACKUP") or "none recorded", f"{b['DB_BACKUP_DAYS_AGO']} days ago" if b.get("DB_BACKUP_DAYS_AGO") else None, delta_color="off")
        k[1].metric("Last archivelog backup", b.get("LAST_ARCHIVELOG_BACKUP") or "none recorded",
                    f"{b['ARCHIVELOG_BACKUP_HOURS_AGO']} hours ago" if b.get("ARCHIVELOG_BACKUP_HOURS_AGO") else None, delta_color="off")
        k[2].metric("Failed jobs, last 7 days", b.get("FAILED_LAST_7_DAYS") or "0")
        k[3].metric("Running now", b.get("RUNNING_NOW") or "0")
        age = dq.num(b.get("DB_BACKUP_DAYS_AGO"))
        if age is None or age > 7:
            st.warning("No completed database (full or incremental) backup in the last 7 days in this control file. On Data Guard the backups may run "
                       "on the other database, or a catalog / storage snapshots may be used: confirm before raising it.")
    if st.toggle("Show the RMAN jobs of the last 8 days", key="inst_rman"):
        try:
            with pi_connect(conn, call_timeout=60000, action="INSTANCES") as c:
                grid(oc.run_query(c.cursor(), dq.BACKUP_JOBS_SQL), "no RMAN jobs in the last 8 days")
        except oracledb.Error as err:
            error_box(err, "Cannot read the RMAN jobs")

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("#### Redo log switches (last 24 hours)")
        sw = data["switches"]
        if isinstance(sw, list) and sw:
            peak = max(sw, key=lambda r: int(r["SWITCHES"]))
            (st.warning if int(peak["SWITCHES"]) > 6 else st.success)(
                f"Busiest hour: {peak['SWITCHES']} switches on thread {peak['THREAD']} at {peak['HOUR']}"
                + (" (more than about 6 per hour per thread: the redo logs are small for this load)" if int(peak["SWITCHES"]) > 6 else ""))
            import pandas as pd
            df = pd.DataFrame(dq.typed(sw)).pivot_table(index="HOUR", columns="THREAD", values="SWITCHES", aggfunc="sum").fillna(0)
            df.columns = [f"thread {c_}" for c_ in df.columns]
            st.bar_chart(df)
        else:
            st.caption(sw if isinstance(sw, str) else "No log switch in the last 24 hours.")
        with st.expander("Online redo log groups"):
            grid(data["redo"])
    with c2:
        st.markdown("#### Fast recovery area and ASM")
        fra = data["fra"]
        if isinstance(fra, list) and fra:
            f = fra[0]
            pct = dq.num(f["PCT_FULL_NOT_RECLAIMABLE"], 0)
            (st.error if pct >= 95 else st.warning if pct >= 85 else st.success)(
                f"FRA {f['NAME']}: {pct:g}% full after counting reclaimable files ({f['USED_MB']} of {f['LIMIT_MB']} MB used, {f['RECLAIMABLE_MB']} MB reclaimable)")
            grid(data["fra_usage"], "no files in the FRA")
        else:
            st.caption("No fast recovery area configured." if isinstance(fra, list) else fra)
        asm = data["asm"]
        if isinstance(asm, list) and asm:
            grid(asm, progress={"PCT_FREE": "Free %"})
            low = [a for a in asm if dq.num(a["PCT_FREE"], 100) < 15]
            if low:
                st.warning("Disk group(s) with less than 15% free: " + ", ".join(f"{a['NAME']} {a['PCT_FREE']}%" for a in low))
            if isinstance(data["asm_bad"], list) and data["asm_bad"]:
                st.error("ASM disks not ONLINE / NORMAL:")
                grid(data["asm_bad"])
        else:
            st.caption("No ASM disk groups visible (file system storage)." if isinstance(asm, list) else asm)

    st.markdown("#### Alert log")
    hours = st.select_slider("Look back (hours)", [1, 2, 6, 12, 24, 72], value=24, key="inst_alert_h")
    if st.toggle("Read the alert log of the instance I am connected to", key="inst_alert"):
        try:
            with pi_connect(conn, call_timeout=90000, action="ALERTLOG") as c:
                cur = c.cursor()
                me = oc.run_query(cur, "SELECT SYS_CONTEXT('USERENV', 'INSTANCE_NAME') inst, SYS_CONTEXT('USERENV', 'SERVER_HOST') host FROM dual")[0]
                rows = oc.run_query(cur, dq.ALERT_LOG_SQL, {"hours": hours})
            st.caption(f"Alert log of instance {me['INST']} on {me['HOST']}.")
            grid(rows, f"No ORA- / TNS- / checkpoint / reconfiguration message in the last {hours} hour(s).", height=420)
        except oracledb.Error as err:
            error_box(err, "Cannot read the alert log")
            if "00942" in str(err):
                st.code(hl.ALERT_GRANT)
        st.caption("v$diag_alert_ext reads only the alert log of the instance this session landed on. For another RAC node, connect to that node's "
                   "host name (not the SCAN) or use adrci on that node.")

    if conn.get("mode") == "ssh":
        clusterware_panel(conn, db, ss)
    else:
        with st.expander("Clusterware checks to run on a database server (SQL cannot see the clusterware)"):
            name = db.get("DB_UNIQUE_NAME", "<db_unique_name>")
            st.code(f"""# as the grid user (. oraenv, +ASM1)
crsctl check cluster -all
crsctl stat res -t
olsnodes -n -s -t
srvctl status scan_listener
asmcmd lsdg
# as the oracle user
srvctl status database -d {name} -v
srvctl status service  -d {name}
# clusterware alert log
tail -200 $ORACLE_BASE/diag/crs/$(hostname -s)/crs/trace/alert.log""", language="bash")
            st.caption("Log in with SSH mode to run these from here.")


def clusterware_panel(conn, db, ss):
    """SSH mode: run the read-only clusterware commands on the server, only when asked (Run button)."""
    host = conn["ssh"]
    st.markdown("#### Clusterware (crsctl, srvctl, olsnodes, asmcmd)")
    st.caption(f"SQL cannot see the clusterware, so these run on {host.host} as {host.os_user} with the Grid home's own tools, only when you press Run. "
               "Read-only commands from a fixed list. A command the oracle user may not run (for example asmcmd without the ASM groups) shows its error.")
    key = ("grid_home", host.host)
    if key not in ss:
        try:
            with st.spinner("Looking for the Grid home (olr.loc, oratab, ocssd.bin) ..."):
                ss[key] = so.find_grid_home(host)
        except (oracledb.Error, ValueError) as err:
            error_box(err, "Cannot look for the Grid home")
            ss[key] = ""
    c1, c2 = st.columns([2, 3])
    grid_home = c1.text_input("Grid home", ss[key], key=f"cw_home_{host.host}",
                              help="Found from /etc/oracle/olr.loc, the +ASM line of /etc/oratab, or the running ocssd.bin. Change it if it is wrong.")
    dbu = db.get("DB_UNIQUE_NAME") or conn["sid"]
    try:
        catalog = so.clusterware_commands(grid_home.strip(), conn["home"], dbu)
    except ValueError:
        if not grid_home.strip():
            st.warning("No Grid home found on this server: a single instance without Grid Infrastructure, or type the Grid home.")
        else:
            st.warning("The Grid home must be a path such as /u01/app/19.0.0/grid.")
        return
    checks_panel(host, catalog, ss, "cw", so.CW_DEFAULT, ("crsctl", "srvctl", "ASM"),
                 "type to search, e.g. scan, vip, service, ocr", buttons=c2)


def checks_panel(host, catalog, ss, prefix, defaults, groups, search_hint, buttons=None, mask=False, timeout=90, runner=None, clean=None):
    """Pick read-only shell checks from a fixed catalog of (group, title, what it runs, command), run them on the server
    only when Run is pressed, and show each output. Buttons add a whole group; Default and Clear reset the choice."""
    titles = [c[1] for c in catalog]
    key = f"{prefix}_pick"
    if key not in ss or any(t not in titles for t in ss[key]):
        ss[key] = [t for t in defaults if t in titles]

    def choose(group):
        if group == "default":
            ss[key] = [t for t in defaults if t in titles]
        elif group == "none":
            ss[key] = []
        else:
            ss[key] = list(dict.fromkeys(ss[key] + [c[1] for c in catalog if c[0] == group]))
    choices = [(f"+ {g}", g) for g in groups] + [("Default", "default"), ("Clear", "none")]
    b = (buttons or st).columns(len(choices))
    for i, (label, group) in enumerate(choices):
        b[i].button(label, key=f"{prefix}_add_{group}", on_click=choose, args=(group,), use_container_width=True,
                    help="Add every check of this group" if group in groups else None)
    picked = st.multiselect(f"Checks ({len(titles)} available: {search_hint})", titles, key=key)
    with st.expander("What each check runs"):
        st.dataframe([{"group": c[0], "check": c[1], "command": c[2]} for c in catalog], hide_index=True, use_container_width=True)
    if st.button(f"▶ Run {len(picked)} check(s) on {host.host}", key=f"{prefix}_run", type="primary", disabled=not picked):
        results = []
        bar = st.progress(0.0, text="Running ...")
        for i, (_, title, _, cmd) in enumerate([c for c in catalog if c[1] in picked]):
            bar.progress(i / len(picked), text=title)
            started = time.time()
            try:
                status, out = (runner or host.run)("{ " + cmd + "; } 2>&1", timeout)
            except (oracledb.Error, ValueError) as err:
                status, out = -1, str(err)
            out = clean(out) if clean else out
            results.append((title, cmd, status, so.mask_secrets(out.rstrip()) if mask else out.rstrip(), time.time() - started))
        bar.empty()
        ss[f"{prefix}_results"] = (time.strftime("%H:%M:%S"), host.host, results)
    res = ss.get(f"{prefix}_results")
    if res and res[1] == host.host:
        st.caption(f"Read at {res[0]}.")
        for title, cmd, status, out, secs in res[2]:
            bad = status != 0 or re.search(r"(?i)\b(OFFLINE|CRS-\d+: .*(not|fail)|PRCD-|PRCR-|PRKO-|PRCC-|ORA-\d+|ERROR|ABENDED|STOPPED|"
                                           r"Warning: |TNS-\d+|DGM-\d+)", out or "")
            with st.expander(f"{'⚠️' if bad else '✅'}  {title}  (exit {status}, {secs:.1f} s)", expanded=bool(bad)):
                st.code(out or "(no output)", language=None)
                st.caption(mask and so.mask_secrets(cmd) or cmd)
        return res[2]
    return None


def disk_space(conn, ss, asm, locations):
    """Storage tab: the disks (ASM disk groups, and in SSH mode the server's file systems) under the datafile locations,
    to decide where a new datafile fits."""
    st.markdown("**Disk space for new datafiles** (the disk group or file system under each location, and what is free on it)")
    host = conn.get("ssh")
    disks = {}      # disk name -> {free, size, used %, kind}
    if isinstance(asm, list) and asm:
        for a in asm:
            disks["+" + a["NAME"]] = {"KIND": f"ASM {a['REDUNDANCY']}", "SIZE_GB": dq.num(a["TOTAL_GB"], 0),
                                      "FREE_GB": dq.num(a["USABLE_GB"], 0), "USED_PCT": round(100 - dq.num(a["PCT_FREE"], 0), 1)}
    fs = None
    if host is not None:
        key = ("df", host.host)
        c1, c2 = st.columns([2, 5])
        if c1.button(f"Read file systems on {host.host}", key="st_df", help="Runs df -Pk on the server as the oracle user (read-only)."):
            try:
                with st.spinner("df -Pk ..."):
                    ss[key] = (time.strftime("%H:%M:%S"),) + so.server_file_systems(host)
            except (oracledb.Error, ValueError) as err:
                error_box(err, "Cannot read the file systems")
        fs = ss.get(key)
        if fs:
            c2.caption(f"File systems of node {fs[1]}, read at {fs[0]}. Shared file systems (NFS, ACFS) are the same on every node; "
                       "local ones are only this node's.")
            for r in fs[2]:
                disks[r["MOUNTED_ON"]] = {"KIND": "file system " + r["FILE_SYSTEM"], "SIZE_GB": r["SIZE_GB"], "FREE_GB": r["FREE_GB"],
                                          "USED_PCT": r["USED_PCT"]}
    mounts = [m for m in disks if not m.startswith("+")]
    need = {}
    rows = []
    for r in locations:
        where = r["LOCATION"]
        disk = ("+" + where[1:].split("/")[0].upper()) if where.startswith("+") else so.mount_of(where, mounts)
        d = disks.get(disk) if disk else None
        grow_gb = round(max(r["CAN_GROW_TO_MB"] - r["SIZE_MB"], 0) / 1024, 1)
        if d:
            need[disk] = need.get(disk, 0) + grow_gb
        rows.append({"LOCATION": where, "FILES": r["FILES"], "SIZE_GB": round(r["SIZE_MB"] / 1024, 1), "AUTOEXTEND_ROOM_GB": grow_gb,
                     "DISK": disk or "", "DISK_FREE_GB": d["FREE_GB"] if d else None, "DISK_USED_PCT": d["USED_PCT"] if d else None})
    grid(rows, "no locations", progress={"DISK_USED_PCT": "Disk used %"})
    st.caption("AUTOEXTEND_ROOM_GB = how much the files here may still grow by autoextend. DISK_FREE_GB = free space on the disk under them "
               "(for ASM: usable_file_mb, i.e. after mirroring).")
    over = [f"{k} (files may grow {v:,.0f} GB, {disks[k]['FREE_GB']:,.0f} GB free)" for k, v in need.items() if v > disks[k]["FREE_GB"]]
    if over:
        st.warning("Autoextend can ask for more than the disk has: " + "; ".join(over) + ". Size new datafiles against the free space, not the max size.")
    if disks:
        st.markdown("**Disks on the server**")
        used_by_db = {r["DISK"] for r in rows if r["DISK"]}
        grid([{"DISK": k, **v, "HOLDS_DATAFILES": "YES" if k in used_by_db else ""} for k, v in
              sorted(disks.items(), key=lambda kv: (kv[0] not in used_by_db, kv[0]))], progress={"USED_PCT": "Used %"})
    if isinstance(asm, str):
        st.caption(f"ASM disk groups: {asm}")
    if host is None:
        st.caption("The database cannot see how full a file system is (only ASM). Log in with SSH mode to read the server's file systems here, "
                   "or on the server: df -h <location>.")
    elif not fs:
        st.caption("Press the button to read the server's file systems (df) and match them to the datafile locations.")


def first_ok(cur, *sqls, binds=None):
    """Rows of the first query that works (newer column list first, older fallback next), or the last error text."""
    result = "not available"
    for sql in sqls:
        result = safe_query(cur, sql, binds)
        if not isinstance(result, str):
            return result
    return result


def rows_of(value):
    return value if isinstance(value, list) else []


def dg_time(text):
    """v$dataguard_stats time ('MM/DD/YYYY HH24:MI:SS') or 'YYYY-MM-DD HH24:MI:SS' -> epoch seconds, or None."""
    for fmt in ("%m/%d/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return time.mktime(time.strptime((text or "").strip()[:19], fmt))
        except ValueError:
            continue
    return None


def show_findings(findings, healthy):
    """findings = [(level CRIT|WARN|INFO, text)]: one box, worst level first."""
    order = {"CRIT": 0, "WARN": 1, "INFO": 2}
    bad = sorted([f for f in findings if f[0] != "INFO"], key=lambda f: order[f[0]])
    info = [f for f in findings if f[0] == "INFO"]
    if not bad:
        st.success(healthy)
    else:
        (st.error if bad[0][0] == "CRIT" else st.warning)("\n".join(f"- {'🔴' if lvl == 'CRIT' else '🟠'} {text}" for lvl, text in bad))
    if info:
        st.info("\n".join(f"- {text}" for _, text in info))


def drop_ogg_01525(out):
    """GGSCI run by a user that cannot write ggserr.log repeats OGG-01525 on every command: keep one note instead."""
    lines = (out or "").splitlines()
    kept = [x for x in lines if "OGG-01525" not in x]
    if len(kept) < len(lines):
        kept.append("(note: OGG-01525, GGSCI could not write ggserr.log as this OS user: run as the GoldenGate owner to avoid it)")
    return "\n".join(kept)


def drop_empty_columns(rows):
    """Leave out columns that are empty in every row (SELECT * of a v$ view)."""
    rows = rows_of(rows)
    keep = [k for k in (rows[0] if rows else {}) if any((r.get(k) or "").strip() for r in rows)]
    return [{k: r.get(k) for k in keep} for r in rows]


# ------------------------------------------------------------------------------------------------ Data Guard tab
def tab_dataguard(conn, root, ss):
    top = st.columns([6, 1])
    top[0].markdown("### Data Guard: roles, redo transport, apply and lag")
    if top[1].button("Refresh", key="dg_refresh"):
        for k in [k for k in ss.get("ov_cache", {}) if k[0] == "dataguard"]:
            ss["ov_cache"].pop(k, None)

    def load(cur):
        out = {"db": first_ok(cur, rq.DG_DB_SQL, rq.DG_DB_OLD_SQL), "config": safe_query(cur, rq.DG_CONFIG_SQL),
               "dest": first_ok(cur, rq.DG_DEST_SQL, rq.DG_DEST_OLD_SQL), "proc": first_ok(cur, rq.DG_PROC_SQL, rq.DG_PROC_OLD_SQL),
               "redo": safe_query(cur, rq.DG_REDO_LOGS_SQL), "params": safe_query(cur, rq.DG_PARAMS_SQL), "trace": safe_query(cur, rq.DG_TRACE_DIR_SQL),
               "inst": safe_query(cur, rq.DG_INSTANCES_SQL)}
        role = rows_of(out["db"])[0].get("DATABASE_ROLE", "") if rows_of(out["db"]) else ""
        if role == "PRIMARY":
            out["seq"] = safe_query(cur, rq.DG_SEQ_PRIMARY_SQL)
        else:
            out.update(seq=safe_query(cur, rq.DG_SEQ_STANDBY_SQL), gap=safe_query(cur, rq.DG_GAP_SQL),
                       stats=first_ok(cur, rq.DG_STATS_SQL, rq.DG_STATS_OLD_SQL), progress=safe_query(cur, rq.DG_PROGRESS_SQL))
        return out
    try:
        with st.spinner("Reading Data Guard ..."):
            data = cached_query(ss, ("dataguard", conn["host"], conn["service"]), 30, conn, None, "DATAGUARD", load, 60000)
    except (oracledb.Error, ValueError) as err:
        error_box(err, "Cannot read Data Guard")
        return
    if not rows_of(data["db"]):
        st.warning(data["db"] if isinstance(data["db"], str) else "v$database returned no row.")
        return
    db = data["db"][0]
    role = db.get("DATABASE_ROLE", "")
    primary = role == "PRIMARY"
    dest = rows_of(data["dest"])
    remote = [d for d in dest if d.get("TARGET") == "STANDBY" or (d.get("TYPE") not in (None, "", "LOCAL") and "TARGET" not in d)]
    params = {p["NAME"]: p["VALUE"] for p in rows_of(data["params"])}

    k = st.columns(6)
    k[0].metric("This database", db.get("DB_UNIQUE_NAME", "?"), role, delta_color="off")
    k[1].metric("Open mode", (db.get("OPEN_MODE") or "?").replace("READ ONLY WITH APPLY", "READ ONLY + APPLY"),
                "Active Data Guard" if "WITH APPLY" in (db.get("OPEN_MODE") or "") else None, delta_color="off")
    k[2].metric("Protection", (db.get("PROTECTION_MODE") or "?").replace("MAXIMUM ", "MAX "),
                f"level {(db.get('PROTECTION_LEVEL') or '?').replace('MAXIMUM ', 'MAX ')}", delta_color="off")
    k[3].metric("Switchover status", db.get("SWITCHOVER_STATUS", "?"))
    k[4].metric("Broker", db.get("DATAGUARD_BROKER", "?"), f"FSFO {db.get('FS_FAILOVER_STATUS') or 'n/a'}", delta_color="off")
    k[5].metric("Force logging", db.get("FORCE_LOGGING", "?"), f"flashback {db.get('FLASHBACK_ON', '?')}", delta_color="off")
    if not primary and db.get("PRIMARY_DB_UNIQUE_NAME"):
        st.caption(f"Primary of this standby: {db['PRIMARY_DB_UNIQUE_NAME']}.")

    # ---- findings
    f = []
    if primary and not remote:
        f.append(("INFO", "No standby destination is configured: this primary has no Data Guard standby (no LOG_ARCHIVE_DEST with SERVICE=)."))
    for d in remote:
        who = f"dest {d['DEST_ID']} ({d.get('DB_UNIQUE_NAME') or d.get('DEST_NAME')})" + (f" from instance {d['INST_ID']}" if d.get("INST_ID") else "")
        if d.get("STATUS") not in ("VALID", "DEFERRED"):
            f.append(("CRIT", f"{who}: status {d.get('STATUS')} {d.get('ERROR') or ''}".strip()))
        elif d.get("STATUS") == "DEFERRED":
            f.append(("WARN", f"{who}: DEFERRED, redo is not being shipped (log_archive_dest_state = defer)."))
        elif (d.get("ERROR") or "").strip():
            f.append(("WARN", f"{who}: {d['ERROR']}"))
        gap = d.get("GAP_STATUS") or ""
        if gap and gap != "NO GAP":
            f.append(("CRIT" if "UNRESOLVABLE" in gap else "WARN", f"{who}: {gap}"))
        if d.get("RECOVERY_MODE") == "IDLE" and primary:
            f.append(("CRIT", f"{who}: redo apply is not running on the standby (recovery mode IDLE)."))
        if d.get("TRANSMIT_MODE") in ("SYNCHRONOUS", "PARALLELSYNC") and d.get("SYNCHRONIZED") == "NO":
            f.append(("WARN", f"{who}: SYNC destination is not synchronized ({d.get('SYNCHRONIZATION_STATUS')})."))
    seq = rows_of(data.get("seq"))
    for r in seq:
        na, ns = dq.num(r.get("LOGS_NOT_APPLIED")), dq.num(r.get("LOGS_NOT_SHIPPED"))
        where = f"thread {r['THREAD#']}" + (f" to {r['STANDBY']}" if r.get("STANDBY") else "")
        if ns is not None and ns > 1:
            f.append(("CRIT" if ns > 10 else "WARN", f"{where}: {ns:g} archived log(s) not yet shipped."))
        if na is not None and na > 3:
            f.append(("CRIT" if na > 20 else "WARN", f"{where}: {na:g} log(s) received but not applied."))
    if db.get("PROTECTION_LEVEL") and db.get("PROTECTION_MODE") and db["PROTECTION_LEVEL"] != db["PROTECTION_MODE"] and primary and remote:
        f.append(("WARN", f"Protection level {db['PROTECTION_LEVEL']} is below the configured mode {db['PROTECTION_MODE']} (a SYNC standby is not in step)."))
    fsfo = db.get("FS_FAILOVER_STATUS") or ""
    if fsfo and fsfo != "DISABLED":
        if fsfo not in ("SYNCHRONIZED", "TARGET UNDER LAG LIMIT", "BYSTANDER"):
            f.append(("WARN", f"Fast-start failover: {fsfo} (target {db.get('FS_FAILOVER_CURRENT_TARGET') or '?'})."))
        if db.get("FS_FAILOVER_OBSERVER_PRESENT") == "NO":
            f.append(("WARN", "Fast-start failover is enabled but no observer is connected."))
    if not primary and role:
        stats = {r["NAME"]: r for r in rows_of(data.get("stats"))}
        now = dg_time(db.get("NOW"))
        for name in ("transport lag", "apply lag"):
            r = stats.get(name)
            if not r:
                continue
            lag = dq.lag_seconds(r.get("VALUE"))
            if lag is None and not (r.get("VALUE") or "").strip():
                f.append(("WARN", f"{name}: no value (the primary has not sent redo recently, or apply is stopped)."))
            elif lag is not None and lag > 300:
                f.append(("CRIT" if lag > 1800 else "WARN", f"{name} {r['VALUE']} ({lag // 60} min)."))
            computed = dg_time(r.get("TIME_COMPUTED"))
            if now and computed and now - computed > 120:
                f.append(("WARN", f"{name} was last computed {int(now - computed)} s ago: the statistic is stale (transport or apply may be stopped)."))
        procs = rows_of(data["proc"])
        names = " ".join(str(p.get("NAME") or p.get("PROCESS") or "") for p in procs)
        if procs and "MRP" not in names:
            f.append(("CRIT", "Redo apply (MRP0) is not running on this standby: start it with ALTER DATABASE RECOVER MANAGED STANDBY DATABASE "
                              "DISCONNECT (or EDIT DATABASE ... SET STATE='APPLY-ON' with the broker)."))
        if rows_of(data.get("gap")):
            f.append(("CRIT", "Archive gap: " + ", ".join(f"thread {g.get('THREAD#')} logs {g.get('LOW_SEQUENCE#')}-{g.get('HIGH_SEQUENCE#')}"
                                                         for g in data["gap"]) + " missing (FAL should fetch them from the primary)."))
        if params.get("standby_file_management", "").upper() != "AUTO":
            f.append(("WARN", "standby_file_management is not AUTO: a datafile added on the primary will not be created here."))
    if primary and remote and db.get("FORCE_LOGGING") == "NO":
        f.append(("WARN", "Force logging is off: NOLOGGING operations on the primary will leave unrecoverable blocks on the standby."))
    if remote or not primary:
        if db.get("FLASHBACK_ON") == "NO":
            f.append(("INFO", "Flashback database is off: after a failover the old primary cannot be reinstated, it must be rebuilt."))
        redo = rows_of(data["redo"])
        online = {r["THREAD#"]: r for r in redo if r["KIND"] == "ONLINE"}
        standby = {r["THREAD#"]: r for r in redo if r["KIND"] == "STANDBY"}
        shared = dq.num(standby.get("0", {}).get("GROUPS"), 0)
        for t, o in online.items():
            s_ = standby.get(t, {})
            have, need = dq.num(s_.get("GROUPS"), 0) + shared, dq.num(o["GROUPS"], 0) + 1
            if have < need:
                f.append(("WARN" if not primary else "INFO", f"Thread {t}: {have:g} standby redo log(s), {need:g} recommended (online groups + 1)"
                          + (" for real-time apply." if not primary else ", needed here after a switchover.")))
            elif s_ and dq.num(s_.get("MIN_MB"), 0) < dq.num(o["MAX_MB"], 0):
                f.append(("WARN", f"Thread {t}: standby redo logs ({s_['MIN_MB']} MB) are smaller than the online logs ({o['MAX_MB']} MB)."))
    show_findings(f, f"{role}: Data Guard looks healthy." if (remote or not primary) else "No Data Guard configuration found.")

    # ---- members
    hosts = ss.get("dg_hosts", {})
    st.markdown("#### Members of the configuration")
    found = ss.get("dg_inst_hosts")
    found = found[2] if found and found[1] == conn["host"] else []
    physical = {}
    for r in found:
        physical.setdefault(r["MEMBER"].upper(), []).append(r["PHYSICAL_HOST"] or r["ADDRESS"])
    physical[(db.get("DB_UNIQUE_NAME") or "").upper()] = [i["HOST_NAME"] for i in rows_of(data.get("inst"))]
    members = []
    for c in rows_of(data["config"]):
        name = c.get("DB_UNIQUE_NAME", "")
        d = next((x for x in remote if (x.get("DB_UNIQUE_NAME") or "").upper() == name.upper()), {})
        alias = d.get("DESTINATION") or ""
        members.append({"DB_UNIQUE_NAME": name, "THIS": "◀ this one" if name.upper() == (db.get("DB_UNIQUE_NAME") or "").upper() else "",
                        "ROLE": c.get("DEST_ROLE", ""), "PARENT": c.get("PARENT_DBUN", ""), "CURRENT_SCN": c.get("CURRENT_SCN", ""),
                        "REACHED_AS": alias, "HOST": ", ".join(so.parse_tns_hosts(alias) or hosts.get(alias.upper()) or hosts.get(name.upper(), [])),
                        "INSTANCE_HOSTS": ", ".join(dict.fromkeys(physical.get(name.upper(), []))),
                        "DATABASE_MODE": d.get("DATABASE_MODE", ""), "RECOVERY_MODE": d.get("RECOVERY_MODE", "")})
    if members:
        grid(members)
    else:
        st.caption(data["config"] if isinstance(data["config"], str) else "v$dataguard_config is empty (no LOG_ARCHIVE_CONFIG DG_CONFIG).")
    st.caption("ROLE comes from v$dataguard_config; DATABASE_MODE and RECOVERY_MODE are what the primary hears back from each standby. "
               "HOST = the address the standby is reached by (usually the SCAN). INSTANCE_HOSTS = the node of every instance: this "
               "database's from gv$instance, the others' from Find the physical hosts below (SSH mode).")
    if conn.get("mode") == "ssh":
        dg_physical_hosts(conn, ss, [m["DB_UNIQUE_NAME"] for m in members if not m["THIS"]], db, remote, params, data)

    # ---- primary side
    if primary and remote:
        st.markdown("#### Redo transport to each standby")
        cols = ["INST_ID", "DEST_ID", "DB_UNIQUE_NAME", "STATUS", "DESTINATION", "TRANSMIT_MODE", "AFFIRM", "DELAY_MINS", "DATABASE_MODE",
                "RECOVERY_MODE", "SYNCHRONIZATION_STATUS", "GAP_STATUS", "LAST_RECEIVED (THREAD/SEQ)", "LAST_APPLIED (THREAD/SEQ)", "SRL", "ERROR"]

        def thread_seq(d, kind):
            t, q = d.get(f"{kind}_THREAD#"), d.get(f"{kind}_SEQ#")
            return f"{t}/{q}" if t is not None and q is not None else q
        rows = [{**d, "LAST_RECEIVED (THREAD/SEQ)": thread_seq(d, "ARCHIVED"), "LAST_APPLIED (THREAD/SEQ)": thread_seq(d, "APPLIED")}
                for d in remote]
        grid([{c: d.get(c) for c in cols if c in d} for d in rows])
        st.caption("RECOVERY_MODE IDLE = apply stopped on the standby; MANAGED REAL TIME APPLY = applying from standby redo logs as redo arrives. "
                   "LAST_RECEIVED / LAST_APPLIED = the last log the standby reported to this instance, of whichever thread it was "
                   "(not necessarily this instance's own thread), so compare per thread in the next table.")
        st.markdown("#### Log sequences per thread: generated, shipped, applied")
        grid(data["seq"], "no archived logs")
        st.caption("current_seq = log being written now; last_archived = last complete log; last_shipped / last_applied = what this primary "
                   "recorded for the standby destination. logs_not_shipped above 1 = transport behind; logs_not_applied growing = apply behind.")
    elif not primary and role:
        st.markdown("#### Lag")
        stats = {r["NAME"]: r for r in rows_of(data.get("stats"))}
        k = st.columns(4)
        for i, name in enumerate(("transport lag", "apply lag", "apply finish time", "estimated startup time")):
            r = stats.get(name, {})
            k[i].metric(name.capitalize(), (r.get("VALUE") or "-").strip() + (f" {r['UNIT']}" if name == "estimated startup time" and r.get("UNIT") else ""),
                        f"computed {r['TIME_COMPUTED']}" if r.get("TIME_COMPUTED") else None, delta_color="off")
        grid(data.get("stats"), "no Data Guard statistics")
        st.markdown("#### Received and applied per thread")
        grid(data["seq"], "no archived logs")
        st.caption("receiving_now = sequence arriving in a standby redo log right now (real-time apply); logs_not_applied should stay at 0-1.")
        if rows_of(data.get("gap")):
            st.markdown("#### Archive gap")
            grid(data["gap"])
        prog = rows_of(data.get("progress"))
        if prog:
            st.markdown("#### Apply rate (current recovery session)")
            pr = {r["ITEM"]: r for r in prog}
            k = st.columns(4)
            for i, item in enumerate(("Active Apply Rate", "Average Apply Rate", "Apply Time per Log", "Last Applied Redo")):
                r = pr.get(item, {})
                k[i].metric(item, f"{r.get('SOFAR') or '-'} {r.get('UNITS') or ''}".strip() if item != "Last Applied Redo" else (r.get("AT_TIME") or "-"),
                            None)
            with st.expander("Every recovery progress row"):
                grid(prog)

    st.markdown("#### Data Guard processes (transport and apply)")
    grid(drop_empty_columns(data["proc"]) if isinstance(data["proc"], list) else data["proc"], "no Data Guard processes")
    st.caption("On a primary: TTnn / LGWR / NSS = redo transport to the standbys. On a standby: RFS = receiving from the primary, "
               "MRP0 = the apply coordinator, PRnn = parallel apply workers.")
    c1, c2 = st.columns(2)
    with c1:
        st.markdown("**Online and standby redo logs per thread**")
        grid(data["redo"])
    with c2:
        st.markdown("**Data Guard parameters**")
        grid(data["params"], "no parameters")

    st.markdown("#### Data Guard messages")
    c1, c2, c3 = st.columns([2, 2, 1])
    hours = c1.selectbox("Last", [1, 6, 24, 72, 168], index=2, format_func=lambda h: f"{h} hour(s)", key="dg_msg_hours")
    all_msgs = c2.toggle("Every message (not only errors and warnings)", key="dg_msg_all")
    if c3.button("Read", key="dg_msg_read") or ss.get("dg_msgs_for") == (hours, all_msgs):
        try:
            msgs = cached_query(ss, ("dataguard", "msgs", hours, all_msgs), 60, conn, None, "DATAGUARD",
                                lambda cur: safe_query(cur, rq.DG_MESSAGES_SQL, {"hours": hours, "all_msgs": 1 if all_msgs else 0}))
            ss["dg_msgs_for"] = (hours, all_msgs)
            grid(msgs, "no Data Guard message in that window")
        except (oracledb.Error, ValueError) as err:
            error_box(err, "Cannot read the Data Guard messages")

    if conn.get("mode") == "ssh":
        st.markdown("#### Broker, network and alert log (on the server)")
        host = conn["ssh"]
        st.caption(f"Run on {host.host} as {host.os_user}: dgmgrl connects with / (OS authentication), tnsping resolves where each standby is. "
                   "Read-only commands only (show, validate, tnsping, grep).")
        names = [m["DB_UNIQUE_NAME"] for m in members] or [db.get("DB_UNIQUE_NAME", "")] + [d.get("DB_UNIQUE_NAME", "") for d in remote]
        aliases = [d.get("DESTINATION", "") for d in remote]
        aliases += [a.strip().strip("'\"") for a in (params.get("fal_server") or "").split(",")]
        trace = rows_of(data["trace"])
        try:
            catalog = so.dataguard_commands(conn["home"], conn["sid"], names, aliases, trace[0]["VALUE"] if trace else "")
        except ValueError as err:
            st.warning(str(err))
            return
        defaults = [c[1] for c in catalog if c[0] == "Network" and c[1].startswith("tnsping")]
        defaults += ["Alert log: Data Guard lines, last 80"]
        if db.get("DATAGUARD_BROKER") == "ENABLED":
            defaults = ["dgmgrl: configuration"] + [c[1] for c in catalog if c[1].startswith("dgmgrl: database")] + defaults
        else:
            st.caption("The broker is not enabled for this database: the dgmgrl checks will answer ORA-16525 / not configured.")
        results = checks_panel(host, catalog, ss, "dgc", defaults, ("Broker", "Network", "Alert log"),
                               "type to search, e.g. validate, tnsping, alert", mask=True, timeout=120)
        found = {}
        for title, cmd, status, out, _ in results or []:
            m = re.match(r"tnsping (\S+) ", title)
            if m and so.parse_tns_hosts(out):
                found[m.group(1).upper()] = so.parse_tns_hosts(out)
        if found and found != {k_: v for k_, v in hosts.items() if k_ in found}:
            ss["dg_hosts"] = {**hosts, **found}
            st.rerun()


def dg_physical_hosts(conn, ss, others, db, remote, params, data):
    """SSH mode: the node of every instance of the other members. Three read-only ways, each used when it can answer:
    1. the broker: show instance verbose -> StaticConnectIdentifier = that node's listener address;
    2. the remote SCAN listener: lsnrctl services <standby SCAN address> lists each instance with its node listener (VIP);
    3. the live redo connections of this node (primary: TT/NSS/ARC processes; standby: RFS) and their peer IP.
    Addresses are resolved with getent on this server, which sees the same DNS as the database."""
    host = conn["ssh"]
    primary = db.get("DATABASE_ROLE") == "PRIMARY"
    targets = {}
    for d in remote:
        a = (d.get("DESTINATION") or "").strip()
        if a:
            targets[a] = (d.get("DB_UNIQUE_NAME") or a).upper()
    for a in (params.get("fal_server") or "").split(","):
        a = a.strip().strip("'\"")
        if a and a not in targets:
            targets[a] = next((o.upper() for o in others if len(others) == 1), a.upper())
    broker = db.get("DATAGUARD_BROKER") == "ENABLED"
    c1, c2 = st.columns([1, 3])
    run = c1.button("Find the physical hosts", key="dg_find_hosts", disabled=not (others or targets),
                    help="Read-only: dgmgrl show instance (if the broker is on), tnsping + lsnrctl services against the other side's "
                         "SCAN listener, ss for the redo connections of this node, then getent hosts.")
    c2.caption("The SCAN (and tnsping) only name the cluster. This asks " + ("the broker, " if broker else "") +
               "the other side's SCAN listener (it knows the node listener of every instance it serves) and the live redo "
               "connections of this node, then resolves the addresses to host names.")
    if run:
        rows, notes, peers, has_ss = [], [], [], True
        try:
            with st.spinner("Looking for the physical hosts ..."):
                if broker and others:
                    _, out = host.run(so.dg_instance_hosts_command(conn["home"], conn["sid"], others), timeout=120)
                    got = so.parse_dg_instance_hosts(out)
                    rows += [{**r, "FOUND_BY": "broker"} for r in got]
                    if not got:
                        notes.append("Broker: " + (so.mask_secrets(out.strip())[-400:] or "no instance returned"))
                # the other side's listener, by the addresses of the destinations / fal_server
                addrs = {}
                for a, member in targets.items():
                    if "(" in a:
                        for hp in so.parse_tns_addresses(a):
                            addrs.setdefault(hp, member)
                plain = [a for a in targets if "(" not in a and so.TNS_ALIAS_RE.match(a)]
                if plain:
                    _, out = host.run(so.tnsping_script(conn["home"], plain), timeout=90)
                    for a, hps in so.parse_tnsping_script(out).items():
                        for hp in hps:
                            addrs.setdefault(hp, targets.get(a, a.upper()))
                if addrs:
                    _, out = host.run(so.listener_services_script(conn["home"], list(addrs)), timeout=120)
                    lrows, lerr = so.parse_listener_services(out)
                    notes += [f"lsnrctl services {k}: {v}" for k, v in lerr.items() if not any(r["LISTENER"] == k for r in lrows)]
                    seen = {(r["MEMBER"].upper(), r["INSTANCE"].upper()) for r in rows}
                    for lsn in dict.fromkeys(r["LISTENER"] for r in lrows):
                        h, p_ = lsn.rsplit(":", 1)
                        member = addrs.get((h, p_), "")
                        mine = [r for r in lrows if r["LISTENER"] == lsn and r["ADDRESS"]]
                        match = [r for r in mine if r["SERVICE"].split(".")[0].upper() == member
                                 or r["INSTANCE"].upper().startswith(member)]
                        for r in match or mine:
                            k_ = (member if match else "(" + member + "?)", r["INSTANCE"].upper())
                            if k_ in seen:
                                continue
                            seen.add(k_)
                            rows.append({"MEMBER": k_[0], "INSTANCE": r["INSTANCE"], "ADDRESS": r["ADDRESS"],
                                         "FOUND_BY": f"listener {lsn} ({r['STATUS']})"})
                elif not rows:
                    notes.append("No destination or fal_server address to ask: tnsping found no HOST.")
                # live redo connections of this node
                pids = []
                if not primary:
                    me = next((i.get("INST_ID") for i in rows_of(data.get("inst"))
                               if (i.get("INSTANCE_NAME") or "").upper() == (conn["sid"] or "").upper()), None)
                    for p in rows_of(data.get("proc")):
                        kind = " ".join(str(p.get(c) or "") for c in ("NAME", "PROCESS", "ROLE", "TYPE")).upper()
                        if "RFS" in kind and str(p.get("INST_ID")) == str(me) and str(p.get("PID") or "").strip().isdigit():
                            pids.append(str(p["PID"]).strip())
                _, out = host.run(so.dg_redo_peers_script(conn["sid"], pids), timeout=60)
                peers, has_ss = so.parse_dg_redo_peers(out)
                first = [r["ADDRESS"].split(",")[0].strip() for r in rows if r["ADDRESS"]]
                names = so.resolve_hosts(host.run, first + [p["PEER_IP"] for p in peers])
            for r in rows:
                first = r["ADDRESS"].split(",")[0].strip()
                ip, hn = names.get(first, ("", []))
                if re.match(r"^[0-9.]+$", first):
                    ip = first
                elif first and first not in hn:
                    hn = [first] + hn
                r.update(IP=ip, RESOLVED_NAMES=", ".join(hn), PHYSICAL_HOST=so.physical_name(hn))
            for p in peers:
                hn = names.get(p["PEER_IP"], ("", []))[1]
                p.update(PEER_HOST=", ".join(hn[:1]), PHYSICAL_HOST=so.physical_name(hn))
            cols = ["MEMBER", "INSTANCE", "PHYSICAL_HOST", "ADDRESS", "IP", "RESOLVED_NAMES", "FOUND_BY"]
            ss["dg_inst_hosts"] = (time.strftime("%H:%M:%S"), conn["host"], [{c: r.get(c, "") for c in cols} for r in rows], notes,
                                   [{c: p.get(c, "") for c in ("PROCESS", "PEER_IP", "PEER_HOST", "PHYSICAL_HOST", "PEER_PORT", "CONNECTIONS")}
                                    for p in peers], has_ss, primary)
            st.rerun()
        except (oracledb.Error, ValueError) as err:
            error_box(err, "Cannot look for the physical hosts")
    got = ss.get("dg_inst_hosts")
    if got and got[1] == conn["host"]:
        if got[2]:
            st.caption(f"Read at {got[0]}. PHYSICAL_HOST = the resolved name without its -vip suffix (the usual node naming).")
            grid(got[2])
        if got[4]:
            st.markdown("**Live redo connections of this node** " + ("(this primary ships redo to)" if got[6] else "(this standby receives redo from)"))
            grid(got[4])
            st.caption("Only this node's connections: other instances ship (or receive) their own thread, maybe to another node. "
                       + ("A SCAN destination lands on whichever standby instance the listener picks, not always the apply instance." if got[6] else
                          "These are the primary's nodes that send redo to this standby."))
        elif not got[5]:
            st.caption("ss is not on this server (AIX?): the live redo connections cannot be read.")
        if not got[2]:
            st.warning("No instance list from " + ("the broker or " if broker else "") + "the remote listener. "
                       "If it is refused (TNS-01189 / TNS-01190: remote listener requests are not allowed), use the live redo connections "
                       "above, or connect DBOps to the standby itself: if it is open read-only (Active Data Guard), gv$instance there names every node.")
        for n in got[3]:
            st.caption(n)


# ------------------------------------------------------------------------------------------------ GoldenGate tab
def tab_goldengate(conn, root, ss):
    top = st.columns([6, 1])
    top[0].markdown("### GoldenGate: capture (source), apply (target) and the GoldenGate server")
    if top[1].button("Refresh", key="gg_refresh"):
        for k in [k for k in ss.get("ov_cache", {}) if k[0] == "goldengate"]:
            ss["ov_cache"].pop(k, None)

    def load(cur):
        return {"db": safe_query(cur, rq.GG_DB_SQL), "capture": first_ok(cur, *rq.gg(rq.GG_CAPTURE_SQL)),
                "capture_live": first_ok(cur, rq.GG_CAPTURE_LIVE_SQL, rq.GG_CAPTURE_LIVE_ANY_SQL),
                "apply": first_ok(cur, *rq.gg(rq.GG_APPLY_SQL)), "coord": first_ok(cur, rq.GG_APPLY_COORD_SQL, rq.GG_APPLY_COORD_ANY_SQL),
                "reader": first_ok(cur, rq.GG_APPLY_READER_SQL, rq.GG_APPLY_READER_ANY_SQL),
                "apply_err": first_ok(cur, *rq.gg(rq.GG_APPLY_ERRORS_SQL)), "inbound": first_ok(cur, *rq.gg(rq.GG_INBOUND_SQL)),
                "admins": first_ok(cur, *rq.gg(rq.GG_ADMINS_SQL)), "sessions": first_ok(cur, *rq.gg(rq.GG_SESSIONS_SQL)),
                "objects": safe_query(cur, rq.GG_OBJECTS_SQL), "trandata": safe_query(cur, rq.GG_TRANDATA_SQL),
                "schemas": first_ok(cur, *rq.gg(rq.GG_SCHEMA_TRANDATA_SQL))}
    try:
        with st.spinner("Reading GoldenGate ..."):
            data = cached_query(ss, ("goldengate", conn["host"], conn["service"]), 60, conn, None, "GOLDENGATE", load)
    except (oracledb.Error, ValueError) as err:
        error_box(err, "Cannot read GoldenGate")
        return
    db = rows_of(data["db"])[0] if rows_of(data["db"]) else {}
    capture = [c for c in rows_of(data["capture"]) if "GOLDENGATE" in (c.get("PURPOSE") or "").upper() or (c.get("CAPTURE_NAME") or "").startswith("OGG$")]
    apply_ = [a for a in rows_of(data["apply"]) if "GOLDENGATE" in (a.get("PURPOSE") or "").upper() or (a.get("APPLY_NAME") or "").startswith("OGG$")]
    sessions = rows_of(data["sessions"])
    objects = rows_of(data["objects"])
    checkpoints = [o for o in objects if o["KIND"].startswith("Replicat")]
    ext_sessions = [s for s in sessions if "extract" in (s.get("PROGRAM") or "").lower()]
    rep_sessions = [s for s in sessions if "replicat" in (s.get("PROGRAM") or "").lower()]

    # ---- the GoldenGate server (SSH): processes (ps, as oracle) and parameter files (as the GoldenGate owner), read before the verdict
    host = conn.get("ssh")
    procs, homes, cfg, gg_user, runner = [], {}, [], "", None
    if host is not None:
        key = ("gg_found", host.host)
        if key not in ss:
            try:
                with st.spinner(f"Looking for GoldenGate processes on {host.host} ..."):
                    ss[key] = so.find_goldengate(host)
            except (oracledb.Error, ValueError) as err:
                error_box(err, "Cannot look for GoldenGate on the server")
                ss[key] = ([], {})
        procs, homes = ss[key]
        homes = {**homes, **ss.get(("gg_extra_homes", host.host), {})}
        owners = list(dict.fromkeys(p["OS_USER"] for p in procs if p["PROGRAM"] in ("mgr", "extract", "replicat", "ServiceManager", "adminsrvr")))
        owners = [o for o in owners if so.USER_RE.match(o) and not o.isdigit()]   # a cut-short (svcsggu+) or unresolved uid name is no use
        if not ss.get("gg_os_user") or not so.USER_RE.match(ss["gg_os_user"].strip()):
            ss["gg_os_user"] = owners[0] if owners else host.os_user
        gg_user = ss["gg_os_user"].strip()

        runner = (lambda cmd, timeout=60, _u=gg_user: host.run_as(_u, cmd, timeout))   # noqa: E731
        ckey = ("gg_cfg", host.host, gg_user, tuple(sorted(homes)))
        if ckey not in ss and homes:
            try:
                with st.spinner(f"Reading the parameter files as {gg_user} ..."):
                    ss[ckey] = (so.goldengate_params(runner, homes), "")
            except (oracledb.Error, ValueError) as err:
                ss[ckey] = ([], str(err).strip())
        cfg, cfg_error = ss.get(ckey, ([], ""))

    is_source = bool(capture or ext_sessions or any(c["ROLE"].startswith("Extract") for c in cfg))
    is_target = bool(apply_ or checkpoints or rep_sessions or any(c["ROLE"].startswith("Replicat") for c in cfg))
    k = st.columns(6)
    k[0].metric("This database is", "source + target" if is_source and is_target else "source" if is_source else "target" if is_target
                else "not replicated", db.get("DB_UNIQUE_NAME"), delta_color="off")
    k[1].metric("enable_goldengate_replication", db.get("ENABLE_GOLDENGATE_REPLICATION") or "?")
    k[2].metric("Supplemental logging (min)", db.get("MIN_SUPLOG") or "?",
                "db-wide: " + (", ".join(n for n, c in (("PK", "PK_SUPLOG"), ("UI", "UI_SUPLOG"), ("FK", "FK_SUPLOG"), ("ALL", "ALL_SUPLOG"))
                                         if db.get(c) == "YES") or "none"), delta_color="off")
    k[3].metric("Force logging", db.get("FORCE_LOGGING") or "?", f"{db.get('LOG_MODE') or ''}".lower() or None, delta_color="off")
    k[4].metric("Integrated Extracts", len(capture), f"{len(ext_sessions)} Extract session group(s)", delta_color="off")
    k[5].metric("Integrated Replicats", len(apply_), f"{len(checkpoints)} checkpoint table(s)", delta_color="off")

    f = []
    if not (is_source or is_target or procs):
        f.append(("INFO", "No sign of GoldenGate: no Extract registered, no integrated Replicat, no checkpoint or heartbeat table, no GoldenGate session"
                          + (", and no GoldenGate process on this server." if host is not None else ".")))
    if is_source:
        if db.get("ENABLE_GOLDENGATE_REPLICATION", "").upper() != "TRUE" and capture:
            f.append(("CRIT", "enable_goldengate_replication is not TRUE while Extracts are registered."))
        if db.get("MIN_SUPLOG") == "NO":
            f.append(("CRIT", "Minimal supplemental logging is off: Extract cannot capture (ALTER DATABASE ADD SUPPLEMENTAL LOG DATA)."))
        if db.get("FORCE_LOGGING") == "NO":
            f.append(("WARN", "Force logging is off: NOLOGGING loads on the source are not captured."))
    for c in capture:
        if c.get("STATUS") != "ENABLED":
            f.append(("CRIT", f"Extract {c['CAPTURE_NAME']}: {c.get('STATUS')} {c.get('ERROR_MESSAGE') or ''}".strip()))
        if c.get("OLDEST_LOG_NEEDED"):
            f.append(("INFO", f"{c['CAPTURE_NAME']} still needs archived logs from {c['OLDEST_LOG_NEEDED']} on: RMAN must not delete them "
                              "(CONFIGURE ARCHIVELOG DELETION POLICY TO APPLIED ON ALL STANDBY / the Extract registration protects them in the FRA)."))
    for r in rows_of(data["capture_live"]):
        lat = dq.num(r.get("CAPTURE_LATENCY_S"))
        if lat is not None and lat > 300:
            f.append(("CRIT" if lat > 1800 else "WARN", f"Capture {r.get('CAPTURE_NAME')} on instance {r.get('INST_ID')}: {lat / 60:.0f} min behind the redo "
                                                         f"(state {r.get('STATE')})."))
    for a in apply_:
        if a.get("STATUS") != "ENABLED":
            f.append(("CRIT", f"Replicat {a['APPLY_NAME']}: {a.get('STATUS')} {a.get('ERROR_MESSAGE') or ''}".strip()))
    for r in rows_of(data["coord"]):
        lat = dq.num(r.get("APPLY_LATENCY_S"))
        if lat is not None and lat > 300:
            f.append(("CRIT" if lat > 1800 else "WARN", f"Apply {r.get('APPLY_NAME')}: applied up to {r.get('APPLIED_UPTO_LWM')}, {lat / 60:.0f} min behind."))
    for e in rows_of(data["apply_err"]):
        f.append(("WARN", f"{e['APPLY_NAME']}: {e['ERRORS']} transaction(s) in the apply error queue (last {e.get('LAST_ERROR_AT')}: {e.get('A_MESSAGE')})."))
    running = {p["GROUP"].upper() for p in procs}
    for c in cfg:
        if c["GROUP"] not in running:
            f.append(("WARN", f"{c['ROLE'].split(' ')[0]} {c['GROUP']} has a parameter file in {c['PARAM_FILE'].rsplit('/', 1)[0]} but no running process "
                              "(stopped or abended: see GGSCI info all below)."))
    show_findings(f, "GoldenGate looks healthy." if (is_source or is_target) else "GoldenGate is not used by this database.")

    # ---- server
    if host is not None:
        st.markdown(f"#### GoldenGate on {host.host}")
        c1, c2, c3 = st.columns([2, 3, 1])
        c1.text_input("Run GoldenGate commands as (OS user)", key="gg_os_user",
                      help="The owner of the GoldenGate processes, found with ps. GGSCI, trails, reports and ggserr.log belong to this user: "
                           f"as {host.os_user} GGSCI cannot write ggserr.log (OGG-01525) and trail files may not be readable. "
                           f"Reached with sudo su - <user> from your own login, like {host.os_user}; refused if sudo asks for a password.")
        if c3.button("Look again", key="gg_rescan", help="Re-read the GoldenGate processes and parameter files on the server."):
            for k_ in [k_ for k_ in ss if isinstance(k_, tuple) and k_[:1] in (("gg_found",), ("gg_cfg",), ("gg_extra_homes",))]:
                ss.pop(k_, None)
            ss.pop("gg_flow", None)
            st.rerun()
        new_home = c2.text_input("Add a GoldenGate home or deployment (when nothing is running from it)", key="gg_home_add",
                                 placeholder="/u01/app/ogg  or  /u02/deployments/east")
        if new_home.strip() and new_home.strip() not in homes:
            try:
                kind = so.gg_home_kind(runner, new_home.strip())
                if kind:
                    ss[("gg_extra_homes", host.host)] = {**ss.get(("gg_extra_homes", host.host), {}), new_home.strip(): kind}
                    st.rerun()
                else:
                    st.warning(f"{new_home.strip()}: no dirprm (classic) or etc/conf/ogg (Microservices deployment) found there.")
            except (oracledb.Error, ValueError) as err:
                error_box(err, "Cannot read that home")
        if procs:
            grid(procs)
        else:
            st.caption("No GoldenGate process (mgr, extract, replicat, ServiceManager, adminsrvr ...) runs on this server. "
                       "GoldenGate may run on another server (a hub): see the sessions below, GG_SERVER = where it runs.")
        if homes:
            st.caption("Homes: " + "; ".join(f"{h} ({k_})" for h, k_ in homes.items()))
        if cfg_error:
            error_box(cfg_error, f"Cannot read the parameter files as {gg_user}")
        st.markdown("**Groups, from the parameter files** (passwords never shown)")
        if cfg:
            grid([{**c, "RUNNING": "yes" if c["GROUP"] in running else "NO"} for c in cfg])
            st.caption("ROLE: Extract (capture) reads the redo of DB_LOGIN; a Pump or an Extract with REMOTE_HOST sends the trail to the GoldenGate "
                       "server of the target; Replicat applies into DB_LOGIN. SOURCE_PDB = SOURCECATALOG. A Replicat's parameter file does not "
                       "name its source: use Find source and target servers below.")
        elif not cfg_error:
            st.caption(f"No Extract or Replicat parameter file found (or not readable by {gg_user}).")

        if homes:
            st.markdown("**Source and target servers** (where the trails come from and go to)")
            if st.button("Find source and target servers", key="gg_flow_run",
                         help="Reads the live TCP connections of the GoldenGate processes (ss / netstat) and the header of the newest file of "
                              "every trail, as the GoldenGate owner. Read-only."):
                ports = [c["REMOTE_HOST"].rsplit(":", 1)[1] for c in cfg if ":" in c["REMOTE_HOST"]]
                try:
                    with st.spinner("Reading connections and trail headers ..."):
                        _, out = runner(so.gg_flow_script(homes, ports), 90)
                        conns, trails = so.parse_gg_flow(out)
                        names = so.resolve_hosts(runner, [c["PEER_IP"] for c in conns] + [t["WRITTEN_BY_HOST"] for t in trails if t["WRITTEN_BY_HOST"]])
                    for c in conns:
                        c["PEER_HOST"] = (names.get(c["PEER_IP"], ("", []))[1] or [""])[0]
                    for t in trails:
                        t["WRITTEN_BY_IP"] = names.get(t["WRITTEN_BY_HOST"], ("", []))[0]
                    ss["gg_flow"] = (time.strftime("%H:%M:%S"), host.host, gg_user, conns, trails)
                except (oracledb.Error, ValueError) as err:
                    error_box(err, f"Cannot read the connections as {gg_user}")
            flow = ss.get("gg_flow")
            if flow and flow[1] == host.host:
                _, _, who, conns, trails = flow
                ins = [c for c in conns if c["DIRECTION"].startswith("IN")]
                outs = [c for c in conns if c["DIRECTION"].startswith("OUT")]
                src = list(dict.fromkeys([c["PEER_HOST"] or c["PEER_IP"] for c in ins] + [t["WRITTEN_BY_HOST"] for t in trails
                                                                                         if t["WRITTEN_BY_HOST"] and t["WRITTEN_BY_HOST"].split(".")[0]
                                                                                         != host.host.split(".")[0]]))
                tgt = list(dict.fromkeys([c["PEER_HOST"] or c["PEER_IP"] for c in outs] + [c["REMOTE_HOST"].rsplit(":", 1)[0] for c in cfg if c["REMOTE_HOST"]]))
                k = st.columns(2)
                k[0].metric("Source GoldenGate server(s)", ", ".join(src) or "none found", "sends trails here", delta_color="off")
                k[1].metric("Target GoldenGate server(s)", ", ".join(tgt) or "none found", "receives trails from here", delta_color="off")
                st.caption(f"Read at {flow[0]} as {who}. Log in to a source server in DBOps (SSH mode, a second browser tab) to check its Extracts; "
                           "the source database is the one the Extract's DB_LOGIN points to (GoldenGate tab there).")
                st.markdown("**Live connections**")
                grid(conns, "no established connection of a GoldenGate process (nothing is being sent or received right now, "
                            f"or the processes belong to another user than {who})")
                st.markdown("**Trails on this server** (newest file of each; the header's URI names the server and home of the Extract that wrote it)")
                grid([{k_: v for k_, v in t.items() if k_ != "HEADER_WORDS"} for t in trails], "no trail files")
                with st.expander("Readable words of each trail header"):
                    grid([{"TRAIL_FILE": t["TRAIL_FILE"], "HEADER_WORDS": t["HEADER_WORDS"]} for t in trails], "no trail files")
                st.caption("IN = a source Pump / Distribution path connected to this server's collector (server -p port, recvsrvr) or Manager. "
                           "OUT = an Extract / Pump here connected to a target. A trail written here by a local Extract names this server.")

        if homes:
            try:
                catalog = so.goldengate_commands(homes, conn["home"])
            except ValueError as err:
                st.warning(str(err))
                catalog = []
            if catalog:
                st.markdown(f"**Checks** (run as {gg_user})")
                defaults = [c[1] for c in catalog if c[1].startswith(("GGSCI: every process", "GGSCI: lag", "Error log"))]
                checks_panel(host, catalog, ss, "ggc", defaults, ("GGSCI", "Files"), "type to search, e.g. lag, trail, report, credential",
                             mask=True, timeout=120, runner=runner, clean=drop_ogg_01525)
                st.caption("GGSCI runs only on a classic home. GGSCI appends a line about each command to ggserr.log (its normal audit trail): "
                           "it does not change any process. Microservices deployments have no GGSCI: their logs, reports, trails and parameter "
                           "files are read directly.")

    # ---- database side
    st.markdown("#### Connected GoldenGate processes (database sessions)")
    grid(data["sessions"], "no GoldenGate session in this database")
    st.caption("GG_SERVER = the machine the Extract / Replicat runs on (the GoldenGate server, which can be a separate hub). "
               "PROGRAM tells Extract (source side) from Replicat (target side).")

    st.markdown("#### Source side: Extracts registered in this database")
    if capture or isinstance(data["capture"], str):
        grid(capture if capture else data["capture"], "no Extract registered")
        st.markdown("**Capture right now** (gv$goldengate_capture: latency = how far capture is behind the redo)")
        grid(drop_empty_columns(data["capture_live"]) if isinstance(data["capture_live"], list) else data["capture_live"], "no capture process running")
        st.caption("Integrated Extract = OGG$CAP_<group>. oldest_log_needed = archived logs from that time on are still needed by Extract "
                   "(required_checkpoint_scn).")
    else:
        st.caption("No integrated Extract is registered (classic Extract does not register unless REGISTER EXTRACT ... LOGRETENTION was used).")

    st.markdown("#### Target side: integrated Replicats in this database")
    if apply_ or isinstance(data["apply"], str):
        grid(apply_ if apply_ else data["apply"], "no integrated Replicat")
        c1, c2 = st.columns(2)
        with c1:
            st.markdown("**Apply coordinator** (latency = how far apply is behind the source commit)")
            grid(drop_empty_columns(data["coord"]) if isinstance(data["coord"], list) else data["coord"], "no apply running")
        with c2:
            st.markdown("**Apply reader**")
            grid(drop_empty_columns(data["reader"]) if isinstance(data["reader"], list) else data["reader"], "no apply reader running")
        st.markdown("**Inbound servers** (SOURCE_DATABASE = where the changes come from)")
        grid(drop_empty_columns(data["inbound"]) if isinstance(data["inbound"], list) else data["inbound"], "no inbound server")
        st.markdown("**Apply error queue**")
        grid(data["apply_err"], "no apply error")
    else:
        st.caption("No integrated Replicat in this database. A classic or coordinated Replicat shows only through its checkpoint table and sessions.")

    st.markdown("#### Checkpoint and heartbeat tables")
    if objects:
        names = {int(c["CON_ID"]): c["NAME"] for c in rows_of(root.get("containers"))}
        grid([{"CONTAINER": names.get(int(o["CON_ID"] or 0), o["CON_ID"]), **{k_: v for k_, v in o.items() if k_ != "CON_ID"}} for o in objects])
        if st.button("Read them (Replicat checkpoints, heartbeat lag)", key="gg_read_objects"):
            read = []
            for o in objects[:12]:
                if o["KIND"] == "Heartbeat table" and any(x["KIND"] == "Heartbeat lag view" and x["OWNER"] == o["OWNER"]
                                                          and x["CON_ID"] == o["CON_ID"] for x in objects):
                    continue                          # the GG_LAG view of the same schema says it better
                if not (re.match(r"^[A-Z0-9_$#]{1,128}$", o["OWNER"]) and re.match(r"^[A-Z0-9_$#]{1,128}$", o["OBJECT_NAME"])):
                    continue
                con = names.get(int(o["CON_ID"] or 0), "")
                service = None if con in ("", "CDB$ROOT") else con.lower()
                try:
                    with pi_connect(conn, service, call_timeout=60000, action="GOLDENGATE") as c:
                        rows = safe_query(c.cursor(), f'SELECT * FROM "{o["OWNER"]}"."{o["OBJECT_NAME"]}" WHERE ROWNUM <= 200')
                except (oracledb.Error, ValueError) as err:
                    rows = f"not available: {err}"
                read.append((f"{con or 'database'} {o['OWNER']}.{o['OBJECT_NAME']} ({o['KIND']})", rows))
            ss["gg_objects_read"] = (time.strftime("%H:%M:%S"), read)
        got = ss.get("gg_objects_read")
        if got:
            st.caption(f"Read at {got[0]}.")
            for title, rows in got[1]:
                st.markdown(f"**{title}**")
                grid(drop_empty_columns(rows) if isinstance(rows, list) else rows, "empty")
        st.caption("Checkpoint table: one row per Replicat (GROUP_NAME), LAST_UPDATE_TS = when it last committed. GG_LAG (heartbeat, "
                   "ADD HEARTBEATTABLE): REMOTE_DATABASE and INCOMING_PATH show where the data comes from and the end-to-end lag, from either side.")
    else:
        st.caption(data["objects"] if isinstance(data["objects"], str) else "No Replicat checkpoint table and no heartbeat table in this database.")

    with st.expander("Supplemental logging per schema (ADD TRANDATA / ADD SCHEMATRANDATA)"):
        grid(data["trandata"], "no table-level supplemental log groups outside Oracle schemas")
        st.markdown("**Schemas prepared for capture** (ADD SCHEMATRANDATA)")
        grid(drop_empty_columns(data["schemas"]) if isinstance(data["schemas"], list) else data["schemas"], "none")
    with st.expander("GoldenGate administrators (dbms_goldengate_auth grants)"):
        grid(drop_empty_columns(data["admins"]) if isinstance(data["admins"], list) else data["admins"], "none")


def tab_storage(conn, root, ss):
    top = st.columns([6, 1])
    top[0].markdown("### Storage: tablespaces, datafiles, temp")
    if top[1].button("Refresh", key="st_refresh"):
        for k in [k for k in ss.get("ov_cache", {}) if k[0] == "storage"]:
            ss["ov_cache"].pop(k, None)
    label, con = container_picker(root, "st_con")
    if con is None:
        st.warning("No container is visible.")
        return
    queries = {"ts": dq.TABLESPACES_SQL, "temp": dq.TEMP_SQL, "files": dq.DATAFILES_SQL, "tempfiles": dq.TEMPFILES_SQL}
    try:
        with st.spinner("Reading the storage ..."):
            data = cached_query(ss, ("storage", con), 120, conn, None, "STORAGE", lambda cur: {**{k: safe_query(cur, q, {"con": con}) for k, q in queries.items()}, "asm": safe_query(cur, dq.ASM_SQL)})
    except (oracledb.Error, ValueError) as err:
        error_box(err, "Cannot read the storage")
        return
    ts = data["ts"]
    if isinstance(ts, list) and ts:
        size = sum(dq.num(t["SIZE_MB"], 0) for t in ts)
        used = sum(dq.num(t["USED_MB"], 0) for t in ts)
        mx = sum(dq.num(t["MAX_MB"], 0) for t in ts)
        k = st.columns(4)
        k[0].metric("Allocated (datafiles)", f"{size / 1024:,.1f} GB")
        k[1].metric("Used", f"{used / 1024:,.1f} GB", f"{100 * used / size:.0f}% of allocated" if size else None, delta_color="off")
        k[2].metric("Can grow to (autoextend)", f"{mx / 1024:,.1f} GB")
        k[3].metric("Tablespaces", len(ts))
        full = [t for t in ts if dq.num(t["USED_PCT_OF_MAX"], 0) >= 85 and t["CONTENTS"] == "PERMANENT"]
        if full:
            st.warning("Above 85% of their maximum size: " + ", ".join(f"{t['CONTAINER']}.{t['TABLESPACE_NAME']} {t['USED_PCT_OF_MAX']}%" for t in full))
    st.markdown("**Tablespaces** (used and free inside the files; max = what autoextend allows; still_available = free now + room to grow)")
    grid([{k_: v for k_, v in t.items() if k_ != "CON_ID"} for t in ts] if isinstance(ts, list) else ts, "no tablespaces",
         progress={"USED_PCT_OF_MAX": "Used % of max"})
    st.caption("UNDO tablespaces look full by design: unexpired undo is kept for undo_retention and counts as used. "
               "A tablespace with autoextend can still be stopped by a full file system or disk group: check the location below and ASM in Instances.")
    st.markdown("**Temporary tablespaces** (used_now = sorts and hash joins spilling right now)")
    grid(data["temp"], "no temporary tablespaces", progress={"USED_PCT_OF_MAX": "Used % of max"})

    st.markdown("**Datafiles**")
    files = data["files"]
    if isinstance(files, list) and files:
        names = sorted({f"{f['CONTAINER']}.{f['TABLESPACE_NAME']}" for f in files})
        pick = st.multiselect("Only these tablespaces", names, key="st_ts_filter")
        shown = [f for f in files if not pick or f"{f['CONTAINER']}.{f['TABLESPACE_NAME']}" in pick]
        grid(shown, progress={"USED_PCT": "Used %"}, height=min(600, 38 + 35 * len(shown)))
        temps = data["tempfiles"] if isinstance(data["tempfiles"], list) else []
        loc = {}
        for f in files + temps:
            key = f["LOCATION"] or "(unknown)"
            slot = loc.setdefault(key, {"LOCATION": key, "FILES": 0, "SIZE_MB": 0.0, "CAN_GROW_TO_MB": 0.0})
            slot["FILES"] += 1
            slot["SIZE_MB"] += dq.num(f["SIZE_MB"], 0)
            slot["CAN_GROW_TO_MB"] += max(dq.num(f.get("MAX_MB"), 0) or 0, dq.num(f["SIZE_MB"], 0))
        disk_space(conn, ss, data.get("asm"), sorted(loc.values(), key=lambda r: -r["SIZE_MB"]))
    else:
        grid(files, "no datafiles")
    with st.expander("Temp files"):
        grid(data["tempfiles"], "no temp files")
    if con != -1:
        if st.toggle(f"Largest segments in {label}", key="st_segs"):
            try:
                with pi_connect(conn, call_timeout=120000, action="STORAGE") as c:
                    grid(oc.run_query(c.cursor(), dq.TOP_SEGMENTS_SQL, {"con": con}), "no segments")
            except oracledb.Error as err:
                error_box(err, "Cannot read the segments")
    else:
        st.caption("Choose one container to list its largest segments.")


def tab_users(conn, root, ss):
    top = st.columns([6, 1])
    top[0].markdown("### Users and privileges")
    if top[1].button("Refresh", key="us_refresh"):
        for k in [k for k in ss.get("ov_cache", {}) if k[0] == "users"]:
            ss["ov_cache"].pop(k, None)
    c1, c2, c3 = st.columns([2, 2, 3])
    with c1:
        label, con = container_picker(root, "us_con")
    with_oracle = c2.checkbox("Include Oracle-maintained users", value=False, key="us_oracle")
    find = c3.text_input("Find a user", key="us_find").strip().upper()
    if con is None:
        st.warning("No container is visible.")
        return
    try:
        users = cached_query(ss, ("users", con, with_oracle), 120, conn, None, "USERS",
                             lambda cur: oc.run_query(cur, dq.USERS_SQL, {"con": con, "with_oracle": 1 if with_oracle else 0}))
    except (oracledb.Error, ValueError) as err:
        error_box(err, "Cannot read the users")
        return
    shown = [u for u in users if find in u["USERNAME"]] if find else users
    k = st.columns(5)
    k[0].metric("Users", len(users))
    k[1].metric("Open", sum(1 for u in users if u["ACCOUNT_STATUS"] == "OPEN"))
    k[2].metric("Locked or expired", sum(1 for u in users if "LOCKED" in u["ACCOUNT_STATUS"] or "EXPIRED" in u["ACCOUNT_STATUS"]))
    k[3].metric("With the DBA role", sum(1 for u in users if u["HAS_DBA"] == "YES"))
    k[4].metric("With ANY privileges", sum(1 for u in users if dq.num(u["ANY_PRIVS"], 0) > 0))
    grid([{k_: v for k_, v in u.items() if k_ not in ("CON_ID", "ORACLE_MAINTAINED")} for u in shown], "No user matches.", height=420)
    st.caption("roles = roles granted directly; sys_privs / any_privs / object_privs = counts of direct grants (privileges inherited through roles are in the user's detail).")

    if shown:
        keys = {f"{u['CONTAINER']} / {u['USERNAME']}": u for u in shown}
        pick = st.selectbox("Details of one user", list(keys), key="us_pick")
        u = keys[pick]
        binds = {"con": int(u["CON_ID"]), "u": u["USERNAME"]}
        try:
            with pi_connect(conn, call_timeout=120000, action="USERS") as c:
                cur = c.cursor()
                detail = {"roles": safe_query(cur, dq.USER_ROLES_SQL, binds), "sys": safe_query(cur, dq.USER_SYS_PRIVS_SQL, binds),
                          "obj": safe_query(cur, dq.USER_OBJ_PRIVS_SQL, binds), "quota": safe_query(cur, dq.USER_QUOTAS_SQL, binds),
                          "objects": safe_query(cur, dq.USER_OBJECTS_SQL, binds), "sessions": safe_query(cur, dq.USER_SESSIONS_SQL, binds),
                          "profile": safe_query(cur, dq.USER_PROFILE_SQL, {"con": int(u["CON_ID"]), "p": u["PROFILE"]})}
        except (oracledb.Error, ValueError) as err:
            error_box(err, "Cannot read the user's details")
            return
        st.markdown(f"#### {u['USERNAME']} in {u['CONTAINER']}: {u['ACCOUNT_STATUS']}")
        st.caption(f"profile {u['PROFILE']} · default tablespace {u['DEFAULT_TABLESPACE']} · temp {u['TEMPORARY_TABLESPACE']} · created {u['CREATED']} · "
                   f"last login {u['LAST_LOGIN'] or 'never / not recorded'} · authentication {u['AUTH']}"
                   + (f" · locked {u['LOCK_DATE']}" if u["LOCK_DATE"] else "") + (f" · password expires {u['EXPIRY_DATE']}" if u["EXPIRY_DATE"] else ""))
        view = st.radio("Show", ["Roles", "System privileges (direct and through roles)", "Object privileges", "Quotas", "Objects owned", "Sessions now",
                                 "Password profile"], horizontal=True, key="us_view")
        if view == "Roles":
            grid(detail["roles"], "No roles granted.")
        elif view.startswith("System"):
            grid(detail["sys"], "No system privileges.", height=420)
            st.caption("granted_through shows the path: 'role A > B' means the user has role A, which holds role B, which holds the privilege.")
        elif view == "Object privileges":
            grid(detail["obj"], "No object privileges granted directly (they may come through roles).", height=420)
        elif view == "Quotas":
            grid(detail["quota"], "No tablespace quotas (the user cannot create segments unless it has UNLIMITED TABLESPACE).")
        elif view == "Objects owned":
            grid(detail["objects"], "Owns no objects.")
        elif view == "Sessions now":
            grid(detail["sessions"], "No session connected.")
        else:
            grid(detail["profile"], "No password limits.")

    with st.expander("Who holds powerful privileges (application users only) and the password file"):
        try:
            with pi_connect(conn, call_timeout=120000, action="USERS") as c:
                cur = c.cursor()
                grid(safe_query(cur, dq.POWER_USERS_SQL, {"con": con}), "No application user holds ANY privileges, the DBA role or full import/export.")
                st.markdown("**Password file** (who can log in AS SYSDBA / SYSOPER / SYSBACKUP / SYSDG / SYSKM over the network)")
                grid(safe_query(cur, dq.PWFILE_SQL), "No password file users.")
        except (oracledb.Error, ValueError) as err:
            error_box(err, "Cannot read the privilege report")


def tab_objects(conn, root, ss):
    st.markdown("### Tables, indexes and optimizer statistics")
    containers = root["containers"] if isinstance(root["containers"], list) else []
    names = [c["NAME"] for c in containers if c["NAME"] not in ("PDB$SEED",) and c["OPEN_MODE"].startswith("READ")
             and (c["NAME"] != "CDB$ROOT" or len(containers) == 1)]
    if not names:
        st.warning("No open database to read.")
        return
    db = st.selectbox("Database", names, key="ob_db")
    try:
        stats = cached_query(ss, ("objects", db), 120, conn, service_for(conn, db), "OBJECTS",
                             lambda cur: {"schemas": safe_query(cur, dq.SCHEMA_STATS_SQL), "job": safe_query(cur, dq.STATS_JOB_SQL),
                                          "task": safe_query(cur, dq.AUTOTASK_SQL)})
    except (oracledb.Error, ValueError) as err:
        error_box(err, f"Cannot read {db}")
        return
    task = {t["CLIENT_NAME"]: t["STATUS"] for t in stats["task"]} if isinstance(stats["task"], list) else {}
    auto = task.get("auto optimizer stats collection", "unknown")
    job = stats["job"] if isinstance(stats["job"], list) else []
    k = st.columns(4)
    k[0].metric("Automatic statistics job", auto)
    k[1].metric("Last automatic gather", job[0]["STARTED"] if job else "none in 8 days", job[0]["STATUS"] if job else None, delta_color="off")
    sch = stats["schemas"] if isinstance(stats["schemas"], list) else []
    k[2].metric("Tables with stale statistics", sum(int(dq.num(s_["STALE"], 0)) for s_ in sch))
    k[3].metric("Tables never analysed", sum(int(dq.num(s_["NEVER_ANALYZED"], 0)) for s_ in sch))
    if auto not in ("ENABLED", "unknown"):
        st.warning("The automatic optimizer statistics job is " + auto + ": statistics will go stale unless another job gathers them.")
    st.markdown("**Statistics per schema** (application schemas)")
    grid(stats["schemas"], "No application schemas.")
    with st.expander("Tables with stale, missing or locked statistics"):
        owners = ["(all schemas)"] + [s_["OWNER"] for s_ in sch]
        owner = st.selectbox("Schema", owners, key="ob_stats_owner")
        try:
            with pi_connect(conn, service_for(conn, db), call_timeout=120000, action="OBJECTS") as c:
                grid(oc.run_query(c.cursor(), dq.STATS_PROBLEMS_SQL, {"owner": None if owner == "(all schemas)" else owner}),
                     "No table with stale, missing or locked statistics.", height=420)
        except (oracledb.Error, ValueError) as err:
            error_box(err, "Cannot read the statistics")
        st.caption("stale = more than 10% of the rows changed since the last gather (counters flushed about every 15 minutes). locked = the nightly job skips it. "
                   "The fix is shown, not run: EXEC DBMS_STATS.GATHER_TABLE_STATS('OWNER', 'TABLE');")
        if job:
            st.markdown("**Automatic gathers in the last 8 days**")
            grid(job)
    st.divider()
    render_objects(conn, db)


# ------------------------------------------------------------------------- main window
# ------------------------------------------------------------------------- SSH login (sudo su - oracle)
def forget_database(ss):
    """Drop everything read from the open database (caches included) so the next database starts clean."""
    if "token" in ss:
        oc.revoke_connection(ss["token"])
    for key in [k for k in list(ss.keys()) if k in ("conn", "root", "token", "result", "ov_cache", "detail") or str(k).endswith("_cache")]:
        ss.pop(key, None)


def ssh_logout(ss):
    forget_database(ss)
    host = ss.pop("ssh_host", None)
    if host:
        host.close()
    ss.pop("ssh_dbs", None)


def open_ssh_database(ss, host, sid, home):
    forget_database(ss)
    conn = {"mode": "ssh", "ssh": host, "host": host.host, "port": "ssh", "service": sid, "sid": sid, "home": home,
            "user": host.user, "password": None, "timeout": host.timeout, "sysdba": True}
    try:
        with st.spinner(f"Starting sqlplus / as sysdba for {sid} on {host.host} ..."):
            ss["root"] = discover_root(conn)
        conn["is_cdb"] = ss["root"]["is_cdb"]
        ss["conn"] = conn
        ss["token"] = oc.register_connection(conn)
    except (oracledb.Error, ValueError) as err:
        ss.pop("root", None)
        error_box(err, f"Cannot open {sid} on {host.host}")


def ssh_login(ss):
    """Log in to the server with your own account (directly or through a jump host), sudo su - oracle, then pick a database on it."""
    host = ss.get("ssh_host")
    if host is None:
        last = ss.get("ssh_last", {})
        with st.form("ssh_connect"):
            c1, c2, c3 = st.columns([3, 2, 2])
            server = c1.text_input("Database server", last.get("server", ""),
                                   help="Exactly as you type it after ssh in Terminal: your ~/.ssh/config (ProxyJump, ProxyCommand, ControlMaster) applies.")
            user = c2.text_input("SSH user (blank = from ~/.ssh/config)", last.get("user", os.environ.get("ORA_SSH_USER", "")))
            password = c3.text_input("Password", type="password",
                                     help="Typed when ssh asks (jump server and server). Kept only in this page's memory. Not needed while an ssh "
                                          "ControlMaster connection to the server is open.")
            c4, c5, c6 = st.columns([3, 2, 2])
            jump = c4.text_input("Jump server (blank = as in ~/.ssh/config)", last.get("jump", ""), help="Only to override the config: user@host, like ssh -J.")
            os_user = c5.text_input("sudo su - to", last.get("os_user", "oracle"))
            timeout = c6.number_input("Timeout (s)", 5, 120, int(last.get("timeout", 20)))
            go = st.form_submit_button("Log in", type="primary")
        st.caption("Same as you do by hand: your own ssh command to the server (your ~/.ssh/config decides the route), sudo su - oracle (it must not "
                   "ask for a password), then sqlplus / as sysdba for the database you pick. No database password is needed. Read-only: only queries are sent.")
        if not go:
            return
        ss["ssh_last"] = {"server": server.strip(), "user": user.strip(), "jump": jump.strip(), "os_user": os_user.strip(), "timeout": timeout}
        try:
            with st.spinner(f"Logging in to {server.strip()}{' through ' + jump.strip() if jump.strip() else ''} and running sudo su - {os_user.strip()} ..."):
                host = so.SshHost(server.strip(), user.strip(), password, jump.strip() or None, os_user.strip() or "oracle", float(timeout))
                try:
                    ss["ssh_dbs"] = host.databases()
                except Exception:
                    host.close()
                    raise
            ss["ssh_host"] = host
        except (oracledb.Error, ValueError) as err:
            error_box(err, f"Cannot log in to {server.strip()}")
            return

    top = st.columns([6, 1, 1])
    top[0].info(f"Logged in with: {host.route}, then sudo su - {host.os_user}.")
    if top[1].button("Rescan", help="Read the running instances and /etc/oratab again"):
        try:
            ss["ssh_dbs"] = host.databases()
        except (oracledb.Error, ValueError) as err:
            error_box(err, "Cannot list the databases")
    if top[2].button("Log out"):
        ssh_logout(ss)
        st.rerun()
    for note in host.notes:
        st.caption(note)
    dbs = ss.get("ssh_dbs") or []
    if not dbs:
        st.warning("No running instance (ora_pmon_*) and no /etc/oratab entry found on this server.")
        return
    labels = [f"{d['sid']}  ({'running' if d['running'] else 'not running'})  {d['home'] or '?'}" for d in dbs]
    c1, c2, c3 = st.columns([4, 4, 1])
    pick = c1.selectbox("Database on this server", range(len(dbs)), format_func=lambda i: labels[i], key="ssh_pick")
    db = dbs[pick]
    home = c2.text_input("ORACLE_HOME", db["home"], key=f"ssh_home_{db['sid']}", help=db["note"])
    c3.write("")
    if c3.button("Open", type="primary"):
        if not db["running"]:
            st.warning(f"No instance {db['sid']} runs on this server: there is nothing to query.")
        elif not home.strip():
            st.warning("Type the ORACLE_HOME of this database (the home could not be found from the process or /etc/oratab).")
        else:
            open_ssh_database(ss, host, db["sid"], home.strip())


def main():
    params = st.query_params
    if "token" in params and "service" in params:
        render_detail_window(params["token"], params["service"])
        return

    st.set_page_config(page_title="DBOps", layout="wide")
    st.title("DBOps")
    st.caption("Read-only troubleshooting console. Runs on this Mac. SSH mode logs in to the server as you do by hand (ssh, sudo su - oracle, "
               "sqlplus / as sysdba); listener mode uses a database account.")
    oc.load_env()
    ss = st.session_state

    how = st.radio("Connect", ["SSH to the server (sudo su - oracle, / as sysdba)", "Listener (database user and password)"],
                   key="conn_mode", horizontal=True)
    if how.startswith("SSH"):
        ssh_login(ss)
    else:
        with st.form("connect"):
            prev = ss.get("conn", {}) if ss.get("conn", {}).get("mode") != "ssh" else {}
            c1, c2, c3 = st.columns([3, 1, 3])
            host = c1.text_input("Server name or IP (localhost for an SSH tunnel)", prev.get("host", "localhost"))
            port = c2.text_input("Port", prev.get("port", "1521"))
            service = c3.text_input("Service name (CDB root, or the database for a non-CDB)", prev.get("service", ""))
            c4, c5, c6, c7 = st.columns([2, 2, 1, 1])
            user = c4.text_input("User", prev.get("user", "system"))
            password = c5.text_input("Password", type="password")
            sysdba = c6.checkbox("Connect as SYSDBA", value=prev.get("sysdba", False), help="Needed for SYS. Uses the password file on the server.")
            timeout = c7.number_input("Timeout (s)", 1, 60, int(prev.get("timeout", 10)))
            submitted = st.form_submit_button("Connect", type="primary")
        with st.expander("How to reach a server behind a jump host (SSH tunnel)"):
            st.markdown("In a terminal on this Mac, open a tunnel and leave it running (you type the SSH password there, once per hop):")
            st.code("./tunnel.sh <db-node-host>                      # straight to the database server\n"
                    "./tunnel.sh <db-node-host> --jump <jump-host>   # through the jump server", language="bash")
            st.markdown("Then connect here to **localhost**, port **15210** (or the port the script prints). On RAC tunnel to one **node** host name, not the SCAN "
                        "name: a SCAN listener redirects the client to a node VIP that the tunnel does not cover. Find the service name on the server with "
                        "`lsnrctl status` or `srvctl config database -d <name>`.")

        if submitted:
            if "token" in ss:
                oc.revoke_connection(ss["token"])
            for key in ("root", "token", "result", "ov_cache"):
                ss.pop(key, None)
            if user.strip().upper() == "SYS" and not sysdba:
                st.info("SYS can only log in AS SYSDBA: ticking it for you.")
                sysdba = True
            conn = {"host": host.strip(), "port": port.strip(), "service": service.strip(), "user": user.strip(),
                    "password": password, "timeout": timeout, "sysdba": sysdba}
            try:
                with st.spinner(f"Connecting to {conn['host']}:{conn['port']}/{conn['service']} ..."):
                    ss["root"] = discover_root(conn)
                conn["is_cdb"] = ss["root"]["is_cdb"]
                ss["conn"] = conn
                ss["token"] = oc.register_connection(conn)
            except (oracledb.Error, ValueError) as err:
                ss.pop("conn", None)
                error_box(err, f"Cannot connect to {conn['host']}:{conn['port']}/{conn['service']} as {conn['user']}")


    if "root" not in ss or "conn" not in ss:
        return
    conn, root = ss["conn"], ss["root"]
    top = st.columns([6, 1])
    who = conn["user"] + (" AS SYSDBA" if conn.get("sysdba") else "")
    kind = "CDB" if root["is_cdb"] else "non-CDB"
    if conn.get("mode") == "ssh":
        top[0].success(f"{conn['sid']} on {conn['host']}: sqlplus / as sysdba as {conn['ssh'].os_user} ({kind}, container {root['con_name']}, "
                       f"version {root['server']}). Read-only.")
    else:
        top[0].success(f"Connected to {conn['host']}:{conn['port']}/{conn['service']} as {who} ({kind}, container {root['con_name']}, "
                       f"server {root['server']}). Read-only.")
    if top[1].button("Close database" if conn.get("mode") == "ssh" else "Disconnect"):
        forget_database(ss)
        st.rerun()
    if root["is_cdb"] and root["con_name"] != "CDB$ROOT":
        st.warning("This service is a PDB, not the CDB root, so only this container is visible. Use the root service name to see every PDB.")

    # A chosen-section selector instead of st.tabs: st.tabs forgets the open tab whenever the page structure above it changes
    # (the first rerun after connecting), which threw the user back to Overview. Only the chosen section runs, so the others cost nothing.
    sections = {"Overview": lambda: tab_overview(conn, root, ss),
                "Instances (RAC)": lambda: tab_instances(conn, root, ss),
                "Data Guard": lambda: tab_dataguard(conn, root, ss),
                "GoldenGate": lambda: tab_goldengate(conn, root, ss),
                "Sessions & SQL (live)": lambda: tab_pi(conn, root, ss),
                "Storage": lambda: tab_storage(conn, root, ss),
                "Users & privileges": lambda: tab_users(conn, root, ss),
                "Tables & indexes": lambda: tab_objects(conn, root, ss),
                "History (AWR)": lambda: tab_history(conn, root, ss)}
    if ADMIN_MODE and conn.get("mode") != "ssh":
        sections.update({"Create / drop PDB": lambda: tab_pdb_admin(conn, root, ss),
                         "User self-service": lambda: tab_selfservice(conn, root, ss),
                         "Tablespace self-service": lambda: tab_tablespaces(conn, root, ss)})
    if ss.get("main_section") not in sections:
        ss["main_section"] = "Overview"
    st.radio("Section", list(sections), key="main_section", horizontal=True, label_visibility="collapsed")
    st.divider()
    sections[ss["main_section"]]()


main()
