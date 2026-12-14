"""Health checks for the Overview page: a quick, read-only look at one database before troubleshooting.

Each check returns a status OK / WARN / CRIT / INFO / UNKNOWN, a value (the number you would read), a note (what it means) and an action (what to do next).
UNKNOWN means the account cannot read the view; the rest of the page still works. Thresholds are deliberately simple and written next to each check.
Everything is a SELECT on dictionary or dynamic views; the session is tagged module DBOPS, action HEALTH. The checks that touch ASH use the time-zone-safe window.
"""
import oracledb

import ora_common as oc

OK, WARN, CRIT, INFO, UNKNOWN = "OK", "WARN", "CRIT", "INFO", "UNKNOWN"
RANK = {CRIT: 4, WARN: 3, UNKNOWN: 2, INFO: 1, OK: 0}
ALERT_GRANT = "GRANT SELECT ON sys.v_$diag_alert_ext TO c##pymon CONTAINER = ALL;   -- once, as SYS; use your monitoring account name"


def worst(statuses):
    statuses = list(statuses)
    return max(statuses, key=lambda s: RANK[s]) if statuses else UNKNOWN


def _q(cur, sql, binds=None):
    """(rows, None) or (None, 'ORA-...') when the view or privilege is missing."""
    try:
        return oc.run_query(cur, sql, binds), None
    except oracledb.Error as err:
        return None, str(err).strip().splitlines()[0]


def _chk(group, name, status, value, note="", action=""):
    return {"group": group, "name": name, "status": status, "value": value, "note": note, "action": action}


def _unknown(group, name, err, action=""):
    return _chk(group, name, UNKNOWN, "not readable", err[:140], action)


def _f(v, default=0.0):
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


# ------------------------------------------------------------------------------ the fleet table (one row per database, read from the CDB root)
FLEET_SQL = {
    "containers": "SELECT c.con_id, c.name, c.open_mode, c.restricted, ROUND(c.total_size / 1048576) size_mb FROM v$containers c ORDER BY c.con_id",
    "sessions": "SELECT con_id, COUNT(*) n, SUM(CASE WHEN status = 'ACTIVE' THEN 1 ELSE 0 END) active, SUM(CASE WHEN blocking_session IS NOT NULL THEN 1 ELSE 0 END) blocked "
                "FROM gv$session WHERE type = 'USER' GROUP BY con_id",
    "aas": "SELECT con_id, ROUND(COUNT(*) / 300, 2) aas FROM gv$active_session_history WHERE session_type = 'FOREGROUND' "
           "AND sample_time > CAST(SYSTIMESTAMP AS TIMESTAMP) - INTERVAL '300' SECOND AND NVL(wait_class, 'CPU') <> 'Idle' GROUP BY con_id",
    "space": "SELECT con_id, ROUND(MAX(used_percent), 1) worst_pct FROM cdb_tablespace_usage_metrics GROUP BY con_id",
    "cpus": "SELECT SUM(value) cpus, COUNT(*) nodes, MIN(value) min_cpus, MAX(value) max_cpus FROM gv$osstat WHERE stat_name = 'NUM_CPUS'",
    "limits": "SELECT resource_name, current_utilization cu, TRIM(limit_value) lim FROM v$resource_limit WHERE resource_name IN ('sessions', 'processes')",
    "pdbs": "SELECT con_id, max_size, total_size FROM v$pdbs",
}


def cpu_text(row):
    """'96 CPUs' on one server, '192 CPUs (2 nodes x 96)' on RAC. NUM_CPUS counts logical CPUs (threads), as lscpu's CPU(s) does."""
    total, nodes = _f(row.get("CPUS")), int(_f(row.get("NODES")) or 1)
    if nodes <= 1:
        return f"{total:g} CPUs"
    lo, hi = _f(row.get("MIN_CPUS")), _f(row.get("MAX_CPUS"))
    each = f"{lo:g}" if lo == hi else f"{lo:g}-{hi:g}"
    return f"{total:g} CPUs ({nodes} nodes x {each})"


def fleet(cur):
    data = {k: _q(cur, sql) for k, sql in FLEET_SQL.items()}
    containers = data["containers"][0] or []
    by = lambda key, col="CON_ID": {r[col]: r for r in (data[key][0] or [])}
    sess, aas, space, pdbs = by("sessions"), by("aas"), by("space"), by("pdbs")
    cpu_row = (data["cpus"][0] or [{}])[0]
    cpus = _f(cpu_row.get("CPUS"))
    rows = []
    for c in containers:
        if c["NAME"] == "PDB$SEED":
            continue
        cid = c["CON_ID"]
        s, a, sp = sess.get(cid, {}), aas.get(cid, {}), space.get(cid, {})
        statuses, why = [], []
        mode = c["OPEN_MODE"]
        if mode.startswith("READ") and c["RESTRICTED"] != "YES":
            statuses.append(OK)
        else:
            statuses.append(CRIT if mode == "MOUNTED" else WARN)
            why.append(mode + (" restricted" if c["RESTRICTED"] == "YES" else ""))
        blocked = int(_f(s.get("BLOCKED")))
        if blocked:
            statuses.append(CRIT if blocked >= 5 else WARN)
            why.append(f"{blocked} blocked")
        load = _f(a.get("AAS"))
        if cpus and load >= cpus:
            statuses.append(CRIT)
            why.append("CPU saturated")
        elif cpus and load >= 0.75 * cpus:
            statuses.append(WARN)
            why.append("high load")
        pct = _f(sp.get("WORST_PCT"), None) if sp else None
        if pct is not None:
            if pct >= 95:
                statuses.append(CRIT)
                why.append(f"tablespace {pct}%")
            elif pct >= 85:
                statuses.append(WARN)
                why.append(f"tablespace {pct}%")
        rows.append({"con_id": cid, "name": c["NAME"], "status": worst(statuses), "why": ", ".join(why) or "no issue seen", "open_mode": mode, "size_mb": c["SIZE_MB"],
                     "sessions": int(_f(s.get("N"))), "active": int(_f(s.get("ACTIVE"))), "blocked": blocked, "aas": load, "worst_tablespace_pct": pct})
    limits = {r["RESOURCE_NAME"]: r for r in (data["limits"][0] or [])}
    return {"rows": rows, "cpus": cpus, "cpu_text": cpu_text(cpu_row), "limits": limits}


# ------------------------------------------------------------------------------ the detailed checks for one database (run in its own service)
def database_checks(cur, is_root, limits=None):
    out = []
    inst, e = _q(cur, "SELECT status, logins, TO_CHAR(startup_time, 'YYYY-MM-DD HH24:MI') su, ROUND(SYSDATE - startup_time, 1) days FROM v$instance")
    # CPUs of EVERY instance: the load below is counted from gv$ (all RAC instances), so the CPUs must be too
    cpus_row, _ = _q(cur, "SELECT SUM(value) cpus, COUNT(*) nodes, MIN(value) min_cpus, MAX(value) max_cpus FROM gv$osstat WHERE stat_name = 'NUM_CPUS'")
    cpus = _f((cpus_row or [{}])[0].get("CPUS"))
    cpus_said = cpu_text((cpus_row or [{}])[0])

    # availability
    if inst:
        i = inst[0]
        mode_row, _ = _q(cur, "SELECT open_mode, restricted FROM v$containers WHERE con_id = SYS_CONTEXT('USERENV', 'CON_ID')")
        mode = (mode_row or [{}])[0]
        st_ = OK
        notes = []
        if i["STATUS"] != "OPEN":
            st_ = CRIT
            notes.append("instance " + i["STATUS"])
        if mode and not str(mode.get("OPEN_MODE", "")).startswith("READ"):
            st_ = worst([st_, CRIT if mode.get("OPEN_MODE") == "MOUNTED" else WARN])
            notes.append(mode.get("OPEN_MODE", ""))
        if mode and mode.get("RESTRICTED") == "YES":
            st_ = worst([st_, WARN])
            notes.append("restricted session mode")
        days = _f(i["DAYS"])
        if days < 0.05:
            st_ = worst([st_, WARN])
            notes.append("restarted a few minutes ago")
        out.append(_chk("Availability", "Instance and open mode", st_, f"{i['STATUS']}, up {days:g} days" + (f" ({mode.get('OPEN_MODE')})" if mode else ""),
                        "; ".join(notes) or f"started {i['SU']}", "A restart empties the caches: expect slow first runs and re-chosen plans." if days < 1 else ""))
    else:
        out.append(_unknown("Availability", "Instance and open mode", e or ""))

    # sessions and processes (limits are instance-wide)
    lim, e = _q(cur, "SELECT resource_name, current_utilization cu, TRIM(limit_value) lim FROM v$resource_limit WHERE resource_name IN ('sessions', 'processes')")
    if not lim and limits:                    # a PDB service returns no rows here: use the instance figures read from the root
        lim = list(limits.values())
    if lim:
        parts, st_ = [], OK
        for r in lim:
            if r["LIM"].upper() == "UNLIMITED":
                continue
            pct = _f(r["CU"]) / max(_f(r["LIM"]), 1) * 100
            parts.append(f"{r['RESOURCE_NAME']} {r['CU']} of {r['LIM']} ({pct:.0f}%)")
            st_ = worst([st_, CRIT if pct >= 95 else WARN if pct >= 80 else OK])
        out.append(_chk("Capacity", "Sessions and processes", st_, "; ".join(parts), "Limits are for the whole instance (all PDBs share them).",
                        "Find who holds the sessions (connection pools, leaks) before raising the limit." if st_ != OK else ""))
    else:
        out.append(_unknown("Capacity", "Sessions and processes", e or ""))

    # load now
    aas, e = _q(cur, "SELECT ROUND(COUNT(*) / 300, 2) aas FROM gv$active_session_history WHERE session_type = 'FOREGROUND' "
                     "AND sample_time > CAST(SYSTIMESTAMP AS TIMESTAMP) - INTERVAL '300' SECOND AND NVL(wait_class, 'CPU') <> 'Idle'")
    if aas is not None:
        v = _f(aas[0]["AAS"])
        st_ = CRIT if cpus and v >= cpus else WARN if cpus and v >= 0.75 * cpus else OK
        out.append(_chk("Capacity", "Database load (last 5 minutes)", st_, f"{v:g} average active sessions on {cpus_said}",
                        "Sessions busy at the same time, from ASH. More than the number of CPUs means work is queuing.",
                        "Open PI to see the top SQL and waits." if st_ != OK else ""))
    else:
        out.append(_unknown("Capacity", "Database load (last 5 minutes)", e or ""))

    # blocking now and idle transactions
    blk, e = _q(cur, "SELECT COUNT(*) n, NVL(MAX(seconds_in_wait), 0) mx FROM gv$session WHERE blocking_session IS NOT NULL AND type = 'USER'")
    if blk is not None:
        n, mx = int(_f(blk[0]["N"])), int(_f(blk[0]["MX"]))
        st_ = OK if n == 0 else CRIT if n >= 5 or mx >= 300 else WARN
        out.append(_chk("Sessions", "Blocked sessions", st_, f"{n} blocked" + (f", longest wait {mx} s" if n else ""), "Sessions waiting for another session's lock.",
                        "PI > Blocking shows the root of the chain and the command to end it." if n else ""))
    else:
        out.append(_unknown("Sessions", "Blocked sessions", e or ""))
    idle, e = _q(cur, "SELECT COUNT(*) n, NVL(MAX(ROUND((SYSDATE - t.start_date) * 1440)), 0) mx_min FROM gv$transaction t JOIN gv$session s ON s.taddr = t.addr AND s.inst_id = t.inst_id "
                      "WHERE s.status = 'INACTIVE' AND (SYSDATE - t.start_date) * 1440 > 10")
    if idle is not None:
        n, mx = int(_f(idle[0]["N"])), int(_f(idle[0]["MX_MIN"]))
        out.append(_chk("Sessions", "Idle open transactions (over 10 minutes)", OK if n == 0 else WARN, f"{n}" + (f", oldest open {mx:,} minutes" if n else ""),
                        "Sessions that changed data and neither committed nor rolled back: they hold undo and locks.",
                        "PI > Open transactions lists them; ask the owners before ending any." if n else ""))
    else:
        out.append(_unknown("Sessions", "Idle open transactions (over 10 minutes)", e or ""))

    # storage
    ts, e = _q(cur, "SELECT tablespace_name, ROUND(used_percent, 1) pct FROM dba_tablespace_usage_metrics ORDER BY used_percent DESC FETCH FIRST 3 ROWS ONLY")
    if ts:
        top = ts[0]
        pct = _f(top["PCT"])
        out.append(_chk("Storage", "Tablespace usage", CRIT if pct >= 95 else WARN if pct >= 85 else OK, f"{top['TABLESPACE_NAME']} {pct:g}% of its maximum size",
                        "Used space as a percentage of the maximum the tablespace can grow to (autoextend counted). Next: " + ", ".join(f"{r['TABLESPACE_NAME']} {r['PCT']}%" for r in ts[1:]),
                        "Add a datafile or raise MAXSIZE, or purge data; Tablespace self-service has the actions." if pct >= 85 else ""))
    else:
        out.append(_unknown("Storage", "Tablespace usage", e or ""))
    pdb, _ = _q(cur, "SELECT max_size, total_size FROM v$pdbs WHERE con_id = SYS_CONTEXT('USERENV', 'CON_ID')")
    if pdb and _f(pdb[0]["MAX_SIZE"]) > 0:
        pct = _f(pdb[0]["TOTAL_SIZE"]) / _f(pdb[0]["MAX_SIZE"]) * 100
        out.append(_chk("Storage", "PDB storage limit", CRIT if pct >= 95 else WARN if pct >= 85 else OK, f"{pct:.0f}% of {_f(pdb[0]['MAX_SIZE']) / 1048576:,.0f} MB",
                        "Total size against the PDB's STORAGE MAXSIZE.", "Raise the PDB limit or free space." if pct >= 85 else ""))
    undo, e = _q(cur, "SELECT NVL(SUM(ssolderrcnt), 0) e1555, NVL(SUM(nospaceerrcnt), 0) nospace FROM v$undostat WHERE begin_time > SYSDATE - 1")
    if undo is not None:
        e1555, nospace = int(_f(undo[0]["E1555"])), int(_f(undo[0]["NOSPACE"]))
        out.append(_chk("Storage", "Undo (last 24 hours)", CRIT if nospace else WARN if e1555 else OK, f"ORA-01555: {e1555}, out of undo space: {nospace}",
                        "ORA-01555 = a query needed older undo than is kept; out of undo space = a transaction could not get undo.",
                        "Raise undo_retention / undo size, or shorten the long query or transaction." if e1555 or nospace else ""))
    df, e = _q(cur, "SELECT (SELECT COUNT(*) FROM dba_data_files WHERE online_status NOT IN ('ONLINE', 'SYSTEM')) off, (SELECT COUNT(*) FROM v$recover_file) rec FROM dual")
    if df is not None:
        off, rec = int(_f(df[0]["OFF"])), int(_f(df[0]["REC"]))
        out.append(_chk("Storage", "Datafiles", CRIT if off or rec else OK, f"{off} offline, {rec} need recovery", "Every datafile should be online and need no recovery.",
                        "Check the file with RMAN / the alert log before anything else." if off or rec else ""))

    # objects and statistics (application schemas only)
    inv, e = _q(cur, "SELECT (SELECT COUNT(*) FROM dba_objects o JOIN dba_users u ON u.username = o.owner AND u.oracle_maintained = 'N' WHERE o.status = 'INVALID') inv, "
                     "(SELECT COUNT(*) FROM dba_indexes i JOIN dba_users u ON u.username = i.owner AND u.oracle_maintained = 'N' WHERE i.status = 'UNUSABLE') unusable FROM dual")
    if inv is not None:
        a, b = int(_f(inv[0]["INV"])), int(_f(inv[0]["UNUSABLE"]))
        out.append(_chk("Objects", "Invalid objects and unusable indexes", WARN if a or b else OK, f"{a} invalid objects, {b} unusable indexes", "Application schemas only.",
                        "Recompile (UTL_RECOMP) / rebuild the unusable indexes." if a or b else ""))
    st_rows, e = _q(cur, "SELECT (SELECT COUNT(*) FROM dba_tab_statistics s JOIN dba_users u ON u.username = s.owner AND u.oracle_maintained = 'N' WHERE s.stale_stats = 'YES' AND s.object_type = 'TABLE') stale, "
                         "(SELECT COUNT(*) FROM dba_tables t JOIN dba_users u ON u.username = t.owner AND u.oracle_maintained = 'N' WHERE t.last_analyzed IS NULL AND t.temporary = 'N') nostats, "
                         "(SELECT MAX(status) FROM dba_autotask_client WHERE client_name = 'auto optimizer stats collection') task FROM dual")
    if st_rows is not None:
        r = st_rows[0]
        stale, nostats = int(_f(r["STALE"])), int(_f(r["NOSTATS"]))
        bad = stale or nostats or r["TASK"] not in ("", "ENABLED")          # run_query returns NULL as ''; '' = no row (not readable)
        names = ""
        if stale:
            lst, _ = _q(cur, "SELECT ts.owner || '.' || ts.table_name tn FROM dba_tab_statistics ts JOIN dba_users u ON u.username = ts.owner AND u.oracle_maintained = 'N' "
                             "WHERE ts.stale_stats = 'YES' AND ts.object_type = 'TABLE' FETCH FIRST 5 ROWS ONLY")
            names = " Stale: " + ", ".join(x["TN"] for x in (lst or [])) + (" ..." if stale > 5 else "") + "."
        out.append(_chk("Objects", "Optimizer statistics", WARN if bad else OK, f"{stale} stale tables, {nostats} without statistics; automatic gathering {r['TASK'] or 'unknown'}",
                        "Stale statistics are a common reason a plan changes. The 'changed since analysed' figure is flushed about every 15 minutes." + names,
                        "Gather statistics on those tables; the table list below marks them in the STALE column." if bad else ""))
    acc, e = _q(cur, "SELECT COUNT(*) n FROM dba_users WHERE oracle_maintained = 'N' AND (account_status LIKE 'EXPIRED%' OR account_status LIKE 'LOCKED%' OR (expiry_date IS NOT NULL AND expiry_date < SYSDATE + 7))")
    if acc is not None:
        n = int(_f(acc[0]["N"]))
        out.append(_chk("Security", "Application accounts", WARN if n else OK, f"{n} locked, expired or expiring within 7 days", "An expired or locked application account stops the application at login.",
                        "All users section lists them." if n else ""))

    # AWR
    awr, e = _q(cur, "SELECT a.age_min, a.n, w.mins, w.days FROM "
                     "(SELECT ROUND((SYSDATE - CAST(MAX(end_interval_time) AS DATE)) * 1440) age_min, COUNT(*) n FROM dba_hist_snapshot WHERE dbid = TO_NUMBER(SYS_CONTEXT('USERENV', 'CON_DBID'))) a "
                     "LEFT JOIN (SELECT EXTRACT(HOUR FROM snap_interval) * 60 + EXTRACT(MINUTE FROM snap_interval) mins, EXTRACT(DAY FROM retention) days FROM dba_hist_wr_control "
                     "WHERE dbid = TO_NUMBER(SYS_CONTEXT('USERENV', 'CON_DBID'))) w ON 1 = 1")
    if awr is not None:
        r = awr[0]
        n, age, mins = int(_f(r["N"])), _f(r["AGE_MIN"]), _f(r["MINS"], 60)
        if n == 0:
            out.append(_chk("History", "AWR snapshots", WARN, "none", "History analysis needs snapshots.", "For a PDB: ALTER SYSTEM SET awr_pdb_autoflush_enabled = TRUE, then wait for a snapshot."))
        else:
            late = age > 2 * mins + 5
            out.append(_chk("History", "AWR snapshots", WARN if late else OK, f"newest {age:.0f} minutes old; every {mins:.0f} min; kept {r['DAYS']} days; {n} stored",
                            "History comparisons are possible between snapshots." if not late else "Snapshots are overdue (the database was down, paused or MMON is stuck).",
                            "Check MMON and the alert log." if late else ""))
    else:
        out.append(_unknown("History", "AWR snapshots", e or ""))

    # alert log
    al, e = _q(cur, "SELECT COUNT(*) n, SUM(CASE WHEN message_text LIKE '%ORA-00600%' OR message_text LIKE '%ORA-07445%' OR message_text LIKE '%ORA-04031%' OR message_text LIKE '%ORA-01578%' THEN 1 ELSE 0 END) serious, "
                    "SUM(CASE WHEN message_text LIKE '%ORA-00060%' THEN 1 ELSE 0 END) deadlocks FROM v$diag_alert_ext "
                    "WHERE CAST(originating_timestamp AS TIMESTAMP) > CAST(SYSTIMESTAMP AS TIMESTAMP) - INTERVAL '1' DAY AND message_text LIKE '%ORA-%'")
    if al is not None:
        n, serious, dl = int(_f(al[0]["N"])), int(_f(al[0]["SERIOUS"])), int(_f(al[0]["DEADLOCKS"]))
        out.append(_chk("Errors", "Alert log (last 24 hours)", CRIT if serious else WARN if n else OK, f"{n} ORA- messages, {serious} serious (600 / 7445 / 4031 / 1578), {dl} deadlocks",
                        "Counted from the alert log (v$diag_alert_ext).", "Open the trace named in the alert log; for 600/7445 open a Support request." if serious else ("Read the messages in the alert log." if n else "")))
    else:
        out.append(_unknown("Errors", "Alert log (last 24 hours)", e or "", ALERT_GRANT if e and "00942" in e else ""))

    if is_root:
        db, _ = _q(cur, "SELECT log_mode, database_role FROM v$database")
        mode = (db or [{}])[0].get("LOG_MODE", "?")
        role = (db or [{}])[0].get("DATABASE_ROLE", "?")
        bk, e = _q(cur, "SELECT TO_CHAR(MAX(CASE WHEN status LIKE 'COMPLETED%' AND (input_type LIKE 'DB%' OR input_type LIKE 'DATAFILE%') THEN end_time END), 'YYYY-MM-DD HH24:MI') last_db, "
                        "ROUND(SYSDATE - MAX(CASE WHEN status LIKE 'COMPLETED%' AND (input_type LIKE 'DB%' OR input_type LIKE 'DATAFILE%') THEN end_time END), 1) db_age, "
                        "ROUND(24 * (SYSDATE - MAX(CASE WHEN status LIKE 'COMPLETED%' AND input_type = 'ARCHIVELOG' THEN end_time END)), 1) arch_age_h, "
                        "SUM(CASE WHEN status LIKE 'FAILED%' AND start_time > SYSDATE - 7 THEN 1 ELSE 0 END) failed FROM v$rman_backup_job_details")
        if bk is not None:
            r = bk[0]
            db_age, arch_h, failed = _f(r["DB_AGE"], None), _f(r["ARCH_AGE_H"], None), int(_f(r["FAILED"]))
            issues = []
            if mode != "ARCHIVELOG":
                issues.append("NOARCHIVELOG")
            if db_age is None or db_age > 7:
                issues.append("no database backup in 7 days")
            if mode == "ARCHIVELOG" and (arch_h is None or arch_h > 24):
                issues.append("no archivelog backup in 24 hours")
            if failed:
                issues.append(f"{failed} failed job(s) in 7 days")
            value = (f"{mode}; last database backup " + (f"{r['LAST_DB']} ({db_age:g} days ago)" if db_age is not None else "none recorded")
                     + (f"; last archivelog backup {arch_h:g} h ago" if arch_h is not None else "") + (f"; {failed} failed in 7 days" if failed else ""))
            out.append(_chk("Recovery", "Backup and recovery", WARN if issues else OK, value,
                            "Only database (full / incremental) backups count as a database backup; archivelog backups are listed separately. "
                            "RMAN history comes from the control file." + (" This is a standby: the backups may run on the primary." if role != "PRIMARY" else ""),
                            "Confirm the backup arrangement (RMAN, catalog, storage snapshots, the other Data Guard site): " + ", ".join(issues) + "." if issues else ""))
        fra, _ = _q(cur, "SELECT ROUND(100 * (space_used - space_reclaimable) / NULLIF(space_limit, 0), 1) pct, ROUND(space_limit / 1048576) lim FROM v$recovery_file_dest")
        if fra and _f(fra[0]["LIM"]) > 0:
            pct = _f(fra[0]["PCT"])
            out.append(_chk("Recovery", "Fast recovery area", CRIT if pct >= 95 else WARN if pct >= 85 else OK, f"{pct:g}% full (reclaimable files not counted) of {_f(fra[0]['LIM']):,.0f} MB",
                            "When the FRA fills up the archiver stops and the database hangs (ORA-19809 / ORA-00257).",
                            "Back up and delete archived logs, or raise db_recovery_file_dest_size." if pct >= 85 else ""))
        asm, _ = _q(cur, "SELECT name, ROUND(100 * free_mb / NULLIF(total_mb, 0), 1) pct_free FROM v$asm_diskgroup WHERE total_mb > 0")
        if asm:
            low = min(asm, key=lambda g: _f(g["PCT_FREE"], 100))
            pf = _f(low["PCT_FREE"], 100)
            out.append(_chk("Storage", "ASM disk groups", CRIT if pf < 5 else WARN if pf < 15 else OK, f"lowest free: {low['NAME']} {pf:g}%",
                            "A datafile can only autoextend while its disk group has free space.", "Add disks or free space in that disk group." if pf < 15 else ""))
        if role and role not in ("PRIMARY", "?"):
            dg, _ = _q(cur, "SELECT name, value FROM v$dataguard_stats WHERE name IN ('transport lag', 'apply lag')")
            if dg is not None:
                import re as _re
                def secs(v):
                    m = _re.match(r"\+?(\d+) (\d+):(\d+):(\d+)", (v or "").strip())
                    return None if not m else ((int(m.group(1)) * 24 + int(m.group(2))) * 60 + int(m.group(3))) * 60 + int(m.group(4))
                lags = {r_["NAME"]: r_["VALUE"] for r_ in dg}
                worst_s = max([x for x in (secs(v) for v in lags.values()) if x is not None] or [0])
                unknown = not lags or any(not v for v in lags.values())
                out.append(_chk("Recovery", "Data Guard lag (this standby)", CRIT if worst_s > 1800 else WARN if worst_s > 300 or unknown else OK,
                                f"transport {lags.get('transport lag') or 'unknown'}, apply {lags.get('apply lag') or 'unknown'}",
                                "How far this standby is behind the primary.", "Check the archive destination on the primary and the apply process (MRP) here." if worst_s > 300 or unknown else ""))
        elif role == "PRIMARY":
            dest, _ = _q(cur, "SELECT dest_id, status, error, gap_status FROM v$archive_dest_status WHERE status NOT IN ('INACTIVE', 'VALID') "
                              "OR TRIM(error) IS NOT NULL OR gap_status LIKE '%GAP%' AND gap_status <> 'NO GAP'")
            if dest is not None:
                out.append(_chk("Recovery", "Archive destinations", CRIT if dest else OK, "all valid" if not dest else
                                "; ".join(f"dest {d['DEST_ID']} {d['STATUS']} {d['GAP_STATUS']} {d['ERROR']}".strip() for d in dest),
                                "A failing standby destination means the standby falls behind; a failing local one stops the database.",
                                "Instances section > Data Guard shows the details." if dest else ""))
        pga, _ = _q(cur, "SELECT (SELECT value FROM v$pgastat WHERE name = 'total PGA allocated') alloc, (SELECT TO_NUMBER(value) FROM v$parameter WHERE name = 'pga_aggregate_limit') lim FROM dual")
        if pga and _f(pga[0]["LIM"]) > 0:
            pct = _f(pga[0]["ALLOC"]) / _f(pga[0]["LIM"]) * 100
            out.append(_chk("Capacity", "PGA memory", CRIT if pct >= 95 else WARN if pct >= 85 else OK, f"{_f(pga[0]['ALLOC']) / 1048576:,.0f} MB of the {_f(pga[0]['LIM']) / 1048576:,.0f} MB limit ({pct:.0f}%)",
                            "Process memory against pga_aggregate_limit; above the limit Oracle ends sessions.", "Find the sessions with large PGA (v$process)." if pct >= 85 else ""))
    return out
