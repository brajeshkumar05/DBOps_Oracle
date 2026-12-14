"""Read-only DBA views for the explorer: RAC instances, database role and recovery, storage, users and privileges.

Every statement is a SELECT on dictionary or dynamic views, run from the CDB root (or a non-CDB) by SYS AS SYSDBA, SYSTEM or a monitoring account
with SELECT_CATALOG_ROLE and CONTAINER_DATA=ALL. Bind :con = a CON_ID, or -1 for every container (a non-CDB has CON_ID 0).
Sources: DB_Health_Check.sql, Oracle_Wait_Event_Playbook.sql sections 2.4, 8.5 to 8.8.
"""

# ------------------------------------------------------------------------------------------------ instances (one row per RAC node)
INSTANCES_SQL = """
WITH m AS (
  SELECT inst_id,
         MAX(CASE WHEN metric_name = 'Host CPU Utilization (%)' THEN value END) host_cpu_pct,
         MAX(CASE WHEN metric_name = 'Average Active Sessions' THEN value END) aas,
         MAX(CASE WHEN metric_name = 'Executions Per Sec' THEN value END) execs_per_s,
         MAX(CASE WHEN metric_name = 'User Transaction Per Sec' THEN value END) txn_per_s,
         MAX(CASE WHEN metric_name = 'Hard Parse Count Per Sec' THEN value END) hard_parses_per_s,
         MAX(CASE WHEN metric_name = 'Logons Per Sec' THEN value END) logons_per_s,
         MAX(CASE WHEN metric_name = 'Physical Read Total IO Requests Per Sec' THEN value END) read_iops,
         MAX(CASE WHEN metric_name = 'Average Synchronous Single-Block Read Latency' THEN value END) read_ms,
         MAX(CASE WHEN metric_name = 'Redo Generated Per Sec' THEN value END) redo_bytes_per_s,
         MAX(CASE WHEN metric_name = 'Global Cache Average CR Get Time' THEN value END) gc_cr_cs,
         MAX(CASE WHEN metric_name = 'Global Cache Average Current Get Time' THEN value END) gc_cur_cs,
         MAX(CASE WHEN metric_name = 'Total PGA Allocated' THEN value END) pga_bytes
  FROM   gv$sysmetric WHERE group_id = 2 GROUP BY inst_id),
o AS (
  SELECT inst_id, MAX(CASE WHEN stat_name = 'NUM_CPUS' THEN value END) cpus, MAX(CASE WHEN stat_name = 'LOAD' THEN value END) os_load
  FROM   gv$osstat WHERE stat_name IN ('NUM_CPUS', 'LOAD') GROUP BY inst_id),
s AS (
  SELECT inst_id, SUM(CASE WHEN type = 'USER' THEN 1 ELSE 0 END) user_sessions,
         SUM(CASE WHEN type = 'USER' AND status = 'ACTIVE' THEN 1 ELSE 0 END) active_user,
         SUM(CASE WHEN type = 'USER' AND status = 'ACTIVE' AND state <> 'WAITING' THEN 1 ELSE 0 END) on_cpu_now,
         SUM(CASE WHEN blocking_session IS NOT NULL THEN 1 ELSE 0 END) blocked
  FROM   gv$session GROUP BY inst_id),
r AS (
  SELECT inst_id,
         MAX(CASE WHEN resource_name = 'processes' THEN current_utilization END) processes,
         MAX(CASE WHEN resource_name = 'processes' AND TRIM(limit_value) <> 'UNLIMITED' THEN TO_NUMBER(TRIM(limit_value)) END) processes_limit,
         MAX(CASE WHEN resource_name = 'sessions' THEN current_utilization END) sessions_used,
         MAX(CASE WHEN resource_name = 'sessions' AND TRIM(limit_value) <> 'UNLIMITED' THEN TO_NUMBER(TRIM(limit_value)) END) sessions_limit
  FROM   gv$resource_limit WHERE resource_name IN ('processes', 'sessions') GROUP BY inst_id),
w AS (
  SELECT inst_id, event top_wait_now, n top_wait_sessions FROM (
    SELECT inst_id, event, COUNT(*) n, ROW_NUMBER() OVER (PARTITION BY inst_id ORDER BY COUNT(*) DESC) rn
    FROM   gv$session WHERE type = 'USER' AND status = 'ACTIVE' AND state = 'WAITING' AND wait_class <> 'Idle' GROUP BY inst_id, event)
  WHERE rn = 1)
SELECT i.inst_id, i.instance_name, i.host_name, i.thread# thread, i.status, i.database_status, i.logins, i.archiver,
       TO_CHAR(i.startup_time, 'YYYY-MM-DD HH24:MI') started, ROUND(SYSDATE - i.startup_time, 2) up_days,
       o.cpus, ROUND(o.os_load, 1) os_load, ROUND(m.host_cpu_pct, 1) host_cpu_pct, ROUND(m.aas, 2) aas,
       s.user_sessions, s.active_user, s.on_cpu_now, s.blocked, w.top_wait_now, w.top_wait_sessions,
       r.processes, r.processes_limit, r.sessions_used, r.sessions_limit,
       ROUND(m.execs_per_s) execs_per_s, ROUND(m.txn_per_s, 1) txn_per_s, ROUND(m.hard_parses_per_s, 1) hard_parses_per_s,
       ROUND(m.logons_per_s, 1) logons_per_s, ROUND(m.read_iops) read_iops, ROUND(m.read_ms, 2) read_ms,
       ROUND(m.redo_bytes_per_s / 1048576, 2) redo_mb_per_s, ROUND(m.gc_cr_cs * 10, 2) gc_cr_ms, ROUND(m.gc_cur_cs * 10, 2) gc_current_ms,
       ROUND(m.pga_bytes / 1048576) pga_mb
FROM   gv$instance i LEFT JOIN m ON m.inst_id = i.inst_id LEFT JOIN o ON o.inst_id = i.inst_id LEFT JOIN s ON s.inst_id = i.inst_id
       LEFT JOIN r ON r.inst_id = i.inst_id LEFT JOIN w ON w.inst_id = i.inst_id
ORDER  BY i.inst_id"""

DATABASE_SQL = """
SELECT name, db_unique_name, database_role, open_mode, protection_mode, log_mode, force_logging, flashback_on, switchover_status,
       dataguard_broker, cdb, platform_name, TO_CHAR(created, 'YYYY-MM-DD') created
FROM   v$database"""

DG_STATS_SQL = "SELECT name, value, unit, time_computed FROM v$dataguard_stats ORDER BY name"

ARCHIVE_DEST_SQL = """
SELECT dest_id, dest_name, status, type, database_mode, recovery_mode, gap_status, error
FROM   v$archive_dest_status WHERE status <> 'INACTIVE' ORDER BY dest_id"""

LOG_SWITCHES_SQL = """
SELECT thread# thread, TO_CHAR(first_time, 'YYYY-MM-DD HH24') || ':00' hour, COUNT(*) switches
FROM   v$log_history WHERE first_time > SYSDATE - 1
GROUP  BY thread#, TO_CHAR(first_time, 'YYYY-MM-DD HH24') ORDER BY 2 DESC, 1"""

REDO_LOGS_SQL = """
SELECT l.thread# thread, l.group# grp, ROUND(l.bytes / 1048576) size_mb, l.members, l.status, l.archived, MIN(f.member) first_member
FROM   v$log l JOIN v$logfile f ON f.group# = l.group#
GROUP  BY l.thread#, l.group#, l.bytes, l.members, l.status, l.archived ORDER BY l.thread#, l.group#"""

FRA_SQL = """
SELECT name, ROUND(space_limit / 1048576) limit_mb, ROUND(space_used / 1048576) used_mb, ROUND(space_reclaimable / 1048576) reclaimable_mb,
       ROUND(100 * (space_used - space_reclaimable) / NULLIF(space_limit, 0), 1) pct_full_not_reclaimable, number_of_files
FROM   v$recovery_file_dest"""

FRA_USAGE_SQL = """
SELECT file_type, percent_space_used, percent_space_reclaimable, number_of_files
FROM   v$recovery_area_usage WHERE percent_space_used > 0 ORDER BY percent_space_used DESC"""

ASM_SQL = """
SELECT name, state, type redundancy, ROUND(total_mb / 1024) total_gb, ROUND(free_mb / 1024) free_gb,
       ROUND(100 * free_mb / NULLIF(total_mb, 0), 1) pct_free, ROUND(usable_file_mb / 1024) usable_gb, offline_disks
FROM   v$asm_diskgroup ORDER BY name"""

ASM_BAD_DISKS_SQL = """
SELECT group_number, disk_number, name, mode_status, state, path FROM v$asm_disk
WHERE  mode_status <> 'ONLINE' OR state NOT IN ('NORMAL', 'MEMBER')"""

INTERCONNECT_SQL = "SELECT inst_id, name, ip_address, is_public, source FROM gv$cluster_interconnects ORDER BY inst_id"

BACKUP_SUMMARY_SQL = """
SELECT TO_CHAR(MAX(CASE WHEN status LIKE 'COMPLETED%' AND (input_type LIKE 'DB%' OR input_type LIKE 'DATAFILE%') THEN end_time END), 'YYYY-MM-DD HH24:MI') last_db_backup,
       ROUND(SYSDATE - MAX(CASE WHEN status LIKE 'COMPLETED%' AND (input_type LIKE 'DB%' OR input_type LIKE 'DATAFILE%') THEN end_time END), 1) db_backup_days_ago,
       TO_CHAR(MAX(CASE WHEN status LIKE 'COMPLETED%' AND input_type = 'ARCHIVELOG' THEN end_time END), 'YYYY-MM-DD HH24:MI') last_archivelog_backup,
       ROUND(24 * (SYSDATE - MAX(CASE WHEN status LIKE 'COMPLETED%' AND input_type = 'ARCHIVELOG' THEN end_time END)), 1) archivelog_backup_hours_ago,
       SUM(CASE WHEN status LIKE 'FAILED%' AND start_time > SYSDATE - 7 THEN 1 ELSE 0 END) failed_last_7_days,
       SUM(CASE WHEN status = 'RUNNING' THEN 1 ELSE 0 END) running_now
FROM   v$rman_backup_job_details"""

BACKUP_JOBS_SQL = """
SELECT session_key, input_type, status, TO_CHAR(start_time, 'YYYY-MM-DD HH24:MI') started, TO_CHAR(end_time, 'YYYY-MM-DD HH24:MI') ended,
       time_taken_display duration, input_bytes_display input, output_bytes_display output, output_device_type device
FROM   v$rman_backup_job_details WHERE start_time > SYSDATE - 8 ORDER BY start_time DESC FETCH FIRST 100 ROWS ONLY"""

ALERT_LOG_SQL = """
SELECT TO_CHAR(CAST(originating_timestamp AS TIMESTAMP), 'YYYY-MM-DD HH24:MI:SS') at_time, SUBSTR(message_text, 1, 300) message
FROM   v$diag_alert_ext
WHERE  CAST(originating_timestamp AS TIMESTAMP) > CAST(SYSTIMESTAMP AS TIMESTAMP) - NUMTODSINTERVAL(:hours, 'HOUR')
AND    (message_text LIKE '%ORA-%' OR message_text LIKE '%TNS-%' OR message_text LIKE '%Checkpoint not complete%'
        OR message_text LIKE '%Errors in file%' OR message_text LIKE '%terminating the instance%' OR message_text LIKE '%Reconfiguration%')
ORDER  BY originating_timestamp DESC FETCH FIRST 200 ROWS ONLY"""

# ------------------------------------------------------------------------------------------------ storage
TABLESPACES_SQL = """
WITH f AS (
  SELECT con_id, tablespace_name, COUNT(*) files, SUM(bytes) bytes,
         SUM(CASE WHEN autoextensible = 'YES' THEN GREATEST(maxbytes, bytes) ELSE bytes END) max_bytes, MAX(autoextensible) autoext
  FROM   cdb_data_files WHERE (:con = -1 OR con_id = :con) GROUP BY con_id, tablespace_name),
fr AS (
  SELECT con_id, tablespace_name, SUM(bytes) free_bytes FROM cdb_free_space WHERE (:con = -1 OR con_id = :con) GROUP BY con_id, tablespace_name)
SELECT c.name container, t.con_id, t.tablespace_name, t.contents, t.bigfile, t.status, f.files,
       ROUND(f.bytes / 1048576) size_mb, ROUND((f.bytes - NVL(fr.free_bytes, 0)) / 1048576) used_mb, ROUND(NVL(fr.free_bytes, 0) / 1048576) free_mb,
       ROUND(100 * (f.bytes - NVL(fr.free_bytes, 0)) / NULLIF(f.bytes, 0), 1) used_pct_of_size, f.autoext autoextend, ROUND(f.max_bytes / 1048576) max_mb,
       ROUND((f.max_bytes - f.bytes + NVL(fr.free_bytes, 0)) / 1048576) still_available_mb,
       ROUND(100 * (f.bytes - NVL(fr.free_bytes, 0)) / NULLIF(f.max_bytes, 0), 1) used_pct_of_max
FROM   cdb_tablespaces t JOIN f ON f.con_id = t.con_id AND f.tablespace_name = t.tablespace_name
       LEFT JOIN fr ON fr.con_id = t.con_id AND fr.tablespace_name = t.tablespace_name
       JOIN v$containers c ON c.con_id = t.con_id
ORDER  BY used_pct_of_max DESC NULLS LAST"""

TEMP_SQL = """
WITH f AS (
  SELECT con_id, tablespace_name, COUNT(*) files, SUM(bytes) bytes,
         SUM(CASE WHEN autoextensible = 'YES' THEN GREATEST(maxbytes, bytes) ELSE bytes END) max_bytes
  FROM   cdb_temp_files WHERE (:con = -1 OR con_id = :con) GROUP BY con_id, tablespace_name),
u AS (
  SELECT u.con_id, u.tablespace, SUM(u.blocks * t.block_size) used_bytes
  FROM   gv$tempseg_usage u JOIN cdb_tablespaces t ON t.con_id = u.con_id AND t.tablespace_name = u.tablespace
  GROUP  BY u.con_id, u.tablespace)
SELECT c.name container, f.tablespace_name, f.files, ROUND(f.bytes / 1048576) size_mb, ROUND(NVL(u.used_bytes, 0) / 1048576) used_now_mb,
       ROUND(f.max_bytes / 1048576) max_mb, ROUND(100 * NVL(u.used_bytes, 0) / NULLIF(f.max_bytes, 0), 1) used_pct_of_max
FROM   f LEFT JOIN u ON u.con_id = f.con_id AND u.tablespace = f.tablespace_name JOIN v$containers c ON c.con_id = f.con_id
ORDER  BY f.con_id, f.tablespace_name"""

DATAFILES_SQL = """
WITH fr AS (SELECT con_id, file_id, SUM(bytes) free_bytes FROM cdb_free_space WHERE (:con = -1 OR con_id = :con) GROUP BY con_id, file_id)
SELECT c.name container, d.tablespace_name, d.file_id, d.file_name, SUBSTR(d.file_name, 1, INSTR(d.file_name, '/', -1)) location,
       ROUND(d.bytes / 1048576) size_mb, ROUND((d.bytes - NVL(fr.free_bytes, 0)) / 1048576) used_mb, ROUND(NVL(fr.free_bytes, 0) / 1048576) free_mb,
       ROUND(100 * (d.bytes - NVL(fr.free_bytes, 0)) / NULLIF(d.bytes, 0), 1) used_pct, d.autoextensible autoextend,
       CASE WHEN d.autoextensible = 'YES' THEN ROUND(d.maxbytes / 1048576) END max_mb, d.status, d.online_status
FROM   cdb_data_files d LEFT JOIN fr ON fr.con_id = d.con_id AND fr.file_id = d.file_id JOIN v$containers c ON c.con_id = d.con_id
WHERE  (:con = -1 OR d.con_id = :con)
ORDER  BY d.con_id, d.tablespace_name, d.file_id"""

TEMPFILES_SQL = """
SELECT c.name container, t.tablespace_name, t.file_id, t.file_name, SUBSTR(t.file_name, 1, INSTR(t.file_name, '/', -1)) location,
       ROUND(t.bytes / 1048576) size_mb, t.autoextensible autoextend, CASE WHEN t.autoextensible = 'YES' THEN ROUND(t.maxbytes / 1048576) END max_mb, t.status
FROM   cdb_temp_files t JOIN v$containers c ON c.con_id = t.con_id
WHERE  (:con = -1 OR t.con_id = :con) ORDER BY t.con_id, t.tablespace_name, t.file_id"""

TOP_SEGMENTS_SQL = """
SELECT owner, segment_name, segment_type, tablespace_name, ROUND(SUM(bytes) / 1048576) size_mb, COUNT(*) partitions_or_pieces
FROM   cdb_segments WHERE con_id = :con
GROUP  BY owner, segment_name, segment_type, tablespace_name ORDER BY SUM(bytes) DESC FETCH FIRST 30 ROWS ONLY"""

# ------------------------------------------------------------------------------------------------ users and privileges
USERS_SQL = """
WITH r AS (
  SELECT con_id, grantee, LISTAGG(granted_role, ', ' ON OVERFLOW TRUNCATE) WITHIN GROUP (ORDER BY granted_role) roles,
         MAX(CASE WHEN granted_role = 'DBA' THEN 'YES' END) has_dba
  FROM   cdb_role_privs WHERE (:con = -1 OR con_id = :con) GROUP BY con_id, grantee),
p AS (
  SELECT con_id, grantee, COUNT(*) sys_privs, SUM(CASE WHEN privilege LIKE '% ANY %' THEN 1 ELSE 0 END) any_privs
  FROM   cdb_sys_privs WHERE (:con = -1 OR con_id = :con) GROUP BY con_id, grantee),
t AS (SELECT con_id, grantee, COUNT(*) object_privs FROM cdb_tab_privs WHERE (:con = -1 OR con_id = :con) GROUP BY con_id, grantee)
SELECT c.name container, u.con_id, u.username, u.account_status, u.profile, u.default_tablespace, u.temporary_tablespace,
       TO_CHAR(u.created, 'YYYY-MM-DD') created, TO_CHAR(u.last_login, 'YYYY-MM-DD HH24:MI') last_login,
       TO_CHAR(u.lock_date, 'YYYY-MM-DD') lock_date, TO_CHAR(u.expiry_date, 'YYYY-MM-DD') expiry_date,
       u.authentication_type auth, u.common, u.oracle_maintained, NVL(r.has_dba, 'NO') has_dba, r.roles,
       NVL(p.sys_privs, 0) sys_privs, NVL(p.any_privs, 0) any_privs, NVL(t.object_privs, 0) object_privs
FROM   cdb_users u JOIN v$containers c ON c.con_id = u.con_id
       LEFT JOIN r ON r.con_id = u.con_id AND r.grantee = u.username
       LEFT JOIN p ON p.con_id = u.con_id AND p.grantee = u.username
       LEFT JOIN t ON t.con_id = u.con_id AND t.grantee = u.username
WHERE  (:con = -1 OR u.con_id = :con) AND (:with_oracle = 1 OR u.oracle_maintained = 'N')
ORDER  BY u.con_id, u.username"""

USER_ROLES_SQL = """
SELECT granted_role, admin_option, default_role FROM cdb_role_privs WHERE con_id = :con AND grantee = :u ORDER BY granted_role"""

# direct system privileges and the ones that come through roles (role inside role included), with the path that grants them
USER_SYS_PRIVS_SQL = """
WITH rp AS (SELECT /*+ MATERIALIZE */ grantee, granted_role FROM cdb_role_privs WHERE con_id = :con),
roles AS (
  SELECT granted_role role, LTRIM(SYS_CONNECT_BY_PATH(granted_role, ' > '), ' > ') path FROM rp
  START  WITH grantee = :u CONNECT BY NOCYCLE PRIOR granted_role = grantee)
SELECT privilege, admin_option, 'direct grant' granted_through FROM cdb_sys_privs WHERE con_id = :con AND grantee = :u
UNION ALL
SELECT p.privilege, p.admin_option, 'role ' || r.path FROM roles r JOIN cdb_sys_privs p ON p.con_id = :con AND p.grantee = r.role
ORDER  BY 1, 3"""

USER_OBJ_PRIVS_SQL = """
SELECT owner, table_name object_name, type object_type, privilege, grantable, grantor FROM cdb_tab_privs
WHERE  con_id = :con AND grantee = :u ORDER BY owner, table_name, privilege FETCH FIRST 1000 ROWS ONLY"""

USER_QUOTAS_SQL = """
SELECT tablespace_name, ROUND(bytes / 1048576, 1) used_mb, CASE WHEN max_bytes = -1 THEN 'UNLIMITED' ELSE TO_CHAR(ROUND(max_bytes / 1048576)) END quota_mb
FROM   cdb_ts_quotas WHERE con_id = :con AND username = :u ORDER BY tablespace_name"""

USER_OBJECTS_SQL = """
SELECT object_type, COUNT(*) objects, SUM(CASE WHEN status = 'INVALID' THEN 1 ELSE 0 END) invalid
FROM   cdb_objects WHERE con_id = :con AND owner = :u GROUP BY object_type ORDER BY 2 DESC"""

USER_SESSIONS_SQL = """
SELECT s.inst_id, s.sid, s.serial# serial, s.status, s.osuser, s.machine, s.program, s.module, TO_CHAR(s.logon_time, 'YYYY-MM-DD HH24:MI') logon,
       s.last_call_et secs_in_call_or_idle, s.sql_id
FROM   gv$session s WHERE s.con_id = :con AND s.username = :u ORDER BY s.inst_id, s.sid"""

USER_PROFILE_SQL = """
SELECT resource_name, limit FROM cdb_profiles
WHERE  con_id = :con AND profile = :p AND resource_type = 'PASSWORD' ORDER BY resource_name"""

# who holds powerful privileges: ANY privileges and key system privileges, the DBA / full import roles, and the password file (SYSDBA and friends)
POWER_USERS_SQL = """
SELECT c.name container, p.grantee, 'system privilege' kind, p.privilege what, p.admin_option admin_option
FROM   cdb_sys_privs p JOIN v$containers c ON c.con_id = p.con_id
WHERE  (:con = -1 OR p.con_id = :con)
AND    (p.privilege LIKE '% ANY %' OR p.privilege IN ('ALTER SYSTEM', 'ALTER DATABASE', 'ALTER USER', 'DROP USER', 'CREATE USER', 'BECOME USER',
                                                     'GRANT ANY ROLE', 'GRANT ANY PRIVILEGE', 'EXEMPT ACCESS POLICY', 'SELECT ANY DICTIONARY'))
AND    p.grantee IN (SELECT username FROM cdb_users u WHERE u.con_id = p.con_id AND u.oracle_maintained = 'N')
UNION ALL
SELECT c.name, r.grantee, 'role', r.granted_role, r.admin_option
FROM   cdb_role_privs r JOIN v$containers c ON c.con_id = r.con_id
WHERE  (:con = -1 OR r.con_id = :con) AND r.granted_role IN ('DBA', 'IMP_FULL_DATABASE', 'DATAPUMP_IMP_FULL_DATABASE', 'EXP_FULL_DATABASE')
AND    r.grantee IN (SELECT username FROM cdb_users u WHERE u.con_id = r.con_id AND u.oracle_maintained = 'N')
ORDER  BY 1, 2, 3, 4"""

PWFILE_SQL = """
SELECT username, sysdba, sysoper, sysbackup, sysdg, syskm, account_status FROM v$pwfile_users ORDER BY username"""


# ------------------------------------------------------------------------------------------------ helpers
def num(value, default=None):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def instance_findings(rows):
    """(status, reasons) for each instance row, and one sentence about the cluster as a whole."""
    out = {}
    for r in rows:
        reasons, worst = [], "OK"

        def flag(level, text):
            nonlocal worst
            reasons.append(text)
            order = {"OK": 0, "WARN": 1, "CRIT": 2}
            if order[level] > order[worst]:
                worst = level
        if r["STATUS"] != "OPEN":
            flag("CRIT", f"instance {r['STATUS']}")
        if r["LOGINS"] == "RESTRICTED":
            flag("WARN", "logins restricted")
        if r["ARCHIVER"] == "STOPPED" or r["ARCHIVER"] == "FAILED":
            flag("CRIT", f"archiver {r['ARCHIVER']}")
        up = num(r["UP_DAYS"])
        if up is not None and up < 0.05:
            flag("WARN", "restarted a few minutes ago")
        cpus, aas, host = num(r["CPUS"]), num(r["AAS"]), num(r["HOST_CPU_PCT"])
        if host is not None and host >= 90:
            flag("CRIT", f"host CPU {host:g}%")
        elif host is not None and host >= 75:
            flag("WARN", f"host CPU {host:g}%")
        if cpus and aas is not None and aas >= cpus:
            flag("CRIT", f"{aas:g} active sessions on {cpus:g} CPUs (work is queuing)")
        elif cpus and aas is not None and aas >= 0.75 * cpus:
            flag("WARN", f"{aas:g} active sessions on {cpus:g} CPUs")
        blocked = num(r["BLOCKED"], 0)
        if blocked:
            flag("CRIT" if blocked >= 5 else "WARN", f"{blocked:g} blocked sessions")
        for used, lim, label in (("PROCESSES", "PROCESSES_LIMIT", "processes"), ("SESSIONS_USED", "SESSIONS_LIMIT", "sessions")):
            u, l = num(r[used]), num(r[lim])
            if u is not None and l:
                pct = 100 * u / l
                if pct >= 95:
                    flag("CRIT", f"{label} {pct:.0f}% of the limit")
                elif pct >= 80:
                    flag("WARN", f"{label} {pct:.0f}% of the limit")
        ms = num(r["READ_MS"])
        if ms is not None and ms >= 20:
            flag("WARN", f"single-block reads {ms:g} ms")
        gc = max(num(r["GC_CR_MS"], 0), num(r["GC_CURRENT_MS"], 0))
        if len(rows) > 1 and gc >= 2:
            flag("WARN", f"global cache transfers {gc:g} ms (interconnect or hot blocks)")
        out[r["INST_ID"]] = (worst, reasons)
    verdict = ""
    loads = {r["INST_ID"]: num(r["AAS"], 0) for r in rows}
    if len(rows) > 1 and max(loads.values()) >= 0.5:
        top = max(loads, key=loads.get)
        rest = [v for k, v in loads.items() if k != top]
        mean = sum(rest) / len(rest)
        if loads[top] > 2 * max(mean, 0.1):
            verdict = (f"Instance {top} carries most of the load ({loads[top]:g} active sessions against {mean:.2f} on average elsewhere): "
                       "a local problem. Open Sessions & SQL with the Instance box set to it.")
        else:
            verdict = "The load is spread evenly across the instances: if something is slow, look for a database-wide cause (a shared SQL, a hot object)."
    return out, verdict


def lag_seconds(text):
    """'+00 00:05:12' (v$dataguard_stats) -> seconds, or None."""
    import re
    m = re.match(r"\+?(\d+) (\d+):(\d+):(\d+)", (text or "").strip())
    if not m:
        return None
    d, h, mi, s = (int(x) for x in m.groups())
    return ((d * 24 + h) * 60 + mi) * 60 + s


# ------------------------------------------------------------------------------------------------ optimizer statistics (run inside one database)
SCHEMA_STATS_SQL = """
SELECT ts.owner, COUNT(*) tables_, SUM(CASE WHEN ts.last_analyzed IS NULL THEN 1 ELSE 0 END) never_analyzed,
       SUM(CASE WHEN ts.stale_stats = 'YES' THEN 1 ELSE 0 END) stale, SUM(CASE WHEN ts.stattype_locked IS NOT NULL THEN 1 ELSE 0 END) locked_stats,
       TO_CHAR(MIN(ts.last_analyzed), 'YYYY-MM-DD') oldest_analyzed, TO_CHAR(MAX(ts.last_analyzed), 'YYYY-MM-DD HH24:MI') newest_analyzed
FROM   dba_tab_statistics ts JOIN dba_users u ON u.username = ts.owner AND u.oracle_maintained = 'N'
WHERE  ts.object_type = 'TABLE'
GROUP  BY ts.owner ORDER BY stale DESC, never_analyzed DESC, tables_ DESC"""

STATS_PROBLEMS_SQL = """
SELECT ts.owner, ts.table_name, CASE WHEN ts.last_analyzed IS NULL THEN 'never analysed' WHEN ts.stale_stats = 'YES' THEN 'stale' ELSE 'locked' END problem,
       TO_CHAR(ts.last_analyzed, 'YYYY-MM-DD HH24:MI') last_analyzed, ts.num_rows, ts.stattype_locked,
       ROUND(100 * (m.inserts + m.updates + m.deletes) / NULLIF(ts.num_rows, 0), 1) changed_pct, TO_CHAR(m.timestamp, 'YYYY-MM-DD HH24:MI') changes_counted_at
FROM   dba_tab_statistics ts JOIN dba_users u ON u.username = ts.owner AND u.oracle_maintained = 'N'
       LEFT JOIN dba_tab_modifications m ON m.table_owner = ts.owner AND m.table_name = ts.table_name AND m.partition_name IS NULL
WHERE  ts.object_type = 'TABLE' AND (ts.last_analyzed IS NULL OR ts.stale_stats = 'YES' OR ts.stattype_locked IS NOT NULL)
AND    (:owner IS NULL OR ts.owner = :owner)
ORDER  BY NVL(m.inserts + m.updates + m.deletes, 0) DESC FETCH FIRST 200 ROWS ONLY"""

STATS_JOB_SQL = """
SELECT operation, target, TO_CHAR(start_time, 'YYYY-MM-DD HH24:MI') started, TO_CHAR(end_time, 'YYYY-MM-DD HH24:MI') ended, status
FROM   dba_optstat_operations WHERE start_time > SYSDATE - 8 AND operation LIKE 'gather_database_stats%'
ORDER  BY start_time DESC FETCH FIRST 10 ROWS ONLY"""

AUTOTASK_SQL = "SELECT client_name, status FROM dba_autotask_client ORDER BY client_name"


def typed(rows):
    """Numbers as numbers, so the tables sort by value (run_query returns text)."""
    out = []
    for r in rows or []:
        t = {}
        for k, v in r.items():
            if isinstance(v, str) and v and k not in ("SQL_ID", "PREV_SQL_ID", "FILE_NAME", "LOCATION", "NAME", "USERNAME"):
                try:
                    f = float(v)
                    t[k] = int(f) if f.is_integer() and "." not in v else f
                    continue
                except ValueError:
                    pass
            t[k] = v
        out.append(t)
    return out


# every PDB with its open mode on each instance and its sessions now (the Sessions & SQL overview); empty on a non-CDB
PDBS_SQL = """
SELECT p.con_id, p.name pdb,
       LISTAGG(p.inst_id || ': ' || p.open_mode, ', ') WITHIN GROUP (ORDER BY p.inst_id) open_mode_per_instance,
       MAX(p.restricted) restricted, ROUND(MAX(p.total_size) / 1073741824, 1) size_gb,
       (SELECT COUNT(*) FROM gv$session s WHERE s.con_id = p.con_id AND s.type = 'USER') user_sessions,
       (SELECT COUNT(*) FROM gv$session s WHERE s.con_id = p.con_id AND s.type = 'USER' AND s.status = 'ACTIVE') active,
       (SELECT COUNT(*) FROM gv$session s WHERE s.con_id = p.con_id AND s.blocking_session IS NOT NULL) blocked
FROM   gv$pdbs p
GROUP  BY p.con_id, p.name
ORDER  BY p.con_id"""
