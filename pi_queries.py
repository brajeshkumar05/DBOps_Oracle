"""Performance Insight queries: the diagnostic queries from the lab playbooks, filtered by PDB, read-only.

They run from the CDB root with the monitoring account (C##PYMON: CONTAINER_DATA=ALL), so one connection sees every PDB.
Bind :con is the CON_ID of the chosen PDB (0 = all containers). RAC-ready: gv$ and inst_id everywhere.
Source in the playbooks: Oracle_Wait_Event_Playbook.sql sections 2.1, 2.3, 2.4, 3.1, 3.2, 3.3, 5, 8.1.
"""

# every analysis: key -> dict(title, icon, sql, help, params). params: names of extra binds the UI must fill ('mins', 'sql_id')
# sample_time is plain database time (TIMESTAMP). Compare it with the database's own wall clock WITHOUT a time zone: SYSTIMESTAMP would make Oracle convert
# sample_time with the SESSION time zone, which for a client in another zone (a Mac in Pacific time against a UTC server) lets old samples through.
ASH_TIME = "h.sample_time > CAST(SYSTIMESTAMP AS TIMESTAMP) - NUMTODSINTERVAL(:mins, 'MINUTE')"
# :inst = 0 means every instance of the cluster; otherwise only that INST_ID (the UI's Instance box). Queries that read gv$session / gv$sql are
# filtered by the UI after the query, because they all return an INST_ID column.
ASH_WINDOW = ASH_TIME + " AND (:inst = 0 OR h.inst_id = :inst)"
NOT_ME = "NOT (h.session_id = TO_NUMBER(SYS_CONTEXT('USERENV','SID')) AND h.inst_id = TO_NUMBER(SYS_CONTEXT('USERENV','INSTANCE')))"

SUMMARY = {
    "title": "What are the sessions doing now?",
    "icon": "🧭",
    "section": "playbook 2.1",
    "help": "Most sessions in one row = the family of the problem. 'CPU (not waiting)' / 'ON CPU' rows are sessions using CPU; any other row is a wait. "
            "max_wait_secs tells you how long they have been stuck.",
    "params": [],
    "sql": """
SELECT s.inst_id, c.name pdb,
       CASE WHEN s.state = 'WAITING' THEN s.wait_class ELSE 'CPU (not waiting)' END activity,
       CASE WHEN s.state = 'WAITING' THEN s.event ELSE 'ON CPU' END event,
       COUNT(*) sessions,
       ROUND(MAX(CASE WHEN s.state = 'WAITING' THEN s.wait_time_micro END) / 1e6) max_wait_secs
FROM   gv$session s JOIN v$containers c ON c.con_id = s.con_id
WHERE  s.type = 'USER' AND s.status = 'ACTIVE'
AND    NOT (s.inst_id = TO_NUMBER(SYS_CONTEXT('USERENV','INSTANCE')) AND s.sid = TO_NUMBER(SYS_CONTEXT('USERENV','SID')))
AND    (:con = 0 OR s.con_id = :con)
GROUP  BY s.inst_id, c.name,
          CASE WHEN s.state = 'WAITING' THEN s.wait_class ELSE 'CPU (not waiting)' END,
          CASE WHEN s.state = 'WAITING' THEN s.event ELSE 'ON CPU' END
ORDER  BY sessions DESC""",
}

ACTIVE = {
    "title": "Active sessions: who, what, how long",
    "icon": "👥",
    "section": "playbook 2.3",
    "help": "Longest running calls first. secs_in_call is how long the current call has been running; blocking columns are empty unless a lock is involved. "
            "If the sql_id of the SAME session changes every time you refresh, the session runs a different statement each time: the literal-SQL pattern (see the Literal SQL icon).",
    "params": [],
    "sql": """
SELECT s.inst_id, c.name pdb, s.sid, s.serial# serial, s.username, s.module, s.state, s.wait_class, s.event,
       ROUND(s.wait_time_micro / 1e6) secs_in_this_wait, s.last_call_et secs_in_call, s.sql_id,
       (SELECT SUBSTR(MIN(q.sql_text), 1, 100) FROM gv$sqlstats q WHERE q.sql_id = s.sql_id AND q.con_id = s.con_id) sql_text,
       s.blocking_instance b_inst, s.blocking_session b_sid
FROM   gv$session s JOIN v$containers c ON c.con_id = s.con_id
WHERE  s.type = 'USER' AND s.status = 'ACTIVE'
AND    NOT (s.inst_id = TO_NUMBER(SYS_CONTEXT('USERENV','INSTANCE')) AND s.sid = TO_NUMBER(SYS_CONTEXT('USERENV','SID')))
AND    (:con = 0 OR s.con_id = :con)
ORDER  BY s.last_call_et DESC FETCH FIRST 30 ROWS ONLY""",
}

LOAD = {
    "title": "Load against the CPUs (last 60 seconds)",
    "icon": "📈",
    "section": "playbook 2.4",
    "help": "Average Active Sessions well above the CPU count = the instance is overloaded. Host CPU Utilization shows how busy the machine is.",
    "params": [],
    "sql": """
SELECT inst_id, metric_name, ROUND(value, 2) value, metric_unit FROM gv$sysmetric
WHERE  group_id = 2 AND con_id = 0
AND    metric_name IN ('Average Active Sessions', 'Host CPU Utilization (%)', 'Database Wait Time Ratio',
       'Average Synchronous Single-Block Read Latency', 'Executions Per Sec', 'Hard Parse Count Per Sec', 'Logons Per Sec')
UNION ALL
SELECT inst_id, stat_name, value, 'count / load' FROM gv$osstat WHERE stat_name IN ('NUM_CPUS', 'LOAD')
ORDER  BY 2, 1""",
}

TOP_SQL_CPU = {
    "title": "Top SQL by CPU (real time, from ASH)",
    "icon": "🔥",
    "section": "playbook 3.1",
    "help": "db_secs is about one DB second per sample. on_cpu_secs / db_secs = the share of that SQL's time spent on CPU (cpu_pct). "
            "db_secs divided by the minutes x 60 = the average number of sessions running it. Ignore your own diagnostic sessions. "
            "kind = PL/SQL EXECUTE is the PL/SQL block that wraps the statements: its time is spent in the PL/SQL code itself (loops, calls), not in a SQL statement.",
    "params": ["mins"],
    "sql": f"""
SELECT x.*, (SELECT SUBSTR(MIN(q.sql_text), 1, 90) FROM gv$sqlstats q WHERE q.sql_id = x.sql_id AND q.con_id = x.con_id) sql_text
FROM (
  SELECT h.inst_id, c.name pdb, h.con_id, h.sql_id, h.sql_plan_hash_value phv, COUNT(*) db_secs,
         SUM(CASE WHEN h.session_state = 'ON CPU' THEN 1 ELSE 0 END) on_cpu_secs,
         ROUND(100 * SUM(CASE WHEN h.session_state = 'ON CPU' THEN 1 ELSE 0 END) / COUNT(*)) cpu_pct,
         ROUND(100 * RATIO_TO_REPORT(COUNT(*)) OVER (), 1) pct_of_window, MIN(h.module) module, MIN(h.sql_opname) kind
  FROM   gv$active_session_history h JOIN v$containers c ON c.con_id = h.con_id
  WHERE  {ASH_WINDOW} AND h.sql_id IS NOT NULL AND {NOT_ME} AND (:con = 0 OR h.con_id = :con)
  GROUP  BY h.inst_id, c.name, h.con_id, h.sql_id, h.sql_plan_hash_value
  ORDER  BY on_cpu_secs DESC, db_secs DESC FETCH FIRST 10 ROWS ONLY) x""",
}

TOP_WAITS = {
    "title": "Top wait events in the same window",
    "icon": "⏱️",
    "section": "playbook 3.2",
    "help": "'ON CPU' is not a wait: it means the sessions were running. If ON CPU dominates, the problem is CPU. If one wait event dominates, go to that family.",
    "params": ["mins"],
    "sql": f"""
SELECT h.inst_id, c.name pdb, NVL(h.event, 'ON CPU') event, NVL(h.wait_class, 'CPU') wait_class, COUNT(*) db_secs,
       ROUND(100 * RATIO_TO_REPORT(COUNT(*)) OVER (), 1) pct
FROM   gv$active_session_history h JOIN v$containers c ON c.con_id = h.con_id
WHERE  {ASH_WINDOW} AND {NOT_ME} AND (:con = 0 OR h.con_id = :con)
GROUP  BY h.inst_id, c.name, h.event, h.wait_class
ORDER  BY db_secs DESC FETCH FIRST 12 ROWS ONLY""",
}

COST_PER_EXEC = {
    "title": "Cost per execution of one SQL",
    "icon": "🧮",
    "section": "playbook 3.3",
    "help": "Is it called too often, or slow each time? Tens of thousands of gets_per_exec for a handful of rows = wasted work (full scan, bad plan). "
            "cpu_per_exec_s minus ela_per_exec_s = time spent waiting on something other than CPU. phys_reads_per_exec high = the cache is not helping.",
    "params": ["sql_id"],
    "sql": """
SELECT s.inst_id, c.name pdb, s.sql_id, s.plan_hash_value phv, s.executions execs,
       ROUND(s.elapsed_time / NULLIF(s.executions, 0) / 1e6, 5) ela_per_exec_s,
       ROUND(s.cpu_time / NULLIF(s.executions, 0) / 1e6, 5) cpu_per_exec_s,
       ROUND(s.buffer_gets / NULLIF(s.executions, 0), 1) gets_per_exec,
       ROUND(s.disk_reads / NULLIF(s.executions, 0), 1) phys_reads_per_exec,
       ROUND(100 * s.disk_reads / NULLIF(s.buffer_gets, 0)) pct_from_disk,
       ROUND(s.rows_processed / NULLIF(s.executions, 0), 1) rows_per_exec,
       s.disk_reads total_disk_reads, SUBSTR(s.sql_text, 1, 120) sql_text
FROM   gv$sqlstats s JOIN v$containers c ON c.con_id = s.con_id
WHERE  s.sql_id = :sql_id AND (:con = 0 OR s.con_id = :con) ORDER BY s.inst_id""",
}

LITERALS = {
    "title": "Literal SQL flood (parse storm)",
    "icon": "🌊",
    "section": "playbook 5",
    "help": "Many copies of one statement that differ only in literals burn CPU on hard parses and fill the shared pool. The fix is bind variables. "
            "avg_execs_per_copy near 1 = each copy ran once and was thrown away. sample_text is a copy that really contains literals; module is who parsed them. "
            "A statement that already uses a bind variable has the same signature as the literal ones, so the copies count can include it (see bind_copies).",
    "params": [],
    "sql": """
SELECT a.inst_id, c.name pdb, a.force_matching_signature, COUNT(*) copies,
       ROUND(SUM(a.executions) / COUNT(*), 1) avg_execs_per_copy,
       SUM(CASE WHEN REGEXP_LIKE(a.sql_text, ':[A-Za-z0-9_]+') THEN 1 ELSE 0 END) bind_copies,
       MIN(a.module) module, MIN(a.sql_id) sample_sql_id,
       SUBSTR(NVL(MIN(CASE WHEN NOT REGEXP_LIKE(a.sql_text, ':[A-Za-z0-9_]+') THEN a.sql_text END), MIN(a.sql_text)), 1, 100) sample_text
FROM   gv$sqlarea a JOIN v$containers c ON c.con_id = a.con_id
WHERE  a.force_matching_signature <> 0 AND (:con = 0 OR a.con_id = :con)
GROUP  BY a.inst_id, c.name, a.force_matching_signature HAVING COUNT(*) > 50
ORDER  BY copies DESC FETCH FIRST 10 ROWS ONLY""",
}

IO_LATENCY = {
    "title": "I/O latency of the key events",
    "icon": "💽",
    "section": "playbook 8.1",
    "help": "Healthy: single-block read under about 10 ms on spinning disk, about 1 ms on flash; log file parallel write a few ms. High latency = storage. "
            "High waits with normal latency = too much I/O from bad SQL (look at the top SQL and the plan). The counters are cumulative since instance start, "
            "so the page reads them twice, a few seconds apart, and shows the difference: avg_ms_now is the latency during those seconds, avg_ms_since_start is the lifetime average.",
    "params": [],
    "delta_seconds": 5,
    "sql": """
SELECT inst_id, event, SUM(total_waits) total_waits, SUM(time_waited_micro) waited_micro
FROM   gv$system_event
WHERE  event IN ('db file sequential read', 'db file scattered read', 'direct path read', 'db file parallel read', 'log file sync', 'log file parallel write')
GROUP  BY inst_id, event ORDER BY inst_id, event""",
}

TOP_SQL_IO = {
    "title": "Top SQL waiting on I/O (real time, from ASH)",
    "icon": "🔥",
    "section": "playbook 3.1 filtered to the User I/O class",
    "help": "Same idea as the CPU view, but only the time sessions spent in the User I/O wait class. io_secs / db_secs = how much of the SQL's time was I/O.",
    "params": ["mins"],
    "sql": f"""
SELECT x.*, (SELECT SUBSTR(MIN(q.sql_text), 1, 90) FROM gv$sqlstats q WHERE q.sql_id = x.sql_id AND q.con_id = x.con_id) sql_text
FROM (
  SELECT h.inst_id, c.name pdb, h.con_id, h.sql_id, h.sql_plan_hash_value phv, COUNT(*) db_secs,
         SUM(CASE WHEN h.wait_class = 'User I/O' THEN 1 ELSE 0 END) io_secs,
         ROUND(100 * SUM(CASE WHEN h.wait_class = 'User I/O' THEN 1 ELSE 0 END) / COUNT(*)) io_pct,
         MIN(CASE WHEN h.wait_class = 'User I/O' THEN h.event END) main_io_event, MIN(h.module) module, MIN(h.sql_opname) kind
  FROM   gv$active_session_history h JOIN v$containers c ON c.con_id = h.con_id
  WHERE  {ASH_WINDOW} AND h.sql_id IS NOT NULL AND {NOT_ME} AND (:con = 0 OR h.con_id = :con)
  GROUP  BY h.inst_id, c.name, h.con_id, h.sql_id, h.sql_plan_hash_value
  HAVING SUM(CASE WHEN h.wait_class = 'User I/O' THEN 1 ELSE 0 END) > 0
  ORDER  BY io_secs DESC FETCH FIRST 10 ROWS ONLY) x""",
}

OBJECTS_READ = {
    "title": "Which objects are being read (ASH)",
    "icon": "🗄️",
    "section": "playbook 8.1",
    "help": "The tables and indexes sessions were reading or waiting on in the window. One object with most of the seconds is the one to look at "
            "(a full scan of a big table, or random reads through an index with a poor clustering factor).",
    "params": ["mins"],
    "sql": f"""
WITH a AS (
  SELECT h.con_id, h.current_obj# obj, NVL(h.event, 'ON CPU') event, COUNT(*) db_secs
  FROM   gv$active_session_history h
  WHERE  {ASH_WINDOW} AND h.current_obj# > 0 AND {NOT_ME} AND (:con = 0 OR h.con_id = :con)
  GROUP  BY h.con_id, h.current_obj#, NVL(h.event, 'ON CPU') ORDER BY db_secs DESC FETCH FIRST 15 ROWS ONLY)
SELECT (SELECT c.name FROM v$containers c WHERE c.con_id = a.con_id) pdb,
       (SELECT o.owner FROM cdb_objects o WHERE o.con_id = a.con_id AND o.object_id = a.obj) owner,
       (SELECT o.object_name FROM cdb_objects o WHERE o.con_id = a.con_id AND o.object_id = a.obj) object_name,
       (SELECT o.object_type FROM cdb_objects o WHERE o.con_id = a.con_id AND o.object_id = a.obj) object_type,
       a.event, a.db_secs
FROM   a ORDER BY a.db_secs DESC""",
}

TEMP_USE = {
    "title": "Who uses TEMP now (spills to disk)",
    "icon": "🌡️",
    "section": "ORA playbook 6.12",
    "help": "Sorts and hash joins that do not fit memory spill to the temporary tablespace, which is disk I/O. A session holding a lot of temp for a long time "
            "is a candidate (check its SQL plan for a missing join condition or a huge sort).",
    "params": [],
    "sql": """
SELECT u.inst_id, c.name pdb, s.sid, s.serial# serial, s.username, s.module, u.sql_id, u.tablespace, u.segtype,
       ROUND(SUM(u.blocks * ts.block_size) / 1048576) mb
FROM   gv$tempseg_usage u
       JOIN gv$session s ON s.saddr = u.session_addr AND s.inst_id = u.inst_id
       JOIN v$containers c ON c.con_id = s.con_id
       JOIN cdb_tablespaces ts ON ts.con_id = u.con_id AND ts.tablespace_name = u.tablespace
WHERE  (:con = 0 OR s.con_id = :con)
GROUP  BY u.inst_id, c.name, s.sid, s.serial#, s.username, s.module, u.sql_id, u.tablespace, u.segtype
ORDER  BY mb DESC""",
}

SQL_LOOKUP = {   # drawn by the UI (several result sets); sql is only the first one
    "title": "SQL ID lookup",
    "icon": "🔎",
    "section": "playbook 3.3 and the cursor cache",
    "help": "Type any SQL ID, or pick one from the top list.",
    "params": ["sql_id"],
    "sql": "",                      # set below, after the lookup queries are defined
}

COMPARE = {   # drawn by the UI (a verdict and a second table); sql is the per-instance table. Always shows ALL instances.
    "title": "Compare instances",
    "icon": "🖥️",
    "section": "RAC: which instance has the problem",
    "help": "RAC first step: one row per instance. Compare avg_active_sessions and the time split (CPU, I/O, concurrency, cluster, commit) across the rows. "
            "One instance far higher than the others = a local problem (placement of a service, one node's workload, hardware). All similar = the whole database.",
    "params": ["mins"],
    "all_instances": True,
    "sql": f"""
WITH a AS (
  SELECT h.inst_id, COUNT(*) samples,
         SUM(CASE WHEN h.session_state = 'ON CPU' THEN 1 ELSE 0 END) cpu_secs,
         SUM(CASE WHEN h.wait_class = 'User I/O' THEN 1 ELSE 0 END) io_secs,
         SUM(CASE WHEN h.wait_class = 'Concurrency' THEN 1 ELSE 0 END) concurrency_secs,
         SUM(CASE WHEN h.wait_class = 'Cluster' THEN 1 ELSE 0 END) cluster_secs,
         SUM(CASE WHEN h.wait_class = 'Commit' THEN 1 ELSE 0 END) commit_secs,
         SUM(CASE WHEN h.wait_class = 'Application' THEN 1 ELSE 0 END) application_secs
  FROM   gv$active_session_history h
  WHERE  {ASH_TIME} AND {NOT_ME} AND (:con = 0 OR h.con_id = :con)
  GROUP  BY h.inst_id),
ev AS (
  SELECT inst_id, event top_event FROM (
    SELECT h.inst_id, NVL(h.event, 'ON CPU') event, ROW_NUMBER() OVER (PARTITION BY h.inst_id ORDER BY COUNT(*) DESC) rn
    FROM   gv$active_session_history h
    WHERE  {ASH_TIME} AND {NOT_ME} AND (:con = 0 OR h.con_id = :con)
    GROUP  BY h.inst_id, NVL(h.event, 'ON CPU')) WHERE rn = 1),
os AS (
  SELECT inst_id, MAX(CASE WHEN stat_name = 'LOAD' THEN value END) os_load, MAX(CASE WHEN stat_name = 'NUM_CPUS' THEN value END) cpus
  FROM   gv$osstat WHERE stat_name IN ('LOAD', 'NUM_CPUS') GROUP BY inst_id)
SELECT i.inst_id, i.instance_name, i.host_name, ROUND(NVL(a.samples, 0) / (:mins * 60), 2) avg_active_sessions,
       NVL(a.cpu_secs, 0) cpu_secs, NVL(a.io_secs, 0) io_secs, NVL(a.concurrency_secs, 0) concurrency_secs,
       NVL(a.cluster_secs, 0) cluster_secs, NVL(a.commit_secs, 0) commit_secs, NVL(a.application_secs, 0) application_secs,
       ev.top_event, ROUND(os.os_load, 2) os_load, os.cpus
FROM   gv$instance i LEFT JOIN a ON a.inst_id = i.inst_id LEFT JOIN ev ON ev.inst_id = i.inst_id LEFT JOIN os ON os.inst_id = i.inst_id
ORDER  BY i.inst_id""",
}

COMPARE_CLUSTER_SQL = f"""
SELECT h.inst_id, h.event, COUNT(*) db_secs
FROM   gv$active_session_history h
WHERE  {ASH_TIME} AND {NOT_ME} AND h.wait_class = 'Cluster' AND (:con = 0 OR h.con_id = :con)
GROUP  BY h.inst_id, h.event ORDER BY db_secs DESC FETCH FIRST 10 ROWS ONLY"""

# ------------------------------------------------------------------ Blocking (row locks and other enqueues)
LOCK_KIND = ("SUBSTR(w.event, 1, 40) event, "
             "CASE WHEN w.event LIKE 'enq:%' THEN CHR(BITAND(w.p1, -16777216) / 16777215) || CHR(BITAND(w.p1, 16711680) / 65535) END lock_type, "
             "CASE WHEN w.event LIKE 'enq:%' THEN BITAND(w.p1, 65535) END lock_mode")

BLOCK_TREE = {
    "title": "Who is blocking whom (now)",
    "icon": "⛓️",
    "section": "playbook 6 (row lock contention) and 4.2 (decode an enqueue)",
    "help": "One row per waiting session. 'root' is the session at the top of the chain: end or fix that one and the whole chain moves. "
            "A root with status INACTIVE and a big idle_secs is a session that did its change and never committed. "
            "lock_type TX mode 6 = row lock; TM = table lock (often an unindexed foreign key).",
    "params": [],
    "look_closer": False,
    "sql": f"""
SELECT w.inst_id, c.name pdb, w.sid, w.serial# serial, w.username, w.module, {LOCK_KIND},
       ROUND(w.wait_time_micro / 1e6) waiting_secs,
       w.blocking_instance || ':' || w.blocking_session blocked_by,
       w.final_blocking_instance || ':' || w.final_blocking_session root,
       (SELECT o.object_name FROM cdb_objects o WHERE o.con_id = w.con_id AND o.object_id = w.row_wait_obj#) locked_object,
       w.sql_id, (SELECT SUBSTR(MIN(q.sql_text), 1, 120) FROM gv$sqlstats q WHERE q.sql_id = w.sql_id) sql_text
FROM   gv$session w JOIN v$containers c ON c.con_id = w.con_id
WHERE  w.blocking_session IS NOT NULL AND w.type = 'USER' AND (:con = 0 OR w.con_id = :con)
ORDER  BY w.wait_time_micro DESC""",
}

ROOT_BLOCKERS = {
    "title": "Root blocker: victims and its open transaction",
    "icon": "🎯",
    "section": "playbook 6.2 and 6.7",
    "help": "The sessions at the top of each chain (final blocker), with how many sessions wait behind them, who owns them (osuser, machine, program) and "
            "their open transaction. status INACTIVE + a large mins_in_call_or_idle = idle in transaction (forgot to commit). undo_records = rollback cost: "
            "a few = instant, millions = as long as the transaction ran. Ask the owner first; kill_command is only shown, never run by this page.",
    "params": [],
    "look_closer": False,
    "sql": """
WITH s AS (
  SELECT /*+ MATERIALIZE */ inst_id, sid, serial#, saddr, type, username, osuser, machine, program, module, status, state, event, last_call_et,
         sql_id, prev_sql_id, con_id, final_blocking_instance, final_blocking_session
  FROM   gv$session),
v AS (
  SELECT final_blocking_instance fi, final_blocking_session fs, COUNT(*) victims
  FROM   s WHERE final_blocking_session IS NOT NULL GROUP BY final_blocking_instance, final_blocking_session)
SELECT b.inst_id, c.name pdb, b.sid, b.serial# serial, v.victims, b.username, b.osuser, b.machine, b.program, b.module, b.status,
       CASE WHEN b.state = 'WAITING' THEN b.event ELSE 'ON CPU' END doing, ROUND(b.last_call_et / 60, 1) mins_in_call_or_idle,
       TO_CHAR(t.start_date, 'MM-DD HH24:MI:SS') txn_started, ROUND((SYSDATE - t.start_date) * 1440, 1) txn_open_mins,
       t.used_ublk undo_blocks, t.used_urec undo_records, b.sql_id current_sql_id, b.prev_sql_id,
       (SELECT SUBSTR(MIN(q.sql_text), 1, 100) FROM gv$sqlstats q WHERE q.sql_id = b.prev_sql_id) prev_sql_text,
       CASE WHEN b.type = 'USER' THEN 'ALTER SYSTEM KILL SESSION ''' || b.sid || ',' || b.serial# || ',@' || b.inst_id || ''' IMMEDIATE;'
            ELSE 'background process: do not kill' END kill_command
FROM   v JOIN s b ON b.inst_id = v.fi AND b.sid = v.fs JOIN v$containers c ON c.con_id = b.con_id
       LEFT JOIN gv$transaction t ON t.inst_id = b.inst_id AND t.ses_addr = b.saddr
WHERE  (:con = 0 OR b.con_id = :con)
ORDER  BY v.victims DESC""",
}

LOCKED_OBJECTS = {
    "title": "Locked objects and who holds them",
    "icon": "🔒",
    "section": "playbook 6",
    "help": "Every object with a lock held by a session. Mode 3 (row exclusive) is a normal DML lock; 6 is exclusive. Many sessions in mode 3 on one table is normal. "
            "What matters is whether a holder is also a root blocker.",
    "params": [],
    "sql": """
SELECT l.inst_id, c.name pdb, (SELECT o.owner || '.' || o.object_name FROM cdb_objects o WHERE o.con_id = l.con_id AND o.object_id = l.object_id) object,
       s.sid, s.serial# serial, s.username, s.module, s.status, s.last_call_et idle_secs,
       DECODE(l.locked_mode, 2, '2 row share', 3, '3 row exclusive', 4, '4 share', 5, '5 share row excl', 6, '6 exclusive', TO_CHAR(l.locked_mode)) lock_mode
FROM   gv$locked_object l JOIN gv$session s ON s.inst_id = l.inst_id AND s.sid = l.session_id
       JOIN v$containers c ON c.con_id = l.con_id
WHERE  s.type = 'USER' AND (:con = 0 OR l.con_id = :con)
ORDER  BY object, s.sid""",
}

OPEN_TXN = {
    "title": "Open transactions (idle in transaction)",
    "icon": "⏳",
    "section": "playbook 6",
    "help": "Transactions that started and have not committed or rolled back. One open for a long time with status INACTIVE is the usual root blocker. "
            "undo_blocks shows how much change it holds.",
    "params": [],
    "sql": """
SELECT t.inst_id, c.name pdb, s.sid, s.serial# serial, s.username, s.module, s.status session_status, t.start_date,
       ROUND((SYSDATE - t.start_date) * 86400) open_secs, s.last_call_et idle_secs, t.used_ublk undo_blocks, t.used_urec undo_records
FROM   gv$transaction t JOIN gv$session s ON s.inst_id = t.inst_id AND s.taddr = t.addr JOIN v$containers c ON c.con_id = s.con_id
WHERE  s.type = 'USER' AND (:con = 0 OR s.con_id = :con)
ORDER  BY open_secs DESC""",
}

BLOCK_HISTORY = {
    "title": "History: who blocked whom (ASH)",
    "icon": "🕘",
    "section": "playbook 6.8",
    "help": "Blocking that may already have ended (set the window to 60 minutes for 'the past hour'). One row per blocker (instance:sid,serial#), waited-on event and "
            "waiting SQL. Always read the serial#: SIDs are reused. blocker_now is filled when that exact session is still connected. "
            "For older incidents use History (AWR) > Blocking.",
    "params": ["mins"],
    "look_closer": False,
    "sql": f"""
WITH a AS (
  SELECT h.blocking_inst_id b_inst, h.blocking_session b_sid, h.blocking_session_serial# b_serial, h.con_id, NVL(h.event, 'ON CPU') event,
         h.sql_id waiter_sql_id, MAX(h.current_obj#) obj, COUNT(*) waiter_secs,
         COUNT(DISTINCT h.inst_id || ':' || h.session_id || ',' || h.session_serial#) victims, MIN(h.sample_time) first_seen, MAX(h.sample_time) last_seen
  FROM   gv$active_session_history h
  WHERE  {ASH_WINDOW} AND h.blocking_session IS NOT NULL AND {NOT_ME} AND (:con = 0 OR h.con_id = :con)
  GROUP  BY h.blocking_inst_id, h.blocking_session, h.blocking_session_serial#, h.con_id, h.event, h.sql_id
  ORDER  BY waiter_secs DESC FETCH FIRST 20 ROWS ONLY)
SELECT TO_CHAR(a.first_seen, 'HH24:MI:SS') first_seen, TO_CHAR(a.last_seen, 'HH24:MI:SS') last_seen,
       (SELECT c.name FROM v$containers c WHERE c.con_id = a.con_id) pdb,
       a.b_inst || ':' || a.b_sid || ',' || a.b_serial blocker,
       (SELECT s.username || ' / ' || s.module || ' / ' || s.status FROM gv$session s
         WHERE s.inst_id = a.b_inst AND s.sid = a.b_sid AND s.serial# = a.b_serial) blocker_now,
       a.event, a.victims, a.waiter_secs, a.waiter_sql_id,
       (SELECT SUBSTR(MIN(q.sql_text), 1, 90) FROM gv$sqlstats q WHERE q.sql_id = a.waiter_sql_id) waiter_sql_text,
       (SELECT o.owner || '.' || o.object_name FROM cdb_objects o WHERE o.con_id = a.con_id AND o.object_id = a.obj) locked_object
FROM   a ORDER BY a.waiter_secs DESC""",
}


IDLE_APP = {
    "title": "Idle application sessions (not SYS)",
    "icon": "💤",
    "section": "playbook 6",
    "help": "The sessions the Active-sessions list leaves out: connected application users that are INACTIVE (idle, waiting for the application's next call). "
            "Idle is normal for a connection pool. It matters when in_transaction = YES: the session changed data and has not committed, so it still holds locks "
            "(that is how sid 64 blocks others while showing as inactive). SYS, SYSTEM, the monitoring account and background sessions are left out. "
            "last_sql_text is the last statement the session ran.",
    "params": [],
    "look_closer": False,
    "sql": """
SELECT s.inst_id, c.name pdb, s.sid, s.serial# serial, s.username, s.module, s.machine, s.program,
       s.last_call_et idle_secs,
       CASE WHEN s.taddr IS NOT NULL THEN 'YES' ELSE 'no' END in_transaction,
       (SELECT ROUND((SYSDATE - t.start_date) * 86400) FROM gv$transaction t WHERE t.inst_id = s.inst_id AND t.addr = s.taddr) txn_open_secs,
       (SELECT COUNT(*) FROM gv$session w WHERE w.final_blocking_instance = s.inst_id AND w.final_blocking_session = s.sid) sessions_blocked,
       s.prev_sql_id last_sql_id,
       (SELECT SUBSTR(MIN(q.sql_text), 1, 100) FROM gv$sqlstats q WHERE q.sql_id = s.prev_sql_id) last_sql_text
FROM   gv$session s JOIN v$containers c ON c.con_id = s.con_id
WHERE  s.type = 'USER' AND s.status = 'INACTIVE' AND s.username IS NOT NULL
AND    s.username NOT IN ('SYS', 'SYSTEM', 'DBSNMP', 'C##PYMON', 'C##FSMON', 'PUBLIC')
AND    (:con = 0 OR s.con_id = :con)
ORDER  BY CASE WHEN s.taddr IS NOT NULL THEN 0 ELSE 1 END, s.last_call_et DESC FETCH FIRST 500 ROWS ONLY""",
    "max_rows": 500,
}

# ------------------------------------------------------------------ Sessions (who is connected and what they wait on)
ALL_SESSIONS = {
    "title": "All user sessions (active and idle)",
    "icon": "📋",
    "section": "playbook 2.3, 8.7",
    "help": "Every user session, active first. doing = the current wait, or ON CPU when the state is not WAITING (see playbook 2.2). "
            "secs_in_call_or_idle = how long the current call has run (ACTIVE) or how long the session has been idle (INACTIVE). os_pid is the server process on that node. "
            "Every user (SYS, SYSTEM and monitoring accounts too), active and idle; only this app's own sessions (module DBOPS) are left out.",
    "params": [],
    "look_closer": False,
    "sql": """
SELECT s.inst_id, c.name pdb, s.sid, s.serial# serial, p.spid os_pid, s.username, s.osuser, s.machine, s.program, s.module, s.status,
       CASE WHEN s.state = 'WAITING' THEN s.event ELSE 'ON CPU' END doing,
       CASE WHEN s.state = 'WAITING' THEN ROUND(s.wait_time_micro / 1e6) END secs_in_wait, s.last_call_et secs_in_call_or_idle,
       TO_CHAR(s.logon_time, 'MM-DD HH24:MI') logon, s.sql_id, s.prev_sql_id,
       CASE WHEN s.blocking_session IS NOT NULL THEN s.blocking_instance || ':' || s.blocking_session END blocked_by,
       CASE WHEN s.taddr IS NOT NULL THEN 'YES' END in_transaction, ROUND(p.pga_alloc_mem / 1048576, 1) pga_mb
FROM   gv$session s JOIN v$containers c ON c.con_id = s.con_id
       LEFT JOIN gv$process p ON p.inst_id = s.inst_id AND p.addr = s.paddr
WHERE  s.type = 'USER' AND (:con = 0 OR s.con_id = :con)
AND    NOT (s.inst_id = TO_NUMBER(SYS_CONTEXT('USERENV','INSTANCE')) AND s.sid = TO_NUMBER(SYS_CONTEXT('USERENV','SID')))
AND    NVL(s.module, '-') NOT IN ('DBOPS', 'ORA_EXPLORER')
ORDER  BY s.status, s.last_call_et DESC FETCH FIRST 1000 ROWS ONLY""",
    "max_rows": 1000,
}

SESSION_WAITS = {
    "title": "Session waits in detail (P1 / P2 / P3)",
    "icon": "🔬",
    "section": "playbook 2.2 and 4.2",
    "help": "Sessions waiting right now (idle waits left out), longest first, with the wait parameters. For enq: waits the lock type and mode are decoded "
            "(TX 6 = row lock, TX 4 = unique/foreign key or ITL, TM = table lock). For db file waits P1 = file#, P2 = block#; object is the segment the session is on.",
    "params": [],
    "look_closer": False,
    "sql": """
WITH s AS (
  SELECT /*+ MATERIALIZE */ s.inst_id, s.con_id, s.sid, s.serial#, s.username, s.module, s.event, s.wait_class, s.wait_time_micro,
         s.p1text, s.p1, s.p2text, s.p2, s.p3text, s.p3, s.row_wait_obj#, s.sql_id, s.blocking_instance, s.blocking_session
  FROM   gv$session s
  WHERE  s.type = 'USER' AND s.state = 'WAITING' AND s.wait_class <> 'Idle' AND (:con = 0 OR s.con_id = :con)
  AND    NOT (s.inst_id = TO_NUMBER(SYS_CONTEXT('USERENV','INSTANCE')) AND s.sid = TO_NUMBER(SYS_CONTEXT('USERENV','SID')))
  ORDER  BY s.wait_time_micro DESC FETCH FIRST 100 ROWS ONLY),
o AS (
  SELECT o.con_id, o.object_id, o.owner || '.' || o.object_name obj FROM cdb_objects o
  WHERE  (o.con_id, o.object_id) IN (SELECT con_id, row_wait_obj# FROM s WHERE row_wait_obj# > 0))
SELECT s.inst_id, c.name pdb, s.sid, s.serial# serial, s.username, s.module, s.event, s.wait_class, ROUND(s.wait_time_micro / 1e6, 1) secs_waiting,
       s.p1text || ' = ' || s.p1 p1, s.p2text || ' = ' || s.p2 p2, s.p3text || ' = ' || s.p3 p3,
       CASE WHEN s.event LIKE 'enq:%' THEN CHR(BITAND(s.p1, -16777216) / 16777215) || CHR(BITAND(s.p1, 16711680) / 65535) || ' mode ' || BITAND(s.p1, 65535) END enqueue,
       o.obj object, s.sql_id, CASE WHEN s.blocking_session IS NOT NULL THEN s.blocking_instance || ':' || s.blocking_session END blocked_by
FROM   s JOIN v$containers c ON c.con_id = s.con_id LEFT JOIN o ON o.con_id = s.con_id AND o.object_id = s.row_wait_obj#
ORDER  BY s.wait_time_micro DESC""",
}

SESSIONS_BY_PROGRAM = {
    "title": "Sessions per machine and program (connection storms)",
    "icon": "🧮",
    "section": "playbook 8.7",
    "help": "Where the sessions come from. A sudden pile of sessions from one machine or program (newest_logon a few seconds ago) is a connection storm or a pool that grows.",
    "params": [],
    "look_closer": False,
    "sql": """
SELECT s.inst_id, c.name pdb, s.username, s.machine, s.program, COUNT(*) sessions, SUM(CASE WHEN s.status = 'ACTIVE' THEN 1 ELSE 0 END) active,
       TO_CHAR(MIN(s.logon_time), 'MM-DD HH24:MI:SS') oldest_logon, TO_CHAR(MAX(s.logon_time), 'MM-DD HH24:MI:SS') newest_logon
FROM   gv$session s JOIN v$containers c ON c.con_id = s.con_id
WHERE  s.type = 'USER' AND (:con = 0 OR s.con_id = :con)
GROUP  BY s.inst_id, c.name, s.username, s.machine, s.program ORDER BY sessions DESC FETCH FIRST 40 ROWS ONLY""",
}

LIMITS = {
    "title": "Session, process and transaction limits",
    "icon": "🚧",
    "section": "playbook 8.7",
    "help": "Instance-wide limits (all PDBs share them). max_used = the high-water mark since startup. At the limit new logins fail with ORA-00018 / ORA-00020.",
    "params": [],
    "look_closer": False,
    "all_instances": True,
    "sql": """
SELECT inst_id, resource_name, current_utilization current_used, max_utilization max_used, TRIM(limit_value) limit_value,
       CASE WHEN TRIM(limit_value) NOT IN ('UNLIMITED', '0') THEN ROUND(100 * current_utilization / TO_NUMBER(TRIM(limit_value)), 1) END pct_used
FROM   gv$resource_limit WHERE resource_name IN ('processes', 'sessions', 'transactions') ORDER BY resource_name, inst_id""",
}

LONG_OPS = {
    "title": "Long operations in progress",
    "icon": "🐢",
    "section": "v$session_longops",
    "help": "Full scans, hash joins, sorts, RMAN and index builds that report their progress. remaining_secs is Oracle's estimate.",
    "params": [],
    "look_closer": False,
    "sql": """
SELECT l.inst_id, l.sid, l.serial# serial, l.username, l.opname, l.target, ROUND(100 * l.sofar / NULLIF(l.totalwork, 0), 1) pct_done,
       l.elapsed_seconds, l.time_remaining remaining_secs, l.sql_id, TO_CHAR(l.start_time, 'MM-DD HH24:MI:SS') started, SUBSTR(l.message, 1, 120) message
FROM   gv$session_longops l
WHERE  l.sofar < l.totalwork AND (:con = 0 OR l.con_id = :con)
ORDER  BY l.time_remaining DESC""",
}

UNDO_STAT = {
    "title": "Undo in the last 2 hours",
    "icon": "↩️",
    "section": "playbook 8.6",
    "help": "One row per 10 minutes. ora_01555 > 0 = a query needed undo that was already overwritten (snapshot too old); out_of_space > 0 = a transaction could not get undo. "
            "max_query_secs is the longest query in that interval: compare it with undo_retention.",
    "params": [],
    "look_closer": False,
    "sql": """
SELECT inst_id, TO_CHAR(begin_time, 'MM-DD HH24:MI') begin_time, undoblks undo_blocks, txncount transactions, maxquerylen max_query_secs,
       maxquerysqlid max_query_sql_id, activeblks active_blocks, unexpiredblks unexpired_blocks, ssolderrcnt ora_01555, nospaceerrcnt out_of_space
FROM   gv$undostat WHERE begin_time > SYSDATE - 2 / 24 ORDER BY begin_time DESC, inst_id""",
}

TOP_SQL_DBTIME = {
    "title": "Right now: top SQL by DB time",
    "icon": "🏆",
    "section": "playbook 3.1",
    "help": "Every second a session spends on a SQL (on CPU or waiting) counts. avg_sessions = db_secs / window seconds = how many sessions run it on average. "
            "The split columns say what the time was: cpu, user I/O, application (locks), concurrency, cluster. Ignore your own diagnostic sessions.",
    "params": ["mins"],
    "look_closer": True,
    "sql": f"""
SELECT x.*, (SELECT SUBSTR(MIN(q.sql_text), 1, 90) FROM gv$sqlstats q WHERE q.sql_id = x.sql_id AND q.con_id = x.con_id) sql_text
FROM (
  SELECT h.inst_id, c.name pdb, h.con_id, h.sql_id, h.sql_plan_hash_value phv, COUNT(*) db_secs, ROUND(COUNT(*) / (:mins * 60), 2) avg_sessions,
         ROUND(100 * RATIO_TO_REPORT(COUNT(*)) OVER (), 1) pct_of_window,
         SUM(CASE WHEN h.session_state = 'ON CPU' THEN 1 ELSE 0 END) cpu_secs,
         SUM(CASE WHEN h.wait_class = 'User I/O' THEN 1 ELSE 0 END) io_secs,
         SUM(CASE WHEN h.wait_class = 'Application' THEN 1 ELSE 0 END) lock_secs,
         SUM(CASE WHEN h.wait_class = 'Concurrency' THEN 1 ELSE 0 END) concurrency_secs,
         SUM(CASE WHEN h.wait_class = 'Cluster' THEN 1 ELSE 0 END) cluster_secs,
         COUNT(DISTINCT h.inst_id || ':' || h.session_id || ',' || h.session_serial#) sessions, MIN(h.module) module, MIN(h.sql_opname) kind
  FROM   gv$active_session_history h JOIN v$containers c ON c.con_id = h.con_id
  WHERE  {ASH_WINDOW} AND h.sql_id IS NOT NULL AND {NOT_ME} AND (:con = 0 OR h.con_id = :con)
  GROUP  BY h.inst_id, c.name, h.con_id, h.sql_id, h.sql_plan_hash_value
  ORDER  BY db_secs DESC FETCH FIRST 15 ROWS ONLY) x""",
}

TOP_SQL_EVENT = {
    "title": "Top SQL with the event it spends time on",
    "icon": "🧷",
    "section": "playbook 3.1 (event split)",
    "help": "Same window, one row per SQL and event: shows WHAT each top SQL is waiting on (or ON CPU).",
    "params": ["mins"],
    "look_closer": True,
    "sql": f"""
SELECT x.*, (SELECT SUBSTR(MIN(q.sql_text), 1, 80) FROM gv$sqlstats q WHERE q.sql_id = x.sql_id) sql_text
FROM (
  SELECT h.inst_id, c.name pdb, h.sql_id, h.sql_plan_hash_value phv, NVL(h.event, 'ON CPU') event, COUNT(*) db_secs,
         ROUND(100 * RATIO_TO_REPORT(COUNT(*)) OVER (), 1) pct
  FROM   gv$active_session_history h JOIN v$containers c ON c.con_id = h.con_id
  WHERE  {ASH_WINDOW} AND h.sql_id IS NOT NULL AND {NOT_ME} AND (:con = 0 OR h.con_id = :con)
  GROUP  BY h.inst_id, c.name, h.sql_id, h.sql_plan_hash_value, NVL(h.event, 'ON CPU')
  ORDER  BY db_secs DESC FETCH FIRST 20 ROWS ONLY) x""",
}

CPU_BOUND = {
    "title": "CPU-bound? (on CPU vs waiting, per instance)",
    "icon": "🧠",
    "section": "playbook 5 and 2.2",
    "help": "Sessions with a state other than WAITING are ON CPU (their event column is a stale, finished wait). CPU-bound = most of the active time is on CPU "
            "and the sessions on CPU approach the number of CPUs. Next: Top SQL by CPU, then the cost per execution and the plan of the top one.",
    "params": ["mins"],
    "look_closer": False,
    "verdict": "cpu",
    "all_instances": True,
    "sql": f"""
WITH a AS (
  SELECT h.inst_id, COUNT(*) samples, SUM(CASE WHEN h.session_state = 'ON CPU' THEN 1 ELSE 0 END) on_cpu
  FROM   gv$active_session_history h WHERE {ASH_TIME} AND {NOT_ME} AND (:con = 0 OR h.con_id = :con) GROUP BY h.inst_id),
o AS (
  SELECT inst_id, MAX(CASE WHEN stat_name = 'NUM_CPUS' THEN value END) cpus, MAX(CASE WHEN stat_name = 'LOAD' THEN value END) os_load
  FROM   gv$osstat WHERE stat_name IN ('NUM_CPUS', 'LOAD') GROUP BY inst_id),
n AS (
  SELECT inst_id, SUM(CASE WHEN state <> 'WAITING' THEN 1 ELSE 0 END) on_cpu_now,
         SUM(CASE WHEN state = 'WAITING' AND wait_class <> 'Idle' THEN 1 ELSE 0 END) waiting_now
  FROM   gv$session WHERE type = 'USER' AND status = 'ACTIVE' AND (:con = 0 OR con_id = :con) GROUP BY inst_id),
m AS (SELECT inst_id, MAX(value) host_cpu_pct FROM gv$sysmetric WHERE group_id = 2 AND metric_name = 'Host CPU Utilization (%)' GROUP BY inst_id)
SELECT i.inst_id, i.instance_name, o.cpus, ROUND(o.os_load, 1) os_load, ROUND(m.host_cpu_pct, 1) host_cpu_pct,
       ROUND(NVL(a.on_cpu, 0) / (:mins * 60), 2) avg_sessions_on_cpu, ROUND(NVL(a.samples, 0) / (:mins * 60), 2) avg_active_sessions,
       ROUND(100 * a.on_cpu / NULLIF(a.samples, 0)) pct_time_on_cpu, NVL(n.on_cpu_now, 0) sessions_on_cpu_now, NVL(n.waiting_now, 0) sessions_waiting_now
FROM   gv$instance i LEFT JOIN a ON a.inst_id = i.inst_id LEFT JOIN o ON o.inst_id = i.inst_id
       LEFT JOIN n ON n.inst_id = i.inst_id LEFT JOIN m ON m.inst_id = i.inst_id
ORDER  BY i.inst_id""",
}

# ------------------------------------------------------------------ Blocking, more views (playbook 6.1 to 6.6)
BLOCK_CHAIN = {
    "title": "Whole blocking tree (chains of blockers)",
    "icon": "🌳",
    "section": "playbook 6.3",
    "help": "Each tree starts at a ROOT (the session that waits for nobody) and every indented line waits for the line above it. Fix or end the ROOT and the "
            "whole tree moves. root_secs_in_call_or_idle = how long the root has been in its call (or idle, when INACTIVE). Two sessions that block each other "
            "(a deadlock) have no root and do not appear here: see 'Deadlock'.",
    "params": [],
    "look_closer": False,
    "sql": """
WITH s AS (
  SELECT /*+ MATERIALIZE */ inst_id, sid, serial#, username, module, status, state, event, wait_time_micro, last_call_et,
         blocking_instance, blocking_session, sql_id, con_id
  FROM   gv$session)
SELECT CASE WHEN LEVEL = 1 THEN 'ROOT ' ELSE RPAD('.', 3 * (LEVEL - 1), '.') || ' ' END || s.inst_id || ':' || s.sid || ',' || s.serial# tree,
       LEVEL depth, (SELECT c.name FROM v$containers c WHERE c.con_id = s.con_id) pdb, s.username, s.module, s.status,
       CASE WHEN s.state = 'WAITING' THEN s.event ELSE 'ON CPU' END doing,
       CASE WHEN LEVEL = 1 THEN s.last_call_et END root_secs_in_call_or_idle,
       CASE WHEN LEVEL > 1 THEN ROUND(s.wait_time_micro / 1e6) END waiting_secs, s.sql_id
FROM   s
START  WITH s.blocking_session IS NULL AND (:con = 0 OR s.con_id = :con)
       AND (s.inst_id, s.sid) IN (SELECT blocking_instance, blocking_session FROM s WHERE blocking_session IS NOT NULL)
CONNECT BY NOCYCLE PRIOR s.sid = s.blocking_session AND PRIOR s.inst_id = s.blocking_instance
ORDER  SIBLINGS BY s.wait_time_micro DESC""",
}

BLOCKER_SQL = {
    "title": "What did the blocker run?",
    "icon": "📜",
    "section": "playbook 6.4",
    "help": "For every root blocker: the SQL it runs now (CURRENT), the last SQL it finished (PREVIOUS) and every SQL it ran while active in the window (ASH). "
            "Pattern: PREVIOUS = UPDATE/INSERT/DELETE and nothing running now = it changed rows and never committed. An idle blocker is not sampled by ASH, "
            "so the ASH rows show what it did while it was active (the statement that took the lock, if that was inside the window).",
    "params": ["mins"],
    "look_closer": False,
    "sql": f"""
WITH r AS (
  SELECT /*+ MATERIALIZE */ DISTINCT final_blocking_instance inst_id, final_blocking_session sid FROM gv$session WHERE final_blocking_session IS NOT NULL),
b AS (
  SELECT /*+ MATERIALIZE */ s.inst_id, s.sid, s.serial#, s.con_id, s.sql_id, s.prev_sql_id, s.status
  FROM   gv$session s JOIN r ON r.inst_id = s.inst_id AND r.sid = s.sid WHERE (:con = 0 OR s.con_id = :con))
SELECT blocker, which, sql_id, db_secs_in_window, first_seen, last_seen,
       (SELECT SUBSTR(MIN(q.sql_text), 1, 200) FROM gv$sqlstats q WHERE q.sql_id = z.sql_id) sql_text
FROM (
  SELECT b.inst_id || ':' || b.sid || ',' || b.serial# blocker, '1 CURRENT (running now)' which, b.sql_id, NULL db_secs_in_window, NULL first_seen, NULL last_seen
  FROM   b WHERE b.sql_id IS NOT NULL
  UNION ALL
  SELECT b.inst_id || ':' || b.sid || ',' || b.serial#, '2 PREVIOUS (last finished call)', b.prev_sql_id, NULL, NULL, NULL
  FROM   b WHERE b.prev_sql_id IS NOT NULL
  UNION ALL
  SELECT b.inst_id || ':' || b.sid || ',' || b.serial#, '3 ASH: ran while active in the window', h.sql_id, COUNT(*),
         TO_CHAR(MIN(h.sample_time), 'HH24:MI:SS'), TO_CHAR(MAX(h.sample_time), 'HH24:MI:SS')
  FROM   b JOIN gv$active_session_history h ON h.inst_id = b.inst_id AND h.session_id = b.sid AND h.session_serial# = b.serial#
  WHERE  {ASH_TIME} AND h.sql_id IS NOT NULL
  GROUP  BY b.inst_id, b.sid, b.serial#, h.sql_id) z
ORDER  BY blocker, which, db_secs_in_window DESC NULLS LAST""",
}

LOCK_DETAIL = {
    "title": "Lock detail: who holds, who waits",
    "icon": "🔐",
    "section": "playbook 6.6",
    "help": "Every lock someone is waiting for, with its holder(s) first and the waiters after. Same type + id1 + id2 = the same lock. "
            "TX held mode 6 = the blocker's transaction; TX requested 6 = waits for that transaction; TX requested 4 = unique/foreign key check or ITL. "
            "TM = table lock (object filled in): a TM wait is often an unindexed foreign key. secs = how long held or waited.",
    "params": [],
    "look_closer": False,
    "sql": """
WITH w AS (SELECT /*+ MATERIALIZE */ DISTINCT type, id1, id2 FROM gv$lock WHERE request > 0)
SELECT l.type lock_type, l.id1, l.id2, CASE WHEN l.request > 0 THEN 'WAITS' ELSE 'HOLDS' END role, l.inst_id, c.name pdb, l.sid, s.serial# serial,
       s.username, s.module, s.status, l.lmode held_mode, l.request requested_mode, l.ctime secs,
       CASE WHEN l.type = 'TM' THEN (SELECT o.owner || '.' || o.object_name FROM cdb_objects o WHERE o.object_id = l.id1 AND o.con_id = s.con_id) END object,
       s.sql_id
FROM   gv$lock l JOIN w ON w.type = l.type AND w.id1 = l.id1 AND w.id2 = l.id2
       JOIN gv$session s ON s.inst_id = l.inst_id AND s.sid = l.sid JOIN v$containers c ON c.con_id = s.con_id
WHERE  (:con = 0 OR s.con_id = :con)
ORDER  BY l.type, l.id1, l.id2, CASE WHEN l.request > 0 THEN 1 ELSE 0 END, l.ctime DESC""",
}

LOCKED_ROW = {
    "title": "Which exact row is locked",
    "icon": "📍",
    "section": "playbook 6.5",
    "help": "For each session in enq: TX - row lock contention: the table and the ROWID of the row it waits for. All victims on the same ROWID = one hot row. "
            "look_at_row is a query you can run yourself to see the row (it is only shown).",
    "params": [],
    "look_closer": False,
    "sql": """
SELECT w.inst_id, c.name pdb, w.sid, w.serial# serial, w.username, o.owner, o.object_name,
       DBMS_ROWID.ROWID_CREATE(1, o.data_object_id, d.rfile#, w.row_wait_block#, w.row_wait_row#) locked_rowid,
       'SELECT * FROM "' || o.owner || '"."' || o.object_name || '" WHERE ROWID = ''' ||
       DBMS_ROWID.ROWID_CREATE(1, o.data_object_id, d.rfile#, w.row_wait_block#, w.row_wait_row#) || ''';' look_at_row,
       ROUND(w.wait_time_micro / 1e6) secs_waiting, w.blocking_instance || ':' || w.blocking_session blocked_by
FROM   gv$session w JOIN cdb_objects o ON o.con_id = w.con_id AND o.object_id = w.row_wait_obj#
       JOIN v$datafile d ON d.file# = w.row_wait_file# JOIN v$containers c ON c.con_id = w.con_id
WHERE  w.event LIKE 'enq: TX - row lock%' AND w.row_wait_obj# > 0 AND (:con = 0 OR w.con_id = :con)
ORDER  BY locked_rowid, w.wait_time_micro DESC""",
}

DEADLOCK = {
    "title": "Deadlock: two sessions blocking each other",
    "icon": "♾️",
    "section": "playbook 6.2b",
    "help": "Sessions in row-lock waits with the statement they are stuck on and the statement they ran before (the first lock). Two sessions naming each other "
            "as blocked_by = a deadlock; Oracle breaks it in about 3 seconds with ORA-00060, so refresh quickly or read the trace named in the alert log.",
    "params": [],
    "look_closer": False,
    "sql": """
SELECT s.inst_id, c.name pdb, s.sid, s.serial# serial, s.module, s.event, s.blocking_instance || ':' || s.blocking_session blocked_by,
       SUBSTR(q.sql_text, 1, 80) waiting_for_lock_with, SUBSTR(p.sql_text, 1, 80) previous_statement
FROM   gv$session s JOIN v$containers c ON c.con_id = s.con_id
       LEFT JOIN gv$sql q ON q.inst_id = s.inst_id AND q.sql_id = s.sql_id AND q.child_number = s.sql_child_number
       LEFT JOIN gv$sql p ON p.inst_id = s.inst_id AND p.sql_id = s.prev_sql_id AND p.child_number = s.prev_child_number
WHERE  s.state = 'WAITING' AND s.event LIKE 'enq: TX%' AND (:con = 0 OR s.con_id = :con)
ORDER  BY s.inst_id, s.sid""",
}


# ------------------------------------------------------------------ plan change, live (cursor cache and in-memory ASH)
PLAN_CHANGES_LIVE = {
    "title": "SQLs whose plan changed (ASH)",
    "icon": "🔁",
    "section": "Historical playbook 6.2 (live version)",
    "help": "SQLs that ran with two or more different plans (PHV) in the window, read from the session samples, one row per plan with when it was first and last seen. "
            "A plan change usually REPLACES the cursor (the old cursor is invalidated and reloaded), so the cursor cache often shows only the new plan; the samples remember both. "
            "state = 'running now' for the plan still in use. Pick the SQL in 'SQL ID lookup' for the minute-by-minute strip, the cost per run and the plan.",
    "params": ["mins"],
    "look_closer": False,
    "sql": f"""
WITH h AS (
  SELECT /*+ MATERIALIZE */ h.con_id, h.sql_id, h.sql_plan_hash_value phv, h.sample_time
  FROM   gv$active_session_history h
  WHERE  {ASH_WINDOW} AND h.sql_id IS NOT NULL AND h.sql_plan_hash_value > 0 AND {NOT_ME} AND (:con = 0 OR h.con_id = :con)),
p AS (
  SELECT con_id, sql_id, phv, COUNT(*) db_secs, MIN(sample_time) first_seen, MAX(sample_time) last_seen FROM h GROUP BY con_id, sql_id, phv),
m AS (
  SELECT con_id, sql_id, COUNT(*) plans, SUM(db_secs) total FROM p GROUP BY con_id, sql_id HAVING COUNT(*) > 1),
top AS (
  SELECT con_id, sql_id, plans, total FROM m ORDER BY total DESC FETCH FIRST 8 ROWS ONLY)
SELECT (SELECT n.name FROM v$containers n WHERE n.con_id = t.con_id) pdb, t.sql_id, p.phv, p.db_secs,
       TO_CHAR(p.first_seen, 'HH24:MI:SS') first_seen, TO_CHAR(p.last_seen, 'HH24:MI:SS') last_seen,
       CASE WHEN p.last_seen = MAX(p.last_seen) OVER (PARTITION BY p.con_id, p.sql_id) THEN 'running now' ELSE 'stopped' END state,
       (SELECT SUBSTR(MIN(q.sql_text), 1, 90) FROM gv$sqlstats q WHERE q.sql_id = t.sql_id) sql_text
FROM   top t JOIN p ON p.con_id = t.con_id AND p.sql_id = t.sql_id
ORDER  BY t.total DESC, t.sql_id, p.first_seen""",
}

LOOKUP_PHV_TIMELINE = f"""
SELECT TO_CHAR(TRUNC(h.sample_time, 'MI'), 'HH24:MI') minute, h.sql_plan_hash_value phv, COUNT(*) db_secs
FROM   gv$active_session_history h
WHERE  h.sql_id = :sql_id AND {ASH_WINDOW} AND (:con = 0 OR h.con_id = :con) AND h.sql_plan_hash_value > 0
GROUP  BY TRUNC(h.sample_time, 'MI'), h.sql_plan_hash_value ORDER BY TRUNC(h.sample_time, 'MI'), h.sql_plan_hash_value"""

CATEGORIES = {
    "Sessions": {"top_sql": ACTIVE, "others": [ALL_SESSIONS, SESSION_WAITS, SUMMARY, TOP_SQL_DBTIME, TOP_SQL_EVENT, TOP_WAITS, COMPARE, SESSIONS_BY_PROGRAM,
                                               LIMITS, LONG_OPS, TEMP_USE, UNDO_STAT, IDLE_APP, SQL_LOOKUP]},
    "CPU": {"top_sql": TOP_SQL_CPU, "others": [CPU_BOUND, PLAN_CHANGES_LIVE, COMPARE, SUMMARY, ACTIVE, TOP_WAITS, SQL_LOOKUP, LOAD, LITERALS, IDLE_APP]},
    "I/O": {"top_sql": TOP_SQL_IO, "others": [PLAN_CHANGES_LIVE, COMPARE, SUMMARY, IO_LATENCY, OBJECTS_READ, TOP_WAITS, SQL_LOOKUP, TEMP_USE, ACTIVE, IDLE_APP]},
    "Blocking": {"top_sql": BLOCK_TREE, "others": [ROOT_BLOCKERS, BLOCK_CHAIN, BLOCKER_SQL, LOCK_DETAIL, LOCKED_ROW, DEADLOCK, LOCKED_OBJECTS, OPEN_TXN,
                                                   BLOCK_HISTORY, TOP_WAITS, SQL_LOOKUP, COMPARE, ACTIVE, IDLE_APP]},
}


# ------------------------------------------------------------------ SQL ID lookup (one SQL ID, everything the database knows about it)
LOOKUP_TEXT = """
SELECT s.inst_id, c.name pdb, s.con_id, LENGTH(s.sql_fulltext) text_length, DBMS_LOB.SUBSTR(s.sql_fulltext, 4000, 1) sql_text
FROM   gv$sqlstats s JOIN v$containers c ON c.con_id = s.con_id
WHERE  s.sql_id = :sql_id AND (:con = 0 OR s.con_id = :con) ORDER BY s.inst_id FETCH FIRST 1 ROWS ONLY"""

LOOKUP_CHILDREN = """
SELECT s.inst_id, c.name pdb, s.child_number child, s.plan_hash_value phv, s.executions execs,
       ROUND(s.elapsed_time / NULLIF(s.executions, 0) / 1e6, 5) ela_per_exec_s,
       ROUND(s.cpu_time / NULLIF(s.executions, 0) / 1e6, 5) cpu_per_exec_s,
       ROUND(s.buffer_gets / NULLIF(s.executions, 0), 1) gets_per_exec,
       ROUND(s.disk_reads / NULLIF(s.executions, 0), 1) phys_reads_per_exec,
       ROUND(s.rows_processed / NULLIF(s.executions, 0), 1) rows_per_exec,
       s.parsing_schema_name schema, s.module, s.first_load_time, TO_CHAR(s.last_active_time, 'YYYY-MM-DD HH24:MI:SS') last_active
FROM   gv$sql s JOIN v$containers c ON c.con_id = s.con_id
WHERE  s.sql_id = :sql_id AND (:con = 0 OR s.con_id = :con) ORDER BY s.inst_id, s.child_number"""

LOOKUP_BY_PLAN = """
SELECT s.inst_id, s.plan_hash_value phv, COUNT(*) children, SUM(s.executions) execs,
       ROUND(SUM(s.elapsed_time) / NULLIF(SUM(s.executions), 0) / 1e6, 5) ela_per_exec_s,
       ROUND(SUM(s.buffer_gets) / NULLIF(SUM(s.executions), 0), 1) gets_per_exec,
       ROUND(SUM(s.elapsed_time) / 1e6) total_ela_s
FROM   gv$sql s
WHERE  s.sql_id = :sql_id AND (:con = 0 OR s.con_id = :con)
GROUP  BY s.inst_id, s.plan_hash_value ORDER BY total_ela_s DESC"""

LOOKUP_ASH = f"""
SELECT NVL(h.event, 'ON CPU') event, NVL(h.wait_class, 'CPU') wait_class, COUNT(*) db_secs,
       ROUND(100 * RATIO_TO_REPORT(COUNT(*)) OVER (), 1) pct, MIN(h.module) module
FROM   gv$active_session_history h
WHERE  h.sql_id = :sql_id AND {ASH_WINDOW} AND (:con = 0 OR h.con_id = :con)
GROUP  BY h.event, h.wait_class ORDER BY db_secs DESC FETCH FIRST 10 ROWS ONLY"""

LOOKUP_INNER = f"""
SELECT h.sql_id, COUNT(*) db_secs, MIN(h.module) module,
       (SELECT SUBSTR(MIN(q.sql_text), 1, 120) FROM gv$sqlstats q WHERE q.sql_id = h.sql_id) sql_text
FROM   gv$active_session_history h
WHERE  h.top_level_sql_id = :sql_id AND h.sql_id <> :sql_id AND {ASH_WINDOW} AND (:con = 0 OR h.con_id = :con)
GROUP  BY h.sql_id ORDER BY db_secs DESC FETCH FIRST 10 ROWS ONLY"""

# MATERIALIZE: without it the optimizer joined the gv$sql_plan CTE wrongly and returned no rows for a plan that reads only an index (26ai Free)
LOOKUP_INDEXES = """
WITH plan_objs AS (
  SELECT /*+ MATERIALIZE */ DISTINCT object_owner AS owner, object_name, object_type
  FROM gv$sql_plan WHERE sql_id = :sql_id AND object_owner IS NOT NULL),
tabs AS (
  SELECT /*+ MATERIALIZE */ owner, object_name AS table_name FROM plan_objs WHERE object_type LIKE 'TABLE%'
  UNION
  SELECT i.table_owner, i.table_name FROM plan_objs p JOIN dba_indexes i
    ON i.owner = p.owner AND i.index_name = p.object_name WHERE p.object_type LIKE 'INDEX%')
SELECT t.owner || '.' || t.table_name AS table_name, tb.num_rows, tb.blocks AS table_blocks,
       i.index_name, i.uniqueness, i.status, i.visibility,
       (SELECT LISTAGG(c.column_name, ', ') WITHIN GROUP (ORDER BY c.column_position)
          FROM dba_ind_columns c WHERE c.index_owner = i.owner AND c.index_name = i.index_name) AS index_columns,
       i.blevel, i.distinct_keys, i.clustering_factor, i.last_analyzed index_last_analyzed, tb.last_analyzed table_last_analyzed,
       ts.stale_stats table_stale,
       ROUND(100 * (m.inserts + m.updates + m.deletes) / NULLIF(tb.num_rows, 0), 1) table_changed_pct,
       xs.stale_stats index_stale,
       CASE WHEN po.object_name IS NOT NULL THEN 'YES' ELSE '' END AS used_in_plan
FROM tabs t
JOIN dba_tables tb ON tb.owner = t.owner AND tb.table_name = t.table_name
LEFT JOIN dba_indexes i ON i.table_owner = t.owner AND i.table_name = t.table_name
LEFT JOIN dba_tab_statistics ts ON ts.owner = t.owner AND ts.table_name = t.table_name AND ts.object_type = 'TABLE'
LEFT JOIN dba_ind_statistics xs ON xs.owner = i.owner AND xs.index_name = i.index_name AND xs.object_type = 'INDEX'
LEFT JOIN dba_tab_modifications m ON m.table_owner = t.owner AND m.table_name = t.table_name AND m.partition_name IS NULL
LEFT JOIN plan_objs po ON po.owner = i.owner AND po.object_name = i.index_name AND po.object_type LIKE 'INDEX%'
ORDER BY t.owner, t.table_name, i.index_name
"""

LOOKUP_HELP = ("Everything the database remembers about one SQL ID: the full text, each child cursor with its plan hash value (PHV), how many times it ran "
               "and what one run costs, which events it waited on in the chosen window, and its execution plan. A SQL that is no longer in memory "
               "(aged out of the shared pool) cannot be shown: look for it in AWR instead (Historical playbook).")

SQL_LOOKUP["sql"] = LOOKUP_CHILDREN
