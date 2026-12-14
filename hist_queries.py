"""History (past analysis) queries: AWR, ASH history and the data dictionary, for "it was fast before and is slow now".

Every query runs INSIDE the chosen database (its own service) because a PDB keeps its own AWR (its own DBID); the DBID is taken from
SYS_CONTEXT('USERENV','CON_DBID'). Binds:  :p_from/:p_to  = the problem period,  :b_from/:b_to  = the baseline (good) period,
:s_from/:s_to = the span that covers both,  :sql_id,  :inst (0 = all instances),  :min_execs.
All times are DATABASE time. Timestamp-with-time-zone columns are CAST to TIMESTAMP (see the ASH time-zone gotcha in the Wait Event playbook).
Diagnostics Pack note: dba_hist_* and the ASH views need the Diagnostics Pack licence on Enterprise Edition (free on the lab's Free edition).
Source in the playbooks: Oracle_Historical_Analysis_Playbook.sql, Oracle_Wait_Event_Playbook.sql.
"""

DBID = "TO_NUMBER(SYS_CONTEXT('USERENV', 'CON_DBID'))"
SNAP_JOIN = "JOIN dba_hist_snapshot sn ON sn.snap_id = s.snap_id AND sn.dbid = s.dbid AND sn.instance_number = s.instance_number"
SNAP_SPAN = "sn.end_interval_time > :s_from AND sn.begin_interval_time < :s_to"
INST_S = "(:inst = 0 OR s.instance_number = :inst)"

# ASH: only the analysed span is read (:s_from/:s_to are inside the CTE, so the whole ASH history is never materialized). The AWR copy (one sample in ten, so weight 10 seconds) for the past, plus the in-memory ASH (every second, weight 1) for what AWR has not captured yet.
ASH_ALL = f"""ash AS (
  SELECT /*+ MATERIALIZE */ h.sample_time, h.instance_number inst, h.session_state, NVL(h.event, 'ON CPU') event, NVL(h.wait_class, 'CPU') wait_class,
         h.sql_id, h.sql_plan_hash_value phv, h.module, h.blocking_session, h.blocking_inst_id, h.current_obj# obj, 10 w
  FROM   dba_hist_active_sess_history h
  WHERE  h.dbid = {DBID} AND h.sample_time >= :s_from AND h.sample_time < :s_to AND h.sample_time < (SELECT NVL(MIN(g.sample_time), SYSDATE) FROM gv$active_session_history g)
  UNION ALL
  SELECT g.sample_time, g.inst_id, g.session_state, NVL(g.event, 'ON CPU'), NVL(g.wait_class, 'CPU'),
         g.sql_id, g.sql_plan_hash_value, g.module, g.blocking_session, g.blocking_inst_id, g.current_obj#, 1
  FROM   gv$active_session_history g WHERE g.sample_time >= :s_from AND g.sample_time < :s_to)"""
IN_P = "a.sample_time >= :p_from AND a.sample_time < :p_to AND (:inst = 0 OR a.inst = :inst)"
IN_B = "a.sample_time >= :b_from AND a.sample_time < :b_to AND (:inst = 0 OR a.inst = :inst)"
SECS_P = "((CAST(:p_to AS DATE) - CAST(:p_from AS DATE)) * 86400)"
SECS_B = "((CAST(:b_to AS DATE) - CAST(:b_from AS DATE)) * 86400)"

# ------------------------------------------------------------------ SQL got slower
REGRESSIONS = {
    "title": "Which SQL got slower?",
    "icon": "📉",
    "section": "Historical playbook 5 (SQL regression)",
    "help": "Compares every SQL in the two periods (from AWR): time per run before and now. times_slower = now / before; extra_secs = the extra time it cost in the "
            "problem period. new_plan_now = YES means a plan hash value (PHV) is running now that was not used before: a plan change. Start with the biggest extra_secs.",
    "needs": [],
    "sql": f"""
WITH x AS (
  SELECT /*+ MATERIALIZE */ s.sql_id, s.plan_hash_value phv,
         CASE WHEN sn.end_interval_time > :b_from AND sn.begin_interval_time < :b_to THEN 'B'
              WHEN sn.end_interval_time > :p_from AND sn.begin_interval_time < :p_to THEN 'P' END per,
         s.executions_delta ex, s.elapsed_time_delta el, s.buffer_gets_delta gets, s.disk_reads_delta rd
  FROM   dba_hist_sqlstat s {SNAP_JOIN}
  WHERE  s.dbid = {DBID} AND s.executions_delta > 0 AND {INST_S}
  AND    ((sn.end_interval_time > :b_from AND sn.begin_interval_time < :b_to) OR (sn.end_interval_time > :p_from AND sn.begin_interval_time < :p_to))),
ph AS (
  SELECT sql_id, phv, MAX(CASE WHEN per = 'B' THEN 1 ELSE 0 END) in_b, MAX(CASE WHEN per = 'P' THEN 1 ELSE 0 END) in_p FROM x GROUP BY sql_id, phv),
pc AS (
  SELECT sql_id, SUM(CASE WHEN in_p = 1 AND in_b = 0 THEN 1 ELSE 0 END) new_plans, SUM(in_b) plans_before, SUM(in_p) plans_now FROM ph GROUP BY sql_id),
a AS (
  SELECT sql_id,
         SUM(CASE WHEN per = 'B' THEN ex END) ex_b, SUM(CASE WHEN per = 'P' THEN ex END) ex_p,
         SUM(CASE WHEN per = 'B' THEN el END) el_b, SUM(CASE WHEN per = 'P' THEN el END) el_p,
         SUM(CASE WHEN per = 'B' THEN gets END) g_b, SUM(CASE WHEN per = 'P' THEN gets END) g_p,
         SUM(CASE WHEN per = 'B' THEN rd END) r_b, SUM(CASE WHEN per = 'P' THEN rd END) r_p
  FROM x WHERE per IS NOT NULL GROUP BY sql_id)
SELECT a.sql_id, a.ex_b execs_before, a.ex_p execs_now,
       ROUND(a.el_b / a.ex_b / 1e6, 3) ela_per_exec_before_s, ROUND(a.el_p / a.ex_p / 1e6, 3) ela_per_exec_now_s,
       ROUND((a.el_p / a.ex_p) / NULLIF(a.el_b / a.ex_b, 0), 1) times_slower,
       ROUND((a.el_p / a.ex_p - a.el_b / a.ex_b) * a.ex_p / 1e6) extra_secs,
       ROUND(a.g_b / a.ex_b) gets_before, ROUND(a.g_p / a.ex_p) gets_now, ROUND(a.r_b / a.ex_b) reads_before, ROUND(a.r_p / a.ex_p) reads_now,
       pc.plans_before, pc.plans_now, CASE WHEN pc.new_plans > 0 THEN 'YES' END new_plan_now,
       (SELECT SUBSTR(DBMS_LOB.SUBSTR(t.sql_text, 100, 1), 1, 100) FROM dba_hist_sqltext t WHERE t.sql_id = a.sql_id AND t.dbid = {DBID} AND ROWNUM = 1) sql_text
FROM   a JOIN pc ON pc.sql_id = a.sql_id
WHERE  a.ex_b >= :min_execs AND a.ex_p >= :min_execs AND a.el_b > 0 AND (a.el_p / a.ex_p) > 1.2 * (a.el_b / a.ex_b)
ORDER  BY extra_secs DESC FETCH FIRST 25 ROWS ONLY""",
}

SQL_HISTORY = {
    "title": "This SQL, snapshot by snapshot",
    "icon": "📈",
    "section": "Historical playbook 5",
    "help": "One row per AWR snapshot (hourly by default): the plan (PHV), how many runs, and the cost of ONE run. A jump in ela_per_exec_s with the same PHV = the data or "
            "the system changed; a jump together with a new PHV = a plan change. gets and reads per run tell you whether the work itself grew.",
    "needs": ["sql_id"],
    "chart": ("SNAP_START", "ELA_PER_EXEC_S"),
    "sql": f"""
SELECT TO_CHAR(sn.begin_interval_time, 'YYYY-MM-DD HH24:MI') snap_start, s.instance_number inst_id, s.plan_hash_value phv, s.executions_delta execs,
       ROUND(s.elapsed_time_delta / NULLIF(s.executions_delta, 0) / 1e6, 3) ela_per_exec_s,
       ROUND(s.cpu_time_delta / NULLIF(s.executions_delta, 0) / 1e6, 3) cpu_per_exec_s,
       ROUND(s.iowait_delta / NULLIF(s.executions_delta, 0) / 1e6, 3) io_per_exec_s,
       ROUND(s.buffer_gets_delta / NULLIF(s.executions_delta, 0)) gets_per_exec,
       ROUND(s.disk_reads_delta / NULLIF(s.executions_delta, 0)) reads_per_exec,
       ROUND(s.rows_processed_delta / NULLIF(s.executions_delta, 0)) rows_per_exec,
       ROUND(s.elapsed_time_delta / 1e6, 1) total_ela_s, s.parsing_schema_name
FROM   dba_hist_sqlstat s {SNAP_JOIN}
WHERE  s.sql_id = :sql_id AND s.dbid = {DBID} AND {SNAP_SPAN} AND {INST_S}
ORDER  BY sn.begin_interval_time, s.instance_number""",
}

PLANS_USED = {
    "title": "Plans this SQL used (with the plan text)",
    "icon": "🔀",
    "section": "Historical playbook 5",
    "help": "One row per plan hash value (PHV) over the whole span: when it was first and last seen, and what one run cost with that plan. The plan text of each PHV "
            "(from AWR) is below, so you can compare the good plan with the bad one line by line.",
    "needs": ["sql_id"],
    "special": "plans",
    "sql": f"""
SELECT s.plan_hash_value phv, TO_CHAR(MIN(sn.begin_interval_time), 'YYYY-MM-DD HH24:MI') first_seen, TO_CHAR(MAX(sn.end_interval_time), 'YYYY-MM-DD HH24:MI') last_seen,
       SUM(s.executions_delta) execs,
       ROUND(SUM(s.elapsed_time_delta) / NULLIF(SUM(s.executions_delta), 0) / 1e6, 3) ela_per_exec_s,
       ROUND(SUM(s.cpu_time_delta) / NULLIF(SUM(s.executions_delta), 0) / 1e6, 3) cpu_per_exec_s,
       ROUND(SUM(s.buffer_gets_delta) / NULLIF(SUM(s.executions_delta), 0)) gets_per_exec,
       ROUND(SUM(s.disk_reads_delta) / NULLIF(SUM(s.executions_delta), 0)) reads_per_exec,
       MIN(s.snap_id) first_snap, MAX(s.snap_id) last_snap
FROM   dba_hist_sqlstat s {SNAP_JOIN}
WHERE  s.sql_id = :sql_id AND s.dbid = {DBID} AND {SNAP_SPAN} AND {INST_S}
GROUP  BY s.plan_hash_value ORDER BY MIN(sn.begin_interval_time)""",
}

# plan text: AWR keeps plans under the CDB's DBID (db_id NULL = this database's default); fall back to the PDB's own DBID
# plans seen in the sessions (ASH, disk copy plus memory): finds a plan even when AWR never captured its statistics or text
PLANS_ASH = f"""
WITH {ASH_ALL}
SELECT a.phv, TO_CHAR(MIN(a.sample_time), 'YYYY-MM-DD HH24:MI') first_seen, TO_CHAR(MAX(a.sample_time), 'YYYY-MM-DD HH24:MI') last_seen, SUM(a.w) ash_secs
FROM   ash a WHERE a.sql_id = :sql_id AND a.phv > 0 AND a.sample_time >= :s_from AND a.sample_time < :s_to AND (:inst = 0 OR a.inst = :inst)
GROUP  BY a.phv ORDER BY MIN(a.sample_time)"""

SQL_TEXT_HIST = f"SELECT DBMS_LOB.SUBSTR(t.sql_text, 4000, 1) sql_text FROM dba_hist_sqltext t WHERE t.sql_id = :sql_id AND t.dbid = {DBID} AND ROWNUM = 1"
SQL_TEXT_MEM = "SELECT DBMS_LOB.SUBSTR(q.sql_fulltext, 4000, 1) sql_text FROM gv$sqlstats q WHERE q.sql_id = :sql_id AND ROWNUM = 1"

# objects a given plan reads that are no longer in the data dictionary (a plan that cannot be pinned any more)
PLAN_MISSING = f"""
SELECT DISTINCT p.object_owner owner, p.object_name, p.object_type FROM dba_hist_sql_plan p
WHERE  p.dbid = {DBID} AND p.sql_id = :sql_id AND p.plan_hash_value = :phv AND p.object_owner IS NOT NULL
AND    (p.object_type LIKE 'INDEX%' OR p.object_type LIKE 'TABLE%')
AND    NOT EXISTS (SELECT 1 FROM dba_objects o WHERE o.owner = p.object_owner AND o.object_name = p.object_name)"""

PLAN_TEXT_SQL = "SELECT plan_table_output FROM TABLE(DBMS_XPLAN.DISPLAY_AWR(:sql_id, :phv, NULL, 'TYPICAL'))"
PLAN_TEXT_SQL_PDB = "SELECT plan_table_output FROM TABLE(DBMS_XPLAN.DISPLAY_AWR(:sql_id, :phv, " + DBID + ", 'TYPICAL'))"

PLAN_CHANGES = {
    "title": "SQLs that used more than one plan",
    "icon": "🔁",
    "section": "Historical playbook 5",
    "help": "Every SQL that ran with two or more plans in the span, ranked by how much worse its worst plan was than its best (per run). The plan that is much worse is the "
            "one to explain: look the SQL up under 'Plans this SQL used'.",
    "needs": [],
    "sql": f"""
WITH x AS (
  SELECT /*+ MATERIALIZE */ s.sql_id, s.plan_hash_value phv, SUM(s.executions_delta) ex, SUM(s.elapsed_time_delta) el, MAX(sn.end_interval_time) last_seen
  FROM   dba_hist_sqlstat s {SNAP_JOIN}
  WHERE  s.dbid = {DBID} AND s.executions_delta > 0 AND {SNAP_SPAN} AND {INST_S}
  GROUP  BY s.sql_id, s.plan_hash_value)
SELECT x.sql_id, COUNT(*) plans, SUM(ex) execs,
       ROUND(MIN(el / ex) / 1e6, 3) best_ela_per_exec_s, ROUND(MAX(el / ex) / 1e6, 3) worst_ela_per_exec_s,
       ROUND(MAX(el / ex) / NULLIF(MIN(el / ex), 0), 1) worst_vs_best,
       (SELECT SUBSTR(DBMS_LOB.SUBSTR(t.sql_text, 100, 1), 1, 100) FROM dba_hist_sqltext t WHERE t.sql_id = x.sql_id AND t.dbid = {DBID} AND ROWNUM = 1) sql_text
FROM   x GROUP BY x.sql_id
HAVING COUNT(*) > 1 AND SUM(ex) >= :min_execs AND MAX(el / ex) >= 10000
ORDER  BY worst_vs_best DESC NULLS LAST FETCH FIRST 25 ROWS ONLY""",
}

SQL_WAITS = {
    "title": "What this SQL waited on: before vs now",
    "icon": "⏱️",
    "section": "Historical playbook 5",
    "help": "The wait events of this SQL in the two periods (ASH; one sample is about one second of the SQL's time). A new event, or a much bigger share of one event, "
            "is the clue: more I/O wait = more blocks read; more CPU = more rows processed; a lock or latch event = something else changed around it.",
    "needs": ["sql_id"],
    "sql": f"""
WITH {ASH_ALL}
SELECT a.event, a.wait_class,
       SUM(CASE WHEN {IN_B} THEN a.w END) secs_before, SUM(CASE WHEN {IN_P} THEN a.w END) secs_now,
       NVL(SUM(CASE WHEN {IN_P} THEN a.w END), 0) - NVL(SUM(CASE WHEN {IN_B} THEN a.w END), 0) delta_secs
FROM   ash a WHERE a.sql_id = :sql_id AND (({IN_B}) OR ({IN_P}))
GROUP  BY a.event, a.wait_class ORDER BY ABS(NVL(SUM(CASE WHEN {IN_P} THEN a.w END), 0) - NVL(SUM(CASE WHEN {IN_B} THEN a.w END), 0)) DESC FETCH FIRST 15 ROWS ONLY""",
}

# ------------------------------------------------------------------ the whole database was slow
def timeline_sql(bucket):
    return f"""
WITH {ASH_ALL}
SELECT TO_CHAR({bucket}, 'YYYY-MM-DD HH24:MI') bucket_start,
       ROUND(SUM(a.w) / :bucket_secs, 2) avg_active_sessions,
       ROUND(SUM(CASE WHEN a.wait_class = 'CPU' THEN a.w END) / :bucket_secs, 2) cpu,
       ROUND(SUM(CASE WHEN a.wait_class = 'User I/O' THEN a.w END) / :bucket_secs, 2) user_io,
       ROUND(SUM(CASE WHEN a.wait_class = 'Concurrency' THEN a.w END) / :bucket_secs, 2) concurrency,
       ROUND(SUM(CASE WHEN a.wait_class = 'Application' THEN a.w END) / :bucket_secs, 2) application_locks,
       ROUND(SUM(CASE WHEN a.wait_class = 'Commit' THEN a.w END) / :bucket_secs, 2) commit_waits,
       ROUND(SUM(CASE WHEN a.wait_class = 'Cluster' THEN a.w END) / :bucket_secs, 2) cluster_waits,
       ROUND(SUM(CASE WHEN a.wait_class NOT IN ('CPU','User I/O','Concurrency','Application','Commit','Cluster','Idle') THEN a.w END) / :bucket_secs, 2) other
FROM   ash a WHERE a.wait_class <> 'Idle' AND a.sample_time >= :s_from AND a.sample_time < :s_to AND (:inst = 0 OR a.inst = :inst)
GROUP  BY {bucket} ORDER BY {bucket}"""

LOAD_TIMELINE = {
    "title": "Load over time (average active sessions)",
    "icon": "🌡️",
    "section": "Historical playbook 5 (load profile)",
    "help": "How busy the database was, bucket by bucket, split by what the sessions were doing. avg_active_sessions above the number of CPUs means work was queuing. "
            "Find the bucket where it climbed, then set the Problem period to that hour and use the other icons.",
    "needs": [],
    "special": "timeline",
    "chart_cols": ["CPU", "USER_IO", "CONCURRENCY", "APPLICATION_LOCKS", "COMMIT_WAITS", "CLUSTER_WAITS", "OTHER"],
    "sql": "",
}

WAIT_COMPARE = {
    "title": "Wait events: before vs now",
    "icon": "⚖️",
    "section": "Historical playbook 5",
    "help": "The whole database, both periods side by side, as average active sessions (seconds divided by the length of the period, so periods of different length compare fairly). "
            "The biggest delta is what changed. ON CPU is not a wait: sessions were running.",
    "needs": [],
    "sql": f"""
WITH {ASH_ALL},
t AS (
  SELECT a.event, a.wait_class,
         SUM(CASE WHEN {IN_B} THEN a.w END) / {SECS_B} aas_before, SUM(CASE WHEN {IN_P} THEN a.w END) / {SECS_P} aas_now
  FROM   ash a WHERE a.wait_class <> 'Idle' AND (({IN_B}) OR ({IN_P})) GROUP BY a.event, a.wait_class)
SELECT event, wait_class, ROUND(NVL(aas_before, 0), 2) aas_before, ROUND(NVL(aas_now, 0), 2) aas_now, ROUND(NVL(aas_now, 0) - NVL(aas_before, 0), 2) delta
FROM   t ORDER BY ABS(NVL(aas_now, 0) - NVL(aas_before, 0)) DESC FETCH FIRST 15 ROWS ONLY""",
}

TOP_SQL_COMPARE = {
    "title": "Top SQL: before vs now",
    "icon": "🥇",
    "section": "Historical playbook 5",
    "help": "Each SQL's share of the database's time (average active sessions) in the two periods, biggest increase first. new_in_problem = YES means it was not running at all "
            "in the baseline: a new workload (a deployment, a new report, a job that moved).",
    "needs": [],
    "sql": f"""
WITH {ASH_ALL},
t AS (
  SELECT a.sql_id, SUM(CASE WHEN {IN_B} THEN a.w END) / {SECS_B} aas_before, SUM(CASE WHEN {IN_P} THEN a.w END) / {SECS_P} aas_now,
         MIN(a.module) module, MAX(a.phv) keep (DENSE_RANK LAST ORDER BY a.sample_time) latest_phv
  FROM   ash a WHERE a.sql_id IS NOT NULL AND (({IN_B}) OR ({IN_P})) GROUP BY a.sql_id)
SELECT t.sql_id, ROUND(NVL(aas_before, 0), 2) aas_before, ROUND(NVL(aas_now, 0), 2) aas_now, ROUND(NVL(aas_now, 0) - NVL(aas_before, 0), 2) delta,
       CASE WHEN NVL(aas_before, 0) = 0 THEN 'YES' END new_in_problem, t.module, t.latest_phv,
       (SELECT SUBSTR(DBMS_LOB.SUBSTR(x.sql_text, 100, 1), 1, 100) FROM dba_hist_sqltext x WHERE x.sql_id = t.sql_id AND x.dbid = {DBID} AND ROWNUM = 1) sql_text
FROM   t ORDER BY (NVL(aas_now, 0) - NVL(aas_before, 0)) DESC FETCH FIRST 15 ROWS ONLY""",
}

TOP_SQL_PERIOD = {
    "title": "Top SQL in the problem period",
    "icon": "🔥",
    "section": "Historical playbook 5",
    "help": "What the database was running during the problem period (ASH): each SQL's seconds, share, main event and application module. Works for any period still in AWR, "
            "also hours or days ago, to about 10-second accuracy.",
    "needs": [],
    "sql": f"""
WITH {ASH_ALL},
g AS (
  SELECT a.sql_id, a.event, NVL(a.module, '-') module, SUM(a.w) secs, MAX(a.phv) phv FROM ash a WHERE a.sql_id IS NOT NULL AND {IN_P} GROUP BY a.sql_id, a.event, NVL(a.module, '-')),
t AS (
  SELECT sql_id, SUM(secs) db_secs, MAX(event) KEEP (DENSE_RANK FIRST ORDER BY secs DESC) top_event, MAX(module) KEEP (DENSE_RANK FIRST ORDER BY secs DESC) module,
         MAX(phv) latest_phv FROM g GROUP BY sql_id),
top15 AS (
  SELECT t.sql_id, t.db_secs, ROUND(100 * RATIO_TO_REPORT(t.db_secs) OVER (), 1) pct_of_db_time, t.top_event, t.module, t.latest_phv
  FROM   t ORDER BY t.db_secs DESC FETCH FIRST 15 ROWS ONLY)
SELECT i.sql_id, i.db_secs, i.pct_of_db_time, i.top_event, i.module, i.latest_phv,
       (SELECT SUBSTR(DBMS_LOB.SUBSTR(x.sql_text, 100, 1), 1, 100) FROM dba_hist_sqltext x WHERE x.sql_id = i.sql_id AND x.dbid = {DBID} AND ROWNUM = 1) sql_text
FROM   top15 i ORDER BY i.db_secs DESC""",
}

MODULE_COMPARE = {
    "title": "Which application was busy: before vs now",
    "icon": "🧩",
    "section": "Historical playbook 5",
    "help": "Load by application module (and database user), both periods, as average active sessions. A module that is new or much bigger now points at the application or job that changed.",
    "needs": [],
    "sql": f"""
WITH {ASH_ALL},
t AS (
  SELECT NVL(a.module, '(no module)') module, SUM(CASE WHEN {IN_B} THEN a.w END) / {SECS_B} aas_before, SUM(CASE WHEN {IN_P} THEN a.w END) / {SECS_P} aas_now
  FROM   ash a WHERE a.wait_class <> 'Idle' AND (({IN_B}) OR ({IN_P})) GROUP BY NVL(a.module, '(no module)'))
SELECT module, ROUND(NVL(aas_before, 0), 2) aas_before, ROUND(NVL(aas_now, 0), 2) aas_now, ROUND(NVL(aas_now, 0) - NVL(aas_before, 0), 2) delta
FROM   t ORDER BY ABS(NVL(aas_now, 0) - NVL(aas_before, 0)) DESC FETCH FIRST 15 ROWS ONLY""",
}

# lock and contention waits as the sessions sampled them (ASH), per event: to compare with the exact AWR counters
LOCK_EVENTS = ("(a.wait_class IN ('Application', 'Concurrency', 'Cluster') OR a.event LIKE 'enq:%' "
               "OR a.event IN ('buffer busy waits', 'read by other session', 'library cache lock', 'library cache pin', 'row cache lock'))")
LOCK_ASH_BY_EVENT = f"""
WITH {ASH_ALL}
SELECT a.event, SUM(a.w) ash_secs, SUM(CASE WHEN a.blocking_session IS NOT NULL THEN a.w END) ash_secs_with_blocker, COUNT(*) samples
FROM   ash a WHERE {IN_P} AND {LOCK_EVENTS} AND a.wait_class <> 'Idle'
GROUP  BY a.event ORDER BY SUM(a.w) DESC"""

PAST_BLOCKING = {
    "title": "Who blocked whom in the problem period",
    "icon": "⛓️",
    "section": "Wait Event playbook 6",
    "help": "Sessions that waited on someone else in the problem period (ASH), grouped by the blocker (instance:sid), the event, the module and the locked object. "
            "db_secs is how long they waited in total. The blocker's own identity at that time is gone with the session; use its SQL ID and module to find the application.",
    "needs": [],
    "sql": f"""
WITH {ASH_ALL},
t AS (
  SELECT a.inst, a.blocking_inst_id || ':' || a.blocking_session blocker, a.event, a.module, a.sql_id, MAX(a.obj) obj, SUM(a.w) db_secs,
         TO_CHAR(MIN(a.sample_time), 'MM-DD HH24:MI:SS') first_seen, TO_CHAR(MAX(a.sample_time), 'MM-DD HH24:MI:SS') last_seen
  FROM   ash a WHERE a.blocking_session IS NOT NULL AND {IN_P}
  GROUP  BY a.inst, a.blocking_inst_id, a.blocking_session, a.event, a.module, a.sql_id)
SELECT t.inst inst_id, t.blocker, t.event, t.module, t.sql_id, o.object_name locked_object, t.db_secs, t.first_seen, t.last_seen
FROM   t LEFT JOIN dba_objects o ON o.object_id = t.obj
ORDER  BY t.db_secs DESC FETCH FIRST 50 ROWS ONLY""",
}

# ------------------------------------------------------------------ what changed
NOT_ORACLE = "JOIN dba_users u ON u.username = o.owner AND u.oracle_maintained = 'N'"

CHANGE_TIMELINE = {
    "title": "Everything that changed (one timeline)",
    "icon": "🧾",
    "section": "Historical playbook 5 (what changed)",
    "help": "Changes between the start of the baseline and the end of the problem period, newest first: object DDL (tables, indexes, packages), statistics gathers, "
            "instance restarts, SQL plan baselines and profiles, patches. Read down from the problem start: what changed just before the slowness began?",
    "needs": [],
    "sql": f"""
SELECT * FROM (
  SELECT CAST(o.last_ddl_time AS TIMESTAMP) changed_at, 'DDL' kind, o.owner || '.' || o.object_name || ' (' || o.object_type || ', ' || o.status || ')' detail
  FROM   dba_objects o {NOT_ORACLE} WHERE o.object_name NOT LIKE 'BIN$%' AND o.last_ddl_time >= :s_from AND o.last_ddl_time < :s_to
  UNION ALL
  SELECT CAST(p.start_time AS TIMESTAMP), 'STATS', p.operation || ' on ' || NVL(p.target, 'database') || ' (' || p.status || ')'
  FROM   dba_optstat_operations p WHERE CAST(p.start_time AS TIMESTAMP) >= :s_from AND CAST(p.start_time AS TIMESTAMP) < :s_to AND p.operation NOT LIKE 'purge%'
  UNION ALL
  SELECT CAST(sn.startup_time AS TIMESTAMP), 'RESTART', 'instance ' || sn.instance_number || ' started'
  FROM   (SELECT DISTINCT instance_number, startup_time FROM dba_hist_snapshot WHERE dbid = {DBID}) sn
  WHERE  sn.startup_time >= :s_from AND sn.startup_time < :s_to
  UNION ALL
  SELECT CAST(b.created AS TIMESTAMP), 'SQL BASELINE', b.sql_handle || ' ' || b.plan_name || ' enabled=' || b.enabled || ' accepted=' || b.accepted || ' origin=' || b.origin
  FROM   dba_sql_plan_baselines b WHERE CAST(b.created AS TIMESTAMP) >= :s_from AND CAST(b.created AS TIMESTAMP) < :s_to
  UNION ALL
  SELECT CAST(f.created AS TIMESTAMP), 'SQL PROFILE', f.name || ' (' || f.status || ')'
  FROM   dba_sql_profiles f WHERE CAST(f.created AS TIMESTAMP) >= :s_from AND CAST(f.created AS TIMESTAMP) < :s_to
  UNION ALL
  SELECT CAST(r.action_time AS TIMESTAMP), 'PATCH', r.action || ' patch ' || r.patch_id || ' ' || r.status || ' ' || SUBSTR(r.description, 1, 80)
  FROM   dba_registry_sqlpatch r WHERE CAST(r.action_time AS TIMESTAMP) >= :s_from AND CAST(r.action_time AS TIMESTAMP) < :s_to)
ORDER BY changed_at DESC FETCH FIRST 150 ROWS ONLY""",
}

DDL_CHANGES = {
    "title": "Objects changed (DDL)",
    "icon": "🏗️",
    "section": "Historical playbook 5 (what changed)",
    "help": "Application objects whose definition changed in the span (last_ddl_time): a new or rebuilt index, an altered table, a recompiled package. INVALID is worth a look. "
            "Oracle's own schemas are left out.",
    "needs": [],
    "sql": f"""
SELECT o.owner, o.object_name, o.object_type, o.status, TO_CHAR(o.created, 'YYYY-MM-DD HH24:MI') created, TO_CHAR(o.last_ddl_time, 'YYYY-MM-DD HH24:MI:SS') last_ddl_time
FROM   dba_objects o {NOT_ORACLE}
WHERE  o.object_name NOT LIKE 'BIN$%' AND o.last_ddl_time >= :s_from AND o.last_ddl_time < :s_to
ORDER  BY o.last_ddl_time DESC FETCH FIRST 100 ROWS ONLY""",
}

STATS_OPERATIONS = {
    "title": "Statistics gathers",
    "icon": "📊",
    "section": "Historical playbook 5 (what changed)",
    "help": "Every statistics operation in the span (the nightly auto task and manual gathers). New statistics are a classic reason a plan changes: after a gather the optimizer "
            "may choose differently. Compare the time of a gather with the time the slowness started.",
    "needs": [],
    "sql": """
SELECT p.operation, p.target, p.status, TO_CHAR(CAST(p.start_time AS TIMESTAMP), 'YYYY-MM-DD HH24:MI:SS') started,
       ROUND((CAST(p.end_time AS DATE) - CAST(p.start_time AS DATE)) * 86400) secs
FROM   dba_optstat_operations p
WHERE  CAST(p.start_time AS TIMESTAMP) >= :s_from AND CAST(p.start_time AS TIMESTAMP) < :s_to AND p.operation NOT LIKE 'purge%'
ORDER  BY p.start_time DESC FETCH FIRST 100 ROWS ONLY""",
}

STATS_TABLES = {
    "title": "Tables whose statistics changed",
    "icon": "🗂️",
    "section": "Historical playbook 5 (what changed)",
    "help": "Application tables that got new optimizer statistics in the span, with the time. If the slow SQL reads one of these tables, its plan may have changed because of this.",
    "needs": [],
    "sql": f"""
SELECT h.owner, h.table_name, COUNT(*) versions, TO_CHAR(MAX(CAST(h.stats_update_time AS TIMESTAMP)), 'YYYY-MM-DD HH24:MI:SS') last_gathered
FROM   dba_tab_stats_history h JOIN dba_users u ON u.username = h.owner AND u.oracle_maintained = 'N'
WHERE  CAST(h.stats_update_time AS TIMESTAMP) >= :s_from AND CAST(h.stats_update_time AS TIMESTAMP) < :s_to
GROUP  BY h.owner, h.table_name ORDER BY MAX(h.stats_update_time) DESC FETCH FIRST 100 ROWS ONLY""",
}

PARAM_CHANGES = {
    "title": "Parameters that changed",
    "icon": "🎛️",
    "section": "Historical playbook 5 (what changed)",
    "help": "Initialization parameters whose value differs from the previous snapshot, with the snapshot where the new value was first seen (the exact moment is somewhere in the "
            "hour before). Optimizer and memory parameters are the usual suspects.",
    "needs": [],
    "sql": f"""
WITH p AS (
  SELECT sn.begin_interval_time snap_time, h.instance_number, h.parameter_name, h.value,
         LAG(h.value) OVER (PARTITION BY h.instance_number, h.parameter_hash ORDER BY h.snap_id) prev_value
  FROM   dba_hist_parameter h JOIN dba_hist_snapshot sn ON sn.snap_id = h.snap_id AND sn.dbid = h.dbid AND sn.instance_number = h.instance_number
  WHERE  h.dbid = {DBID} AND sn.begin_interval_time >= :s_from - INTERVAL '1' DAY AND sn.begin_interval_time < :s_to)
SELECT TO_CHAR(snap_time, 'YYYY-MM-DD HH24:MI') first_seen_at, instance_number inst_id, parameter_name, prev_value old_value, value new_value
FROM   p WHERE snap_time >= :s_from AND NVL(value, '~') <> NVL(prev_value, '~') AND prev_value IS NOT NULL
ORDER  BY snap_time DESC, parameter_name FETCH FIRST 100 ROWS ONLY""",
}

RESTARTS_PATCHES = {
    "title": "Restarts and patches",
    "icon": "🔄",
    "section": "Historical playbook 5 (what changed)",
    "help": "Instance startups seen in the AWR snapshots in the span, and any SQL patches applied. A restart empties the shared pool and the cache: the first runs afterwards are slow "
            "and plans are re-chosen from scratch.",
    "needs": [],
    "sql": f"""
SELECT 'RESTART' kind, TO_CHAR(sn.startup_time, 'YYYY-MM-DD HH24:MI:SS') at_time, 'instance ' || sn.instance_number || ' started' detail
FROM   (SELECT DISTINCT instance_number, startup_time FROM dba_hist_snapshot WHERE dbid = {DBID}) sn
WHERE  sn.startup_time >= :s_from AND sn.startup_time < :s_to
UNION ALL
SELECT 'PATCH', TO_CHAR(CAST(r.action_time AS TIMESTAMP), 'YYYY-MM-DD HH24:MI:SS'), r.action || ' ' || r.patch_id || ' ' || r.status || ' ' || SUBSTR(r.description, 1, 80)
FROM   dba_registry_sqlpatch r WHERE CAST(r.action_time AS TIMESTAMP) >= :s_from AND CAST(r.action_time AS TIMESTAMP) < :s_to
ORDER  BY 2 DESC""",
}

PLAN_CONTROLS = {
    "title": "SQL plan baselines and profiles",
    "icon": "📌",
    "section": "Historical playbook 5 (what changed)",
    "help": "Plan controls that exist in the database (created in the span, or all of them if you widen it): SQL plan baselines and SQL profiles. A baseline that is enabled and "
            "accepted pins the plan; one missing after a change explains why a plan moved.",
    "needs": [],
    "sql": """
SELECT 'BASELINE' kind, b.sql_handle name, b.plan_name detail, 'enabled=' || b.enabled || ' accepted=' || b.accepted || ' fixed=' || b.fixed status,
       TO_CHAR(b.created, 'YYYY-MM-DD HH24:MI') created, SUBSTR(DBMS_LOB.SUBSTR(b.sql_text, 80, 1), 1, 80) sql_text
FROM   dba_sql_plan_baselines b
UNION ALL
SELECT 'PROFILE', f.name, f.category, f.status, TO_CHAR(f.created, 'YYYY-MM-DD HH24:MI'), SUBSTR(DBMS_LOB.SUBSTR(f.sql_text, 80, 1), 1, 80) FROM dba_sql_profiles f
ORDER  BY 5 DESC FETCH FIRST 100 ROWS ONLY""",
}

CATEGORIES = {
    "SQL slower than before": {"top": REGRESSIONS, "others": [SQL_HISTORY, PLANS_USED, PLAN_CHANGES, SQL_WAITS]},
    "Database slow at a time": {"top": LOAD_TIMELINE, "others": [WAIT_COMPARE, TOP_SQL_PERIOD, TOP_SQL_COMPARE, MODULE_COMPARE, PAST_BLOCKING]},
    "What changed": {"top": CHANGE_TIMELINE, "others": [DDL_CHANGES, STATS_OPERATIONS, STATS_TABLES, PARAM_CHANGES, RESTARTS_PATCHES, PLAN_CONTROLS]},
}
