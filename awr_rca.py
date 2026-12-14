"""AWR analysis and root-cause engine for the History section.

Two periods (baseline = fine, problem = slow) are mapped to AWR snapshot boundaries. Everything is computed from AWR counters between the two boundary snapshots:
  load profile      dba_hist_sysstat, dba_hist_sys_time_model (DB time, DB CPU)          per second
  waits             dba_hist_system_event (time waited, waits)                           average active sessions by event and class, average latency
  SQL               dba_hist_sqlstat (elapsed, executions, gets, reads, plans)           the SQL ordered by change in database time
  environment       dba_objects, dba_optstat_operations, dba_hist_parameter, dba_hist_snapshot (restarts), baselines, profiles
  capacity          dba_hist_osstat NUM_CPUS
A rule set turns these into ranked findings: evidence (the numbers), likely cause, next step. No sampling is involved except where noted.
Runs inside the chosen database (a PDB has its own AWR and DBID). All times are database time. Needs the Diagnostics Pack licence on Enterprise Edition.
"""
import datetime as dt

import ora_common as oc

DBID = "TO_NUMBER(SYS_CONTEXT('USERENV', 'CON_DBID'))"

SNAPS_SQL = f"""
SELECT sn.snap_id, TO_CHAR(MIN(sn.begin_interval_time), 'YYYY-MM-DD HH24:MI:SS') begin_time, TO_CHAR(MAX(sn.end_interval_time), 'YYYY-MM-DD HH24:MI:SS') end_time,
       COUNT(DISTINCT sn.startup_time) startups, TO_CHAR(MAX(sn.startup_time), 'YYYY-MM-DD HH24:MI:SS') startup_time
FROM   dba_hist_snapshot sn WHERE sn.dbid = {DBID} GROUP BY sn.snap_id ORDER BY sn.snap_id"""

TREND_SQL = f"""
WITH t AS (
  SELECT sn.snap_id, sn.end_interval_time et, sn.startup_time su, tm.stat_name, tm.value,
         LAG(tm.value) OVER (PARTITION BY tm.instance_number, tm.stat_name ORDER BY tm.snap_id) pv,
         LAG(sn.end_interval_time) OVER (PARTITION BY tm.instance_number, tm.stat_name ORDER BY tm.snap_id) pt,
         LAG(sn.startup_time) OVER (PARTITION BY tm.instance_number, tm.stat_name ORDER BY tm.snap_id) ps
  FROM   dba_hist_sys_time_model tm JOIN dba_hist_snapshot sn ON sn.snap_id = tm.snap_id AND sn.dbid = tm.dbid AND sn.instance_number = tm.instance_number
  WHERE  tm.dbid = {DBID} AND tm.stat_name IN ('DB time', 'DB CPU') AND (:inst = 0 OR tm.instance_number = :inst))
SELECT snap_id, TO_CHAR(MAX(et), 'YYYY-MM-DD HH24:MI:SS') snap_time,
       ROUND(SUM(CASE WHEN stat_name = 'DB time' THEN value - pv END) / 1e6 / NULLIF(MAX((CAST(et AS DATE) - CAST(pt AS DATE)) * 86400), 0), 2) aas,
       ROUND(SUM(CASE WHEN stat_name = 'DB CPU' THEN value - pv END) / 1e6 / NULLIF(MAX((CAST(et AS DATE) - CAST(pt AS DATE)) * 86400), 0), 2) cpu
FROM   t WHERE pv IS NOT NULL AND ps = su AND value >= pv GROUP BY snap_id ORDER BY snap_id"""

SYSSTATS = ["user calls", "execute count", "parse count (total)", "parse count (hard)", "session logical reads", "physical reads", "physical reads direct",
            "physical read total IO requests", "physical read total bytes", "physical write total bytes", "redo size", "user commits", "user rollbacks",
            "db block changes", "logons cumulative", "bytes sent via SQL*Net to client",
            "enqueue deadlocks", "enqueue waits", "enqueue timeouts", "enqueue requests"]
TIMEMODEL = ["DB time", "DB CPU", "sql execute elapsed time", "parse time elapsed", "hard parse elapsed time", "PL/SQL execution elapsed time"]
_IN = lambda names: ", ".join("'" + n + "'" for n in names)

STATS_SQL = f"""
WITH v AS (
  SELECT stat_name name, instance_number inst, snap_id, value FROM dba_hist_sysstat WHERE dbid = {DBID} AND snap_id IN (:bs, :es) AND stat_name IN ({_IN(SYSSTATS)})
  UNION ALL
  SELECT stat_name, instance_number, snap_id, value FROM dba_hist_sys_time_model WHERE dbid = {DBID} AND snap_id IN (:bs, :es) AND stat_name IN ({_IN(TIMEMODEL)})),
d AS (
  SELECT name, inst, MAX(CASE WHEN snap_id = :es THEN value END) - NVL(MAX(CASE WHEN snap_id = :bs THEN value END), 0) delta FROM v GROUP BY name, inst)
SELECT name, SUM(delta) delta FROM d WHERE (:inst = 0 OR inst = :inst) GROUP BY name"""

EVENTS_SQL = f"""
WITH v AS (
  SELECT event_name, wait_class, instance_number inst, snap_id, total_waits tw, time_waited_micro tm FROM dba_hist_system_event
  WHERE  dbid = {DBID} AND snap_id IN (:bs, :es) AND wait_class <> 'Idle'),
d AS (
  SELECT event_name, wait_class, inst,
         MAX(CASE WHEN snap_id = :es THEN tw END) - NVL(MAX(CASE WHEN snap_id = :bs THEN tw END), 0) w,
         MAX(CASE WHEN snap_id = :es THEN tm END) - NVL(MAX(CASE WHEN snap_id = :bs THEN tm END), 0) micro
  FROM v GROUP BY event_name, wait_class, inst)
SELECT event_name event, wait_class, SUM(w) waits, SUM(micro) micro FROM d WHERE (:inst = 0 OR inst = :inst)
GROUP BY event_name, wait_class HAVING SUM(micro) > 0"""

ENQ_SQL = f"""
WITH v AS (
  SELECT eq_type, req_reason, instance_number inst, snap_id, "TOTAL_REQ#" r, "TOTAL_WAIT#" w, cum_wait_time ms FROM dba_hist_enqueue_stat
  WHERE  dbid = {DBID} AND snap_id IN (:bs, :es)),
d AS (
  SELECT eq_type, req_reason, inst,
         MAX(CASE WHEN snap_id = :es THEN r END) - NVL(MAX(CASE WHEN snap_id = :bs THEN r END), 0) reqs,
         MAX(CASE WHEN snap_id = :es THEN w END) - NVL(MAX(CASE WHEN snap_id = :bs THEN w END), 0) waits,
         MAX(CASE WHEN snap_id = :es THEN ms END) - NVL(MAX(CASE WHEN snap_id = :bs THEN ms END), 0) ms
  FROM v GROUP BY eq_type, req_reason, inst)
SELECT eq_type, req_reason, SUM(reqs) requests, SUM(waits) waits, SUM(ms) wait_ms FROM d WHERE (:inst = 0 OR inst = :inst)
GROUP BY eq_type, req_reason HAVING SUM(waits) > 0 ORDER BY SUM(ms) DESC FETCH FIRST 15 ROWS ONLY"""

# the alert log records every ALTER SYSTEM (also the ones made and undone between two snapshots) and deadlocks. Needs SELECT on v$diag_alert_ext.
ALERT_SQL = """
SELECT TO_CHAR(CAST(originating_timestamp AS TIMESTAMP), 'YYYY-MM-DD HH24:MI:SS') at_time, con_id, SUBSTR(message_text, 1, 400) msg
FROM   v$diag_alert_ext
WHERE  CAST(originating_timestamp AS TIMESTAMP) >= :s_from AND CAST(originating_timestamp AS TIMESTAMP) < :s_to
AND    (message_text LIKE '%ALTER SYSTEM SET%' OR message_text LIKE '%ALTER SYSTEM RESET%' OR message_text LIKE '%ORA-00060%')
ORDER  BY originating_timestamp FETCH FIRST 300 ROWS ONLY"""
ALERT_GRANT = "GRANT SELECT ON sys.v_$diag_alert_ext TO c##pymon CONTAINER = ALL;   -- run once as SYS; use your monitoring account name"

# objects that the plans of the BASELINE period used and that no longer exist: the signature of a dropped (or renamed) index or table. The data dictionary does not record
# what kind of DDL happened, but AWR remembers the plan text, so the missing object name is the proof.
MISSING_SQL = f"""
SELECT p.object_owner owner, p.object_name, p.object_type, COUNT(DISTINCT p.sql_id) sqls, MIN(p.sql_id) sample_sql
FROM   dba_hist_sql_plan p JOIN dba_users u ON u.username = p.object_owner AND u.oracle_maintained = 'N'
WHERE  p.dbid = {DBID} AND (p.object_type LIKE 'INDEX%' OR p.object_type LIKE 'TABLE%')
AND    p.object_name NOT LIKE 'SYS\\_TEMP%' ESCAPE '\\' AND p.object_name NOT LIKE 'BIN$%'
AND    p.sql_id IN (SELECT s.sql_id FROM dba_hist_sqlstat s WHERE s.dbid = {DBID} AND s.snap_id > :b_bs AND s.snap_id <= :b_es)
AND    NOT EXISTS (SELECT 1 FROM dba_objects o WHERE o.owner = p.object_owner AND o.object_name = p.object_name)
GROUP  BY p.object_owner, p.object_name, p.object_type ORDER BY COUNT(DISTINCT p.sql_id) DESC FETCH FIRST 10 ROWS ONLY"""

CPUS_SQL = f"SELECT SUM(value) cpus FROM dba_hist_osstat WHERE dbid = {DBID} AND snap_id = :es AND stat_name = 'NUM_CPUS' AND (:inst = 0 OR instance_number = :inst)"

SQLCMP_SQL = f"""
WITH x AS (
  SELECT /*+ MATERIALIZE */ s.sql_id, s.plan_hash_value phv, s.module,
         CASE WHEN s.snap_id > :b_bs AND s.snap_id <= :b_es THEN 'B' WHEN s.snap_id > :p_bs AND s.snap_id <= :p_es THEN 'P' END per,
         s.executions_delta ex, s.elapsed_time_delta el, s.cpu_time_delta cpu, s.iowait_delta io, s.buffer_gets_delta gets, s.disk_reads_delta rd
  FROM   dba_hist_sqlstat s
  WHERE  s.dbid = {DBID} AND (:inst = 0 OR s.instance_number = :inst)
  AND    ((s.snap_id > :b_bs AND s.snap_id <= :b_es) OR (s.snap_id > :p_bs AND s.snap_id <= :p_es))),
ph AS (SELECT sql_id, phv, MAX(CASE WHEN per = 'B' THEN 1 ELSE 0 END) in_b, MAX(CASE WHEN per = 'P' THEN 1 ELSE 0 END) in_p FROM x GROUP BY sql_id, phv),
pc AS (SELECT sql_id, SUM(CASE WHEN in_p = 1 AND in_b = 0 THEN 1 ELSE 0 END) new_plans, SUM(in_b) plans_b, SUM(in_p) plans_p FROM ph GROUP BY sql_id),
a AS (
  SELECT sql_id, MAX(module) module,
         SUM(CASE WHEN per = 'B' THEN ex END) ex_b, SUM(CASE WHEN per = 'P' THEN ex END) ex_p,
         SUM(CASE WHEN per = 'B' THEN el END) el_b, SUM(CASE WHEN per = 'P' THEN el END) el_p,
         SUM(CASE WHEN per = 'B' THEN cpu END) cpu_b, SUM(CASE WHEN per = 'P' THEN cpu END) cpu_p,
         SUM(CASE WHEN per = 'B' THEN gets END) g_b, SUM(CASE WHEN per = 'P' THEN gets END) g_p,
         SUM(CASE WHEN per = 'B' THEN rd END) r_b, SUM(CASE WHEN per = 'P' THEN rd END) r_p
  FROM x WHERE per IS NOT NULL GROUP BY sql_id),
top AS (
  SELECT a.*, NVL(el_p, 0) / 1e6 / :secs_p - NVL(el_b, 0) / 1e6 / :secs_b d_aas FROM a ORDER BY d_aas DESC FETCH FIRST 15 ROWS ONLY)
SELECT t.sql_id, t.module, ROUND(NVL(t.el_b, 0) / 1e6 / :secs_b, 3) aas_before, ROUND(NVL(t.el_p, 0) / 1e6 / :secs_p, 3) aas_now, ROUND(t.d_aas, 3) aas_change,
       NVL(t.ex_b, 0) execs_before, NVL(t.ex_p, 0) execs_now,
       ROUND(t.el_b / NULLIF(t.ex_b, 0) / 1e6, 4) ela_per_exec_before_s, ROUND(t.el_p / NULLIF(t.ex_p, 0) / 1e6, 4) ela_per_exec_now_s,
       ROUND(t.g_b / NULLIF(t.ex_b, 0)) gets_per_exec_before, ROUND(t.g_p / NULLIF(t.ex_p, 0)) gets_per_exec_now,
       ROUND(t.r_b / NULLIF(t.ex_b, 0)) reads_per_exec_before, ROUND(t.r_p / NULLIF(t.ex_p, 0)) reads_per_exec_now,
       NVL(pc.plans_b, 0) plans_before, NVL(pc.plans_p, 0) plans_now, CASE WHEN pc.new_plans > 0 THEN 'YES' END new_plan_now,
       (SELECT SUBSTR(DBMS_LOB.SUBSTR(x.sql_text, 120, 1), 1, 120) FROM dba_hist_sqltext x WHERE x.sql_id = t.sql_id AND x.dbid = {DBID} AND ROWNUM = 1) sql_text
FROM   top t LEFT JOIN pc ON pc.sql_id = t.sql_id ORDER BY t.d_aas DESC"""


# ----------------------------------------------------------------------------- helpers
def T(text):
    """Parse a database timestamp text."""
    text = str(text)
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return dt.datetime.strptime(text, fmt)
        except ValueError:
            pass
    raise ValueError("unexpected timestamp: " + text)


def num(value, default=0.0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def ratio(now, before):
    if before in (None, 0) or before < 1e-9:
        return None
    return now / before


def fmt_x(r):
    if r is None:
        return "n/a"
    return ">100x" if r > 100 else (f"{r:.1f}x" if r < 10 else f"{r:.0f}x")


def list_snapshots(cur):
    return [{"id": int(r["SNAP_ID"]), "begin": T(r["BEGIN_TIME"]), "end": T(r["END_TIME"]), "startups": int(r["STARTUPS"]), "startup": r["STARTUP_TIME"]}
            for r in oc.run_query(cur, SNAPS_SQL)]


def resolve_snapshots(snaps, t_from, t_to):
    """Map a time range to the nearest AWR boundary snapshots (AWR can only answer between two snapshots)."""
    if len(snaps) < 2:
        return None
    bs = min(snaps, key=lambda s: abs((s["end"] - t_from).total_seconds()))
    es = min(snaps, key=lambda s: abs((s["end"] - t_to).total_seconds()))
    if es["id"] <= bs["id"]:
        later = [s for s in snaps if s["id"] > bs["id"]]
        if not later:
            return None
        es = later[0]
    window = [s for s in snaps if bs["id"] <= s["id"] <= es["id"]]
    return {"bs": bs["id"], "es": es["id"], "t0": bs["end"], "t1": es["end"], "secs": (es["end"] - bs["end"]).total_seconds(),
            "restart": len({s["startup"] for s in window}) > 1, "count": es["id"] - bs["id"]}


def _binds(sql, wanted):
    return {k: v for k, v in wanted.items() if f":{k}" in sql}


def period_numbers(cur, period, inst):
    """Per-second load profile, average active sessions by wait class and the wait events, for one resolved period."""
    secs = period["secs"]
    b = {"bs": period["bs"], "es": period["es"], "inst": inst}
    stats = {r["NAME"]: num(r["DELTA"]) for r in oc.run_query(cur, STATS_SQL, _binds(STATS_SQL, b))}
    events = oc.run_query(cur, EVENTS_SQL, _binds(EVENTS_SQL, b))
    cpus = num((oc.run_query(cur, CPUS_SQL, _binds(CPUS_SQL, b)) or [{}])[0].get("CPUS"))
    enq = oc.run_query(cur, ENQ_SQL, _binds(ENQ_SQL, b))
    per_s = {k: v / secs for k, v in stats.items() if k not in TIMEMODEL}
    aas = stats.get("DB time", 0) / 1e6 / secs
    cpu_aas = stats.get("DB CPU", 0) / 1e6 / secs
    ev = {}
    for r in events:
        micro, waits = num(r["MICRO"]), num(r["WAITS"])
        ev[r["EVENT"]] = {"class": r["WAIT_CLASS"], "aas": micro / 1e6 / secs, "waits_s": waits / secs, "avg_ms": micro / waits / 1000 if waits else 0.0}
    classes = {}
    for name, e in ev.items():
        classes[e["class"]] = classes.get(e["class"], 0.0) + e["aas"]
    classes["CPU"] = cpu_aas
    return {"secs": secs, "aas": aas, "cpu_aas": cpu_aas, "cpus": cpus, "per_s": per_s, "events": ev, "classes": classes,
            "execs": stats.get("execute count", 0), "stats": stats, "restart": period["restart"], "enq": enq}


LOAD_ROWS = [("Average active sessions (DB time per second)", "aas", "sessions"), ("DB CPU per second", "cpu_aas", "sessions"),
             ("Executions", "execute count", "/s"), ("User calls", "user calls", "/s"), ("User commits", "user commits", "/s"),
             ("Logical reads", "session logical reads", "/s"), ("Physical reads", "physical reads", "/s"), ("Direct physical reads", "physical reads direct", "/s"),
             ("Physical read requests", "physical read total IO requests", "/s"), ("Physical read bytes", "physical read total bytes", "bytes/s"),
             ("Physical write bytes", "physical write total bytes", "bytes/s"), ("Redo size", "redo size", "bytes/s"), ("DB block changes", "db block changes", "/s"),
             ("Parses (total)", "parse count (total)", "/s"), ("Hard parses", "parse count (hard)", "/s"), ("Logons", "logons cumulative", "/s"),
             ("Bytes sent to clients", "bytes sent via SQL*Net to client", "bytes/s")]


def load_profile(before, now):
    rows = []
    for label, key, unit in LOAD_ROWS:
        b = before.get(key) if key in ("aas", "cpu_aas") else before["per_s"].get(key)
        n = now.get(key) if key in ("aas", "cpu_aas") else now["per_s"].get(key)
        b, n = num(b), num(n)
        r = ratio(n, b)
        rows.append({"Metric": label, "Unit": unit, "Baseline": round(b, 3), "Problem": round(n, 3),
                     "Change": "new" if r is None and n > 0 else ("-" if r is None else f"{(r - 1) * 100:+.0f}%")})
    return rows


def class_compare(before, now):
    names = sorted(set(before["classes"]) | set(now["classes"]), key=lambda c: -(now["classes"].get(c, 0) - before["classes"].get(c, 0)))
    return [{"Class": c, "Baseline": round(before["classes"].get(c, 0), 3), "Problem": round(now["classes"].get(c, 0), 3),
             "Change": round(now["classes"].get(c, 0) - before["classes"].get(c, 0), 3)} for c in names if max(before["classes"].get(c, 0), now["classes"].get(c, 0)) > 0.001]


def event_compare(before, now, limit=15):
    rows = []
    for name in set(before["events"]) | set(now["events"]):
        b, n = before["events"].get(name), now["events"].get(name)
        bv, nv = (b or {}).get("aas", 0.0), (n or {}).get("aas", 0.0)
        rows.append({"Event": name, "Class": (n or b)["class"], "Active sessions (baseline)": round(bv, 3), "Active sessions (problem)": round(nv, 3),
                     "Change": round(nv - bv, 3), "Avg wait ms (baseline)": round((b or {}).get("avg_ms", 0), 2), "Avg wait ms (problem)": round((n or {}).get("avg_ms", 0), 2),
                     "Waits/s (problem)": round((n or {}).get("waits_s", 0), 1)})
    rows.sort(key=lambda r: -abs(r["Change"]))
    return rows[:limit]


# ----------------------------------------------------------------------------- the rule set
SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
CLASS_ADVICE = {
    "CPU": ("Sessions are spending their time on CPU (logical reads, parsing, PL/SQL).", "Find the SQL whose time grew (SQL section) and why each run reads or computes more."),
    "User I/O": ("Sessions wait for database file reads and writes.", "Check read latency first: slow storage or simply more blocks read? Then the SQL and objects behind the reads."),
    "Concurrency": ("Sessions wait on latches, mutexes or buffer busy: contention on shared memory structures.", "Look for hot blocks, hard parse storms, or sequence/index hot spots."),
    "Application": ("Sessions wait on application-level locks (row locks, table locks).", "Use PI > Blocking now, or History > Blocking for a past period, to find the blocker and its SQL."),
    "Commit": ("Sessions wait for commits to be written (log file sync).", "Compare commits per second with redo write latency: a commit-heavy job or slow redo storage."),
    "Cluster": ("Sessions wait for blocks from other RAC instances (gc events).", "Find the hot objects and the services that spread one workload across instances."),
    "Configuration": ("Sessions wait because a sizing parameter is too small (log buffer, undo, free lists).", "Identify the event and size the related resource."),
    "Network": ("Sessions wait on network round trips to clients.", "Check large fetches, SQL*Net more data events and the client side."),
    "Other": ("Sessions wait on miscellaneous events.", "Look at the individual events below."),
    "System I/O": ("Background I/O (redo, control files) is slower.", "Check redo write latency and storage health."),
}


def make_findings(ctx, before, now, sqlrows, changes, missing=()):
    f = []
    cpus = now["cpus"] or before["cpus"]
    aas_b, aas_p = before["aas"], now["aas"]
    r_aas = ratio(aas_p, max(aas_b, 0.01))

    if ctx.get("restart_b") or ctx.get("restart_p"):
        f.append({"sev": "medium", "area": "Data quality", "title": "The instance restarted inside one of the periods",
                  "evidence": ["AWR counters restart from zero after a restart, so the differences for that period are unreliable."],
                  "cause": "A restart also empties the shared pool and the buffer cache, so the first runs afterwards are slow and plans are re-chosen.",
                  "action": "Choose periods that do not contain the restart, or read the restart itself as the change (Changes section).", "section": "Changes"})

    # 1 load
    if r_aas and aas_p >= 0.3 and aas_p >= 1.5 * max(aas_b, 0.01):
        sev = "high" if cpus and aas_p >= cpus else "medium"
        f.append({"sev": sev, "area": "Load", "title": f"Database load rose {fmt_x(r_aas)}: {aas_b:.2f} to {aas_p:.2f} average active sessions",
                  "evidence": [f"Average active sessions {aas_b:.2f} (baseline) vs {aas_p:.2f} (problem)." + (f" The server has {cpus:.0f} CPUs." if cpus else "")],
                  "cause": "More sessions were busy at the same time: either more work arrived, or each unit of work took longer. The next findings separate the two.",
                  "action": "Read the findings below in order; open Load and waits for the full picture.", "section": "Load and waits"})
    elif aas_p <= 0.67 * aas_b and aas_b >= 0.3:
        f.append({"sev": "info", "area": "Load", "title": f"Database load is lower in the problem period ({aas_b:.2f} to {aas_p:.2f} average active sessions)",
                  "evidence": ["Less total database time than the baseline."], "cause": "The slowdown, if real, is not caused by overall load.",
                  "action": "Look at specific SQL or one wait event instead.", "section": "SQL"})
    else:
        f.append({"sev": "info", "area": "Load", "title": f"Overall database load is similar ({aas_b:.2f} vs {aas_p:.2f} average active sessions)",
                  "evidence": ["Total database time did not change much."],
                  "cause": "A user-visible slowdown with similar total load usually means a few specific SQL statements or one wait event, not a capacity problem.",
                  "action": "Go to the SQL section and look for statements that got slower per run.", "section": "SQL"})

    # 2 CPU saturation
    if cpus:
        used = now["cpu_aas"] / cpus
        if used >= 0.8:
            f.append({"sev": "high", "area": "CPU", "title": f"CPU is close to saturation: {now['cpu_aas']:.2f} of {cpus:.0f} CPUs busy with database work ({used * 100:.0f}%)",
                      "evidence": [f"DB CPU {before['cpu_aas']:.2f} (baseline) vs {now['cpu_aas']:.2f} (problem) CPUs.", f"{now['cpu_aas'] / max(aas_p, 0.01) * 100:.0f}% of database time is CPU."],
                      "cause": "When sessions need more CPU than exists they queue, so every statement slows down, including cheap ones.",
                      "action": "Reduce the CPU consumers first (top SQL by time), then consider capacity.", "section": "SQL"})
        elif used >= 0.5 and now["cpu_aas"] >= 1.5 * max(before["cpu_aas"], 0.01):
            f.append({"sev": "medium", "area": "CPU", "title": f"CPU use rose to {used * 100:.0f}% of capacity ({before['cpu_aas']:.2f} to {now['cpu_aas']:.2f} CPUs)",
                      "evidence": [f"{cpus:.0f} CPUs on the server."], "cause": "Headroom is shrinking; more load will queue.",
                      "action": "Identify the growing SQL.", "section": "SQL"})

    # 3 dominant class of the increase
    inc = aas_p - aas_b
    if inc > 0.2:
        diffs = {c: now["classes"].get(c, 0) - before["classes"].get(c, 0) for c in set(now["classes"]) | set(before["classes"])}
        cls, d = max(diffs.items(), key=lambda kv: kv[1])
        if d >= 0.2 and d >= 0.35 * inc:
            top = sorted([(n, e) for n, e in now["events"].items() if e["class"] == cls],
                         key=lambda kv: -(kv[1]["aas"] - before["events"].get(kv[0], {}).get("aas", 0)))[:3] if cls != "CPU" else []
            ev = [f"{cls}: {before['classes'].get(cls, 0):.2f} to {now['classes'].get(cls, 0):.2f} average active sessions ({d / inc * 100:.0f}% of the increase)."]
            for n, e in top:
                b = before["events"].get(n, {})
                ev.append(f"{n}: {b.get('aas', 0):.2f} to {e['aas']:.2f} sessions; average wait {b.get('avg_ms', 0):.2f} ms to {e['avg_ms']:.2f} ms.")
            cause, action = CLASS_ADVICE.get(cls, CLASS_ADVICE["Other"])
            f.append({"sev": "high" if d >= 0.5 * inc and inc >= 1 else "medium", "area": cls, "title": f"The extra load is mostly {cls} ({d / inc * 100:.0f}% of the increase)",
                      "evidence": ev, "cause": cause, "action": action, "section": "Load and waits"})

    # 4 volume vs efficiency
    ex_b, ex_p = before["per_s"].get("execute count", 0), now["per_s"].get("execute count", 0)
    r_ex = ratio(ex_p, ex_b)
    if r_aas and r_aas >= 1.5 and ex_b > 0.5:
        dbt_b, dbt_p = aas_b / ex_b, aas_p / max(ex_p, 1e-9)
        r_dbt = ratio(dbt_p, dbt_b)
        if r_ex and r_ex >= 1.5:
            f.append({"sev": "medium", "area": "Workload", "title": f"More work arrived: executions per second rose {fmt_x(r_ex)} ({ex_b:.1f} to {ex_p:.1f})",
                      "evidence": [f"User calls/s {before['per_s'].get('user calls', 0):.1f} to {now['per_s'].get('user calls', 0):.1f}.",
                                   f"Database time per execution {dbt_b * 1000:.2f} ms to {dbt_p * 1000:.2f} ms ({fmt_x(r_dbt)})."],
                      "cause": "A deployment, a new batch job or report, more users, or an application retry loop.",
                      "action": "Find the SQL and application module that grew (SQL section, 'new in problem period').", "section": "SQL"})
        elif r_dbt and r_dbt >= 1.5 and (r_ex is None or r_ex <= 1.25):
            volume = "the volume is about the same" if r_ex is None or r_ex >= 0.8 else f"the volume is actually {fmt_x(1 / r_ex)} lower"
            f.append({"sev": "high", "area": "Efficiency", "title": ("Same amount of work" if r_ex is None or r_ex >= 0.8 else "Less work") + f", but each execution costs {fmt_x(r_dbt)} more database time",
                      "evidence": [f"Executions per second {ex_b:.1f} (baseline) vs {ex_p:.1f} (problem): {volume}.",
                                   f"Database time per execution {dbt_b * 1000:.2f} ms to {dbt_p * 1000:.2f} ms."],
                      "cause": "The work itself got more expensive: a plan change, data growth, new statistics, or resource contention (CPU, I/O, locks).",
                      "action": "Look at the SQL whose time per run grew and whether its plan changed (SQL section).", "section": "SQL"})

    # 5 reads per execution
    lr_b = before["per_s"].get("session logical reads", 0) / max(ex_b, 1e-9)
    lr_p = now["per_s"].get("session logical reads", 0) / max(ex_p, 1e-9)
    r_lr = ratio(lr_p, lr_b)
    if r_lr and r_lr >= 1.5 and lr_p >= 20 and ex_b > 0.5:
        f.append({"sev": "medium", "area": "Efficiency", "title": f"Each execution reads {fmt_x(r_lr)} more blocks ({lr_b:.0f} to {lr_p:.0f} logical reads per execution)",
                  "evidence": [f"Logical reads/s {before['per_s'].get('session logical reads', 0):,.0f} to {now['per_s'].get('session logical reads', 0):,.0f}."],
                  "cause": "Typical for a plan that stopped using an index, data growth, stale statistics or a new predicate.",
                  "action": "Compare the top SQL's gets per run and plans (SQL section).", "section": "SQL"})
    pr_b, pr_p = before["per_s"].get("physical reads", 0), now["per_s"].get("physical reads", 0)
    r_pr = ratio(pr_p, pr_b)

    # 6 hard parses
    hp_b, hp_p = before["per_s"].get("parse count (hard)", 0), now["per_s"].get("parse count (hard)", 0)
    if hp_p >= 5 and hp_p >= 2 * max(hp_b, 0.5):
        tp = now["per_s"].get("parse count (total)", 0)
        f.append({"sev": "high" if hp_p >= 50 else "medium", "area": "Parsing", "title": f"Hard parses rose to {hp_p:.1f} per second (was {hp_b:.1f})",
                  "evidence": [f"{hp_p / max(tp, 1e-9) * 100:.0f}% of parses are hard parses.", f"Parse time {before['stats'].get('parse time elapsed', 0) / 1e6 / before['secs']:.2f} to {now['stats'].get('parse time elapsed', 0) / 1e6 / now['secs']:.2f} sessions."],
                  "cause": "Statements with literals instead of bind variables, a flushed shared pool, or many invalidations (DDL, statistics gathers).",
                  "action": "PI > Literal SQL flood while it is happening; in History look at DDL and statistics changes (Changes section).", "section": "Changes"})

    # 7 I/O latency and demand
    sb, sn_ = before["events"].get("db file sequential read"), now["events"].get("db file sequential read")
    if sb and sn_ and sn_["avg_ms"] >= 2 * max(sb["avg_ms"], 0.05) and sn_["avg_ms"] >= 3 and sn_["waits_s"] >= 5:
        f.append({"sev": "high", "area": "I/O", "title": f"Single-block read latency is worse: {sb['avg_ms']:.2f} ms to {sn_['avg_ms']:.2f} ms",
                  "evidence": [f"db file sequential read: {sb['waits_s']:.0f} to {sn_['waits_s']:.0f} waits per second."],
                  "cause": "The storage answers slower for the same kind of read: a busy or degraded storage path, a noisy neighbour, or throttling.",
                  "action": "Check the storage / host side with the infrastructure team; compare with other databases on the same storage.", "section": "Load and waits"})
    elif r_pr and r_pr >= 2 and pr_p >= 50:
        f.append({"sev": "medium", "area": "I/O", "title": f"Physical reads rose {fmt_x(r_pr)} ({pr_b:,.0f} to {pr_p:,.0f} blocks per second) while read latency stayed normal",
                  "evidence": [f"db file sequential read average {sb['avg_ms'] if sb else 0:.2f} ms to {sn_['avg_ms'] if sn_ else 0:.2f} ms."],
                  "cause": "The storage is fine; the database asks it for more: full scans, a plan change, or a cache that no longer holds the working set.",
                  "action": "Find the SQL and objects behind the reads (PI > I/O if it is happening now; SQL section for the past).", "section": "SQL"})

    # 8 redo / commit
    ls_b, ls_p = before["events"].get("log file sync"), now["events"].get("log file sync")
    if ls_p and ls_p["aas"] - (ls_b or {}).get("aas", 0) >= 0.2:
        cm_b, cm_p = before["per_s"].get("user commits", 0), now["per_s"].get("user commits", 0)
        f.append({"sev": "medium", "area": "Commit", "title": f"Commit waits (log file sync) rose to {ls_p['aas']:.2f} sessions, average {ls_p['avg_ms']:.2f} ms",
                  "evidence": [f"Commits per second {cm_b:.1f} to {cm_p:.1f}.", f"Average log file sync {(ls_b or {}).get('avg_ms', 0):.2f} ms to {ls_p['avg_ms']:.2f} ms."],
                  "cause": "Either more commits (a row-by-row loop committing each row) or slower redo writes.", "action": "Compare commits/s with log file parallel write latency.", "section": "Load and waits"})

    # 9 row locks
    app = [(n, e) for n, e in now["events"].items() if e["class"] == "Application"]
    app_p = sum(e["aas"] for _, e in app)
    app_b = sum(e["aas"] for n, e in before["events"].items() if e["class"] == "Application")
    if app_p - app_b >= 0.2:
        top = max(app, key=lambda kv: kv[1]["aas"])
        f.append({"sev": "high" if app_p >= 1 else "medium", "area": "Locking", "title": f"Sessions waited on application locks: {app_b:.2f} to {app_p:.2f} sessions ({top[0]})",
                  "evidence": [f"{top[0]}: {top[1]['aas']:.2f} sessions, {top[1]['waits_s']:.1f} waits per second, average {top[1]['avg_ms']:.0f} ms."],
                  "cause": "A session held a lock (often an uncommitted transaction) while others waited.",
                  "action": "History > Blocking shows who blocked whom in this period; PI > Blocking if it is still happening.", "section": "Blocking"})

    # 10 SQL
    inc_total = max(aas_p - aas_b, 0.01)
    for r in sqlrows[:5]:
        d = num(r["AAS_CHANGE"])
        if d < 0.1 or d < 0.1 * inc_total:
            continue
        sid, text = r["SQL_ID"], (r.get("SQL_TEXT") or "").strip()[:80]
        if text.upper().startswith(("DECLARE", "BEGIN")):
            continue      # an anonymous PL/SQL block is only the container of the statements it runs
        exb, exp_ = num(r["EXECS_BEFORE"]), num(r["EXECS_NOW"])
        eb, ep = num(r["ELA_PER_EXEC_BEFORE_S"], None), num(r["ELA_PER_EXEC_NOW_S"], None)
        gb, gp = num(r["GETS_PER_EXEC_BEFORE"], None), num(r["GETS_PER_EXEC_NOW"], None)
        share = d / inc_total * 100
        base = f"SQL {sid} ({r.get('MODULE') or 'no module'}): {num(r['AAS_BEFORE']):.2f} to {num(r['AAS_NOW']):.2f} sessions ({share:.0f}% of the increase). {text}"
        if exb == 0:
            f.append({"sev": "high" if share >= 50 else "medium", "area": "SQL", "title": f"New SQL in the problem period: {sid}", "evidence": [base, f"{exp_:,.0f} executions, none in the baseline."],
                      "cause": "A new workload: a deployment, a new report or batch job, or a job that moved to this time.", "action": "Identify the module/owner and whether it is expected.", "section": "SQL", "sql_id": sid})
        elif r.get("NEW_PLAN_NOW") == "YES" and eb and ep and ep >= 1.5 * eb:
            f.append({"sev": "high", "area": "Plan", "title": f"Plan change slowed {sid}: {eb:.3f} s to {ep:.3f} s per run ({fmt_x(ep / eb)})",
                      "evidence": [base, f"Plans: {int(num(r['PLANS_BEFORE']))} before, {int(num(r['PLANS_NOW']))} now, including a new plan hash value."] + ([f"Logical reads per run {gb:,.0f} to {gp:,.0f}."] if gb is not None and gp is not None else []),
                      "cause": "The optimizer chose a different plan: new statistics, a dropped or changed index, a parameter or data change, or a restart.",
                      "action": "SQL section > Plans: compare the plans, recover the old one, check the changes just before the onset; pin the good plan with a baseline.", "section": "SQL", "sql_id": sid})
        elif eb and ep and ep >= 1.5 * eb:
            why = "it reads more blocks per run" if gb and gp and gp >= 1.5 * gb else "it does the same reads but takes longer (contention, I/O or CPU queuing)"
            f.append({"sev": "high" if share >= 50 else "medium", "area": "SQL", "title": f"{sid} got {fmt_x(ep / eb)} slower per run with the same plan: {eb:.3f} s to {ep:.3f} s",
                      "evidence": [base] + ([f"Logical reads per run {gb:,.0f} to {gp:,.0f}."] if gb is not None and gp is not None else []),
                      "cause": "Same plan, but " + why + ". Data growth, stale statistics or bind-value skew are the usual causes.",
                      "action": "SQL section: history by snapshot, waits and the table/index statistics.", "section": "SQL", "sql_id": sid})
        elif exb and exp_ >= 1.5 * exb:
            f.append({"sev": "medium", "area": "SQL", "title": f"{sid} is executed {fmt_x(exp_ / exb)} more often ({exb:,.0f} to {exp_:,.0f} runs)",
                      "evidence": [base, f"Time per run is similar ({(eb or 0):.4f} s to {(ep or 0):.4f} s)."],
                      "cause": "The application calls it more: a deployment, a loop, a retry storm or a missing cache.", "action": "Ask the application owner what changed; check the module.", "section": "SQL", "sql_id": sid})

    # 10a objects that the baseline plans used and that are gone
    for m in list(missing)[:3]:
        kind = "index" if m["OBJECT_TYPE"].startswith("INDEX") else "table"
        f.append({"sev": "high", "area": "Change", "title": f"The {kind} {m['OWNER']}.{m['OBJECT_NAME']} used by the baseline plans no longer exists",
                  "evidence": [f"{m['SQLS']} SQL statement(s) that ran in the baseline period had a plan reading {m['OBJECT_NAME']} (for example {m['SAMPLE_SQL']}); it is not in the data dictionary now.",
                               "The dictionary does not record what kind of DDL was run; a missing object that AWR's plan text still names is the proof of a drop (or rename)."],
                  "cause": f"The {kind} was dropped or renamed (maintenance, a release script, a clean-up). Statements that depended on it now use another access path or fail.",
                  "action": f"Re-create it as it was (for an index: CREATE INDEX ... ONLINE with the same columns, then gather statistics) and compare the schema with the last release's definition. Forcing the old plan (SQL baseline) cannot work without the object.",
                  "section": "SQL", "sql_id": m["SAMPLE_SQL"]})

    # 10b deadlocks (exact counter) and the alert log
    dl = now["stats"].get("enqueue deadlocks", 0)
    dl_alert = [c for c in changes if c["kind"] == "DEADLOCK" and ctx["p"]["t0"] <= c["at"] <= ctx["p"]["t1"]]
    if dl >= 1 or dl_alert:
        ev = [f"AWR counter 'enqueue deadlocks': {before['stats'].get('enqueue deadlocks', 0):.0f} (baseline) vs {dl:.0f} (problem)."]
        ev += [f"{c['at']:%m-%d %H:%M:%S}  alert log: {c['detail'][:110]}" for c in dl_alert[:4]]
        f.append({"sev": "high", "area": "Locking", "title": f"{max(int(dl), len(dl_alert))} deadlock(s) in the problem period (ORA-00060)", "evidence": ev,
                  "cause": "Two sessions each hold a lock the other needs, usually because the application updates the same rows in a different order, or an unindexed foreign key makes table locks collide. Oracle ends one statement with ORA-00060.",
                  "action": "Open the trace file named in the alert log (it shows both sessions' SQL), make the application touch rows in one consistent order, index the foreign keys.", "section": "Blocking"})
    if ctx.get("alert_note"):
        f.append({"sev": "info", "area": "Data quality", "title": "The alert log could not be read, so parameter changes and deadlocks are taken from AWR only",
                  "evidence": [ctx["alert_note"], "AWR records a parameter only at snapshot time: a change made and undone between two snapshots is invisible to it."],
                  "cause": "The monitoring account has no SELECT on v$diag_alert_ext.", "action": ALERT_GRANT, "section": "Changes"})

    # 11 changes
    onset = ctx["p"]["t0"]
    near = [c for c in changes if onset - dt.timedelta(hours=6) <= c["at"] <= ctx["p"]["t1"]]
    if near:
        kinds = {}
        for c in near:
            kinds[c["kind"]] = kinds.get(c["kind"], 0) + 1
        close = [c for c in near if abs((c["at"] - onset).total_seconds()) <= 7200]
        ev = [", ".join(f"{k}: {v}" for k, v in sorted(kinds.items()))]
        ev += [f"{c['at']:%m-%d %H:%M}  {c['kind']}  {c['detail'][:90]}" for c in sorted(near, key=lambda c: c["at"])[:6]]
        f.append({"sev": "medium" if close else "low", "area": "Change", "title": f"{len(near)} change(s) were made around the start of the problem" + (" (within 2 hours of it)" if close else ""),
                  "evidence": ev, "cause": "A change shortly before a slowdown is the first suspect: DDL, new statistics, a parameter change or a restart can all change plans.",
                  "action": "Changes section: read the full timeline and match times with the SQL findings.", "section": "Changes"})

    f.sort(key=lambda x: SEV_ORDER[x["sev"]])      # stable: inside one severity the order of the rules (load, cpu, waits, workload, ...) is kept
    return f


def conclusion(findings):
    real = [x for x in findings if x["sev"] in ("high", "medium") and x["area"] not in ("Data quality", "Load", "Change")]
    if not real:
        return "No dominant cause was found in the AWR counters for these periods. Widen the periods or pick a different baseline."
    top = real[0]
    second = real[1] if len(real) > 1 else None
    text = f"Most likely cause: {top['title']}."
    if second:
        text += f" Also: {second['title']}."
    return text


def parse_changes(rows):
    out = []
    for r in rows:
        try:
            out.append({"at": T(r["CHANGED_AT"]), "kind": r["KIND"], "detail": r["DETAIL"]})
        except (ValueError, KeyError):
            continue
    return out


def report_markdown(ctx, before, now, findings, concl, sqlrows):
    L = [f"# AWR analysis and root cause: {ctx['db']}", "",
         f"- Baseline: {ctx['b']['t0']:%Y-%m-%d %H:%M} to {ctx['b']['t1']:%Y-%m-%d %H:%M} (snapshots {ctx['b']['bs']} to {ctx['b']['es']})",
         f"- Problem: {ctx['p']['t0']:%Y-%m-%d %H:%M} to {ctx['p']['t1']:%Y-%m-%d %H:%M} (snapshots {ctx['p']['bs']} to {ctx['p']['es']})",
         f"- Instance: {ctx['inst_label']}.  Generated {dt.datetime.now():%Y-%m-%d %H:%M} from AWR (database time).", "", "## Conclusion", "", concl, "", "## Findings", ""]
    for i, x in enumerate(findings, 1):
        L += [f"### {i}. [{x['sev'].upper()}] {x['title']}", ""] + [f"- Evidence: {e}" for e in x["evidence"]] + [f"- Likely cause: {x['cause']}", f"- Next step: {x['action']}", ""]
    L += ["## Load profile", "", "| Metric | Unit | Baseline | Problem | Change |", "|---|---|---|---|---|"]
    for r in load_profile(before, now):
        L.append(f"| {r['Metric']} | {r['Unit']} | {r['Baseline']} | {r['Problem']} | {r['Change']} |")
    L += ["", "## Top SQL by change in database time", "", "| SQL ID | Module | Sessions before | Sessions now | Runs before | Runs now | s/run before | s/run now | New plan |", "|---|---|---|---|---|---|---|---|---|"]
    for r in sqlrows[:10]:
        L.append(f"| {r['SQL_ID']} | {r.get('MODULE') or ''} | {r['AAS_BEFORE']} | {r['AAS_NOW']} | {r['EXECS_BEFORE']} | {r['EXECS_NOW']} | {r['ELA_PER_EXEC_BEFORE_S']} | {r['ELA_PER_EXEC_NOW_S']} | {r.get('NEW_PLAN_NOW') or ''} |")
    return "\n".join(L) + "\n"


def analyze(cur, db, inst, inst_label, snaps, problem_range, baseline_range):
    """Run the whole analysis for two time ranges. Returns the bundle the page shows. Raises ValueError with a plain message when AWR cannot answer."""
    import hist_queries as hq
    p = resolve_snapshots(snaps, *problem_range)
    b = resolve_snapshots(snaps, *baseline_range)
    if not p or not b:
        raise ValueError("AWR has too few snapshots to cover these periods.")
    if p["bs"] < b["es"] and b["bs"] < p["es"] and (p["bs"], p["es"]) == (b["bs"], b["es"]):
        raise ValueError("The baseline and the problem period map to the same snapshots. Choose periods at least one snapshot interval long and different from each other.")
    ctx = {"db": db, "inst": inst, "inst_label": inst_label, "p": p, "b": b, "restart_p": p["restart"], "restart_b": b["restart"], "alert_note": None}
    before, now = period_numbers(cur, b, inst), period_numbers(cur, p, inst)
    binds = {"b_bs": b["bs"], "b_es": b["es"], "p_bs": p["bs"], "p_es": p["es"], "secs_b": b["secs"], "secs_p": p["secs"], "inst": inst}
    sqlrows = oc.run_query(cur, SQLCMP_SQL, _binds(SQLCMP_SQL, binds))
    span = {"s_from": min(b["t0"], p["t0"]), "s_to": max(b["t1"], p["t1"])}
    changes = parse_changes(oc.run_query(cur, hq.CHANGE_TIMELINE["sql"], _binds(hq.CHANGE_TIMELINE["sql"], span)))
    alert_rows = []
    try:
        alert_rows = oc.run_query(cur, ALERT_SQL, _binds(ALERT_SQL, span))
    except Exception as err:      # ORA-00942 when the account has no SELECT on v$diag_alert_ext
        ctx["alert_note"] = str(err).strip().splitlines()[0]
    for r in alert_rows:
        try:
            text = " ".join(r["MSG"].split())
            kind = "DEADLOCK" if "ORA-00060" in text else "PARAMETER (alert log)"
            changes.append({"at": T(r["AT_TIME"]), "kind": kind, "detail": text})
        except ValueError:
            continue
    trend = oc.run_query(cur, TREND_SQL, _binds(TREND_SQL, {"inst": inst}))
    missing = []
    try:
        missing = oc.run_query(cur, MISSING_SQL, _binds(MISSING_SQL, binds))
    except Exception:
        pass
    findings = make_findings(ctx, before, now, sqlrows, changes, missing)
    return {"ctx": ctx, "before": before, "now": now, "sql": sqlrows, "changes": changes, "trend": trend, "findings": findings, "missing": missing, "conclusion": conclusion(findings),
            "span": span}
