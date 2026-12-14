# DBOps: Oracle troubleshooting console (Python, runs on the Mac as a client)

A read-only web UI to check and troubleshoot Oracle databases (single instance or RAC, CDB or non-CDB) without logging in to each server.

## Quick start

```bash
cd automation
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt   # once
./run_ui.sh                                                         # opens http://localhost:8501
```

**SSH mode (default): the way you log in by hand.**
1. Type the server exactly as you type it after `ssh` in Terminal. The app runs your own `ssh` command, so `~/.ssh/config` decides the route: aliases, ProxyJump, ProxyCommand and ControlMaster all apply. Leave user and jump server blank unless you want to override the config.
2. Type your password. The app types it only when ssh asks for it (jump server, then server). While a ControlMaster connection to the server is open (ControlPersist), no password is asked at all.
3. The app runs `sudo su - oracle` (it must not ask for a password) and lists the databases on the server from the running `ora_pmon_*` processes and `/etc/oratab`.
4. Pick a database and press **Open**. Every query then runs in `sqlplus -s / as sysdba` as oracle on that server. No database password and no listener access are needed. You can switch to another database on the same server, or **Log out** and log in to the next server.

Details:
- The password is kept only in the page's memory.
- A wrong password stops after one try, so the account is not locked.
- ssh checks host keys as always. A server never seen before must be accepted once with `ssh <server>` in Terminal.
- Each database keeps up to 3 sqlplus sessions open (module `DBOPS`, visible in `v$session`). A query that runs past its timeout is stopped by ending its session.
- Read-only: only `SELECT` / `WITH` and `ALTER SESSION SET CONTAINER/NLS` are sent. Anything else is refused on the Mac before it reaches the server.
- Needs SQL*Plus 12.2 or later on the server (`SET MARKUP CSV`).
- On RAC, log in to any node. The `gv$` views cover every instance.
- After changing the Python files, restart `./run_ui.sh`: Streamlit keeps imported modules loaded.

**Listener mode** (a database account instead of SSH): `./tunnel.sh <db-node-host> --jump <jump-host>` in another terminal, then connect to `localhost`, port `15210`, with the service name and `system` (or `sys` with "Connect as SYSDBA").
- Tunnel to a **node** host name, not the SCAN name: SCAN redirects the client to a node VIP that the tunnel cannot reach.
- The Create PDB, tablespace and user-management tabs are hidden. `ORA_EXPLORER_ADMIN=1 ./run_ui.sh` shows them again (listener mode only, lab use).

## Sections

| Section | What it shows |
|---|---|
| Overview | health of the database and of every PDB, services |
| Instances (RAC) | each instance: load, CPU, sessions, limits, top wait; backups and RMAN jobs, redo switches, FRA, ASM, interconnect, alert log; in SSH mode, 40 read-only clusterware checks (crsctl, srvctl, olsnodes, ocrcheck, oifcfg, asmcmd from the Grid home found on the server): pick them in Checks (buttons add a whole group), run only when you press Run |
| Data Guard | works from the primary or a standby: role, open mode, protection mode and level, switchover status, broker and fast-start failover; a verdict (dest errors, gaps, apply stopped, lag, stale lag statistics, SYNC not synchronized, force logging, standby redo logs); members of the configuration with the address each is reached by (SCAN) and the node of every instance (this database's from gv$instance; in SSH mode, Find the physical hosts asks the broker's StaticConnectIdentifier when the broker is on, the other side's SCAN listener (lsnrctl services, which lists each instance with its node listener; a listener may refuse remote requests) and the live redo connections of this node (ss), and resolves the addresses with getent); on a primary, transport per destination (last log received / applied shown with its thread) and log sequences generated / shipped / applied; on a standby, transport and apply lag, received / applied per thread, archive gaps, apply rate; transport and apply processes, redo and standby redo logs, Data Guard parameters and messages; in SSH mode, dgmgrl (show configuration / database verbose, validate), tnsping of each standby and the Data Guard lines of the alert log, run only when you press Run |
| GoldenGate | works from the source or the target: whether this database is a source, target or both; supplemental logging, enable_goldengate_replication, force logging; integrated Extracts (status, capture latency, oldest archived log still needed); integrated Replicats (coordinator and reader latency, inbound source database, apply error queue); GoldenGate sessions (GG_SERVER = where it runs); Replicat checkpoint and heartbeat (GG_LAG) tables, read on request; in SSH mode, GoldenGate processes on the server, groups from the parameter files (remote host, trails, tables and maps; passwords hidden), the source and target servers (Find source and target servers: live TCP connections of the GoldenGate processes and the URI in each trail header), and GGSCI / log / trail checks, run only when you press Run. GoldenGate commands run as the owner of the GoldenGate processes (sudo su - <owner>, editable; refused if sudo asks for a password) |
| Sessions & SQL (live) | database, instances and PDBs at a glance; choose Database (SSH: any database running on the server), Instance (one or all) and PDB (all containers, CDB$ROOT or one PDB); then active sessions (who, what, how long), waits, top SQL by DB time, top waits, cost per execution, I/O SQL and objects, I/O latency, CPU-bound check, literal flood, plan change, the plan with estimates vs actuals, SQL Monitor; blocking: root blockers with victims and open transaction, blocking tree, lock detail, locked row, what the blocker ran, blocking history |
| Storage | tablespaces (used, free, max), temp, datafiles and tempfiles (location, size, used, free), top segments; disk space for new datafiles: each location's ASM disk group (usable free) or, in SSH mode, file system (df -Pk on the server), with a warning when autoextend can outgrow the disk |
| Users & privileges | users, roles, system privileges (through roles), object privileges, quotas, profiles, power users, password file |
| Tables & indexes | statistics per schema, stale or missing statistics, last analysed, statistics job, then tables and indexes per owner |
| History (AWR) | past analysis and root cause from AWR/ASH |

## Privileges and licences

- SSH mode runs as SYS (`/ as sysdba`), so every view is readable.
- Listener mode: SYSTEM is enough for most views. Some PDB views need SET CONTAINER (granted to SYSTEM by default in a CDB). If it is missing, the UI connects through the PDB service instead.
- ASH, AWR, plan history and the History section need the **Diagnostics Pack**. SQL Monitor needs the **Tuning Pack**. Do not use those parts on a database without the licence.
- Actuals in the plan (ALLSTATS LAST) exist only when the statement ran with `STATISTICS_LEVEL=ALL` or the `GATHER_PLAN_STATISTICS` hint.

## Files

| File | What it does |
|---|---|
| `run_ui.sh` | starts the web UI on http://localhost:8501 (this Mac only) |
| `tunnel.sh` | SSH tunnel to the listener, optionally through a jump server |
| `ora_explorer.py` | the UI |
| `dba_queries.py` | SQL for instances, recovery, storage, users and statistics |
| `repl_queries.py` | SQL of the Data Guard and GoldenGate sections (newer views first, older fallbacks) |
| `pi_queries.py` | SQL for the live sessions, SQL and blocking checks |
| `hist_queries.py`, `awr_rca.py` | SQL and analysis for the History section |
| `obj_queries.py` | SQL for tables and indexes |
| `ssh_oracle.py` | SSH mode: your own ssh command (~/.ssh/config), sudo su - oracle, database list, sqlplus / as sysdba sessions read as CSV |
| `ora_common.py` | listener connections (SYSDBA, SET CONTAINER), helpers, error hints |
| `health.py`, `multi_check.py` | command-line health check of every target in `targets.ini` (exit code 0 or 1) |
| `central_check.py`, `db_overview.py` | older command-line scripts |
| `user_mgmt.py`, `ts_mgmt.py`, `policy.ini` | the hidden admin features (only with `ORA_EXPLORER_ADMIN=1`) |
| `requirements.txt` | Python packages |

The UI has no login of its own and is bound to 127.0.0.1. Before you publish it for the organisation, put it behind a login (for example SSO on a reverse proxy) and run it on a host with direct listener access. Each browser session keeps its own connection, but the page itself is open to anyone who reaches the port.

## Change history

## Added later (2026-11-04)
- `ts_mgmt.py`: tablespace self-service. A definer's-rights package `TS_OWNER.TS_ADMIN` inside each PDB does the work (create tablespace, add a datafile in the same directory as the tablespace's files, resize a datafile, change autoextend). The login `TS_MGR` only has EXECUTE on it plus read access, so it never holds `ALTER DATABASE`. Sizes, names and which tablespaces may be touched are checked INSIDE the database.
- "Storage available": Oracle's own PDB limit (`ALTER PLUGGABLE DATABASE STORAGE (MAXSIZE ..)`), ASM free space when ASM exists, and the budget the DBA declares in `policy.ini` `[storage_budget_mb]`. The free space of a server file system cannot be read with SQL.
- Optional: put `USER_MGR_PASSWORD=...` / `TS_MGR_PASSWORD=...` in `.env` so application teams do not type the delegated passwords (then the UI itself must be protected by a login before it is shared).
- `policy.ini` `[pdb_management] protected_pdbs`: PDBs the UI will not drop.

## Storage view (2026-11-04, later)
- The Tablespace tab shows every PDB's datafiles (used/free with percentages), tablespaces and file systems with the monitoring account only; **no login is needed to look**. The delegated login `TS_MGR` is asked only when you add or expand.
- File-system total/used/free cannot be read with SQL. `lab/fs_collector.sh` (setup once, then `collect` or `loop 300`) stores `df` of every datafile directory in `C##FSMON.FS_USAGE`; the page reads it. In production run the same idea from cron on each database host.
- The details window's Database tab now shows the PDB from `v$pdbs` first, then the CDB (`v$database`) it lives in.
- New tablespaces are created SMALLFILE (a bigfile tablespace cannot take a second datafile).

## Size rules (2026-11-04, latest)
- The self-service tablespace actions have **no size cap** any more (the policy.ini `max_datafile_mb` is gone and the package no longer checks one). Budgets and file-system free space are shown as warnings only.
- Autoextend can be set to **Unlimited**. A datafile can also be **shrunk** (Extend a datafile > New total size, smaller than now).
- Oracle Database Free still refuses requests that push its allocated space past 12 GB (ORA-12954): see `lab/Docker_Oracle_Lab_Guide.md`.
- The one-time setup can install in several PDBs at once; an empty password only updates the checking package and keeps the existing `TS_MGR` password. Run it again in every PDB where the package was installed earlier.

## Optional datafile location (2026-11-04, latest)
- "Create tablespace" and "Add a datafile" have two optional fields: the directory and the file name. Empty = the default (next to the tablespace's existing files, automatic name).
- The checks are INSIDE the database (package `TS_OWNER.TS_ADMIN`): absolute path, no `..`, characters `A-Za-z0-9_./-` only, under `allowed_directory_prefix` of `policy.ini` (default `/opt/oracle/oradata/`), the file must not exist already. The directory itself must already exist on the database server (Oracle reports ORA-01119/ORA-27040 otherwise).
- Update the package in each PDB: One-time setup > tick the PDB > empty password > Apply setup.

## PI (Performance Insight) tab (2026-11-04, latest)
- Choose the database (one PDB or the whole CDB), choose what is high (CPU or I/O), click an icon. All queries come from the Wait Event playbook (2.1, 2.3, 2.4, 3.1, 3.2, 3.3, 5, 8.1) and run read-only from the CDB root with `C##PYMON`, filtered by `con_id`; they are defined in `pi_queries.py`.
- "Real time" = Active Session History for the last 1 to 60 minutes; tick "Refresh by itself" to re-run every 5 to 60 seconds.
- The top-SQL view has a drop-down to look closer at one SQL (cost per execution). New category = add a list to `CATEGORIES` in `pi_queries.py`.

## Lab 29: CPU and I/O tickets for the PI tab
- `./lab/29_pi_lab.sh setup cpu|io|all`, `start cpu|io [seconds] [fixed]`, `stop`, `drop`. Three hidden CPU causes and two hidden I/O causes; `start cpu N fixed` is the application after its fixes, for a before/after in the PI tab.
- Time-zone bug fixed in `pi_queries.py` (`ASH_WINDOW` compares without a zone; see the Wait Event playbook, section 12).

## PI tab, second round (2026-11-05)
- New icon **SQL ID lookup** (both categories): type any SQL ID (13 characters) or pick one, press Look up: full SQL text, child cursors with the plan hash value (PHV), executions and the cost of one run, events it waited on in the window, and the execution plan (DBMS_XPLAN.DISPLAY_CURSOR through the PDB's own service). The "Look closer" box under the top-SQL table shows the same for the picked SQL.
- Top-SQL tables have a `kind` column (SELECT, PL/SQL EXECUTE...); Active sessions shows the SQL text; the Literal SQL view shows the module, executions per copy and a real literal sample.

## PI tab, third round
- SQL ID lookup now ends with **Tables in the plan and their indexes** (columns in order, uniqueness, status, clustering factor, table rows and blocks, and whether the plan uses the index). Playbook: Wait Event 3.3c (also explains FORCE_MATCHING_SIGNATURE).

## PI tab, RAC support
- New **Instance** box (All instances or one INST_ID, read from gv$instance) and a new first icon **Compare instances** in CPU and I/O: one row per instance (avg active sessions, CPU/I-O/concurrency/cluster/commit seconds, top event, OS load, CPUs), a plain-language verdict (one instance carries the load, or database-wide, or gc contention) and the cluster (gc) waits. Tested on the single-instance lab; the verdict logic was tested with made-up multi-instance rows, never on a real cluster.

- 💽 I/O latency icon now reads gv$system_event twice, 5 seconds apart, and shows avg_ms_now, waits per second and the lifetime average side by side.

## PI tab, Blocking
- New radio **Blocking**: Who is blocking whom (with the root of each chain, lock type and mode, locked object and the waiting SQL), Root blockers with a ready-to-copy KILL SESSION command (shown only, never run), Locked objects, Open transactions (idle in transaction), Who blocked in the window (ASH), plus Top waits, SQL ID lookup, Compare instances and Active sessions.
- Lab: `./lab/29_pi_lab.sh start lock 240` (needs the cpu tables) builds a three-session chain: MONTH_END idle in transaction, ORDER_UPDATE blocked by it, PAYMENT_POST blocked by ORDER_UPDATE.

- SQL ID lookup index table: index_last_analyzed, table_last_analyzed, table_stale, table_changed_pct, index_stale. A plan that reads only an index used to show an empty table (the optimizer joined the gv$sql_plan CTE wrongly on 26ai Free); fixed with MATERIALIZE hints.

## History (past analysis) section
- New main section **History (past analysis)** for "fast before, slow now". Choose the database (each PDB has its own AWR), a problem period and a baseline period (presets such as last 6 hours, yesterday, same time yesterday / 7 days ago, or custom), then one of three questions:
  - **SQL slower than before**: Which SQL got slower? (times slower, extra seconds, new plan now), the SQL snapshot by snapshot with a chart, the plans it used with the plan text from AWR and a SQL plan baseline command to review, SQLs that used more than one plan, and its waits before vs now.
  - **Database slow at a time**: load over time (stacked by wait class), wait events before vs now, top SQL in the problem period, top SQL before vs now, busy application modules, who blocked whom.
  - **What changed**: one timeline of everything (DDL, statistics, restarts, baselines, profiles, patches) plus separate views for each, and parameter changes between snapshots.
- Detail: SQL statistics are per AWR snapshot (hourly by default); sessions come from ASH (about 10 seconds on disk, 1 second for the most recent hours). All times are database time. Diagnostics Pack licence is needed on Enterprise Edition.
- Playbook: Oracle_Historical_Analysis_Playbook.sql section 6.

## PI tab, plan change (live)
- New icon **SQLs whose plan changed (ASH)** (CPU and I/O): every SQL that ran with two or more plans in the window, one row per plan with first/last seen and 'running now'. In the SQL ID lookup, a minute-by-minute strip of which plan ran (bar chart) and a WHY_NEW_CURSOR column (from gv$sql_shared_cursor) appear when a SQL has more than one plan.
- Lab: `./lab/29_pi_lab.sh start plan 300` (needs the cpu tables; run it alone), about 90 seconds in an index goes invisible and the plan flips; `./lab/29_pi_lab.sh fixplan` undoes it, `stop` also restores it.
- Finding: the plan change replaced the cursor, so the cursor cache showed only the new plan; the plan-change view therefore reads ASH, not gv$sql.

- History > Plans this SQL used now also lists plans seen only in the sessions (ASH) when AWR never captured their statistics or text (SOURCE column and a warning). Cumulative cost per run is a blend after a plan change in the same cursor: measure each plan separately.

- History > Plans this SQL used: for a plan seen only in the sessions, a script to reproduce it (EXPLAIN PLAN with the SQL text, compare the Plan hash value, which conditions to restore one at a time). Verified in lab 29: the old plan 3901577426 reproduced exactly with optimizer_use_invisible_indexes = TRUE.

## History section, redesigned: AWR analysis and root cause
- One guided flow instead of icons: choose the database, instance, problem period and baseline period (presets or custom), see the load trend with both periods shaded, press **Run analysis**.
- The analysis maps both periods to the nearest AWR snapshots and compares AWR counters between them (`awr_rca.py`): load profile (DB time, DB CPU, executions, reads, parses, redo, per second), wait events and classes (average active sessions and average wait ms), SQL by change in database time (new SQL, plan change, same plan slower, called more often), CPU against NUM_CPUS, and the changes made before the onset.
- A rule set ranks findings (HIGH / MEDIUM / LOW / INFO), each with evidence (the numbers), a likely cause and a next step, plus a one-line conclusion and six KPI cards. The summary can be downloaded as a Markdown report.
- Sections: Summary, Load and waits, SQL (ordered by change in database time, then one SQL's history, plans with plan recovery, waits), Changes (timeline and details), Blocking (who blocked whom).
- Tested on the lab's AWR: it identified the hard-parse flood, the row-lock chain, a new CPU consumer and "same work, more cost per execution". Plan-change and storage-latency rules are tested only with the lab's data and made-up thresholds: treat the severities as a guide.
- Playbook: Oracle_Historical_Analysis_Playbook.sql section 6.6 (the counters and how they are read).

## Second test database for connection tests
- `./lab/oracle_test2.sh start` creates a separate container `oracle-test2` (Oracle Free 26ai, NOT 19c: there is no 19c image for Apple Silicon) on port 1522 with a different PDB (`ORDERSDB`), an application user (`orders_app`) and its own monitoring account (`c##montest`). `info` prints every name and password, `drop` removes only this database. Memory is capped (container 2 GB, SGA 700 MB) so the main lab is not affected.
- Connection test cases to run in the UI (root service `FREE`, port 1522 unless noted):
  1. Good: c##montest, CDB root FREE → Overview shows both PDBs (ORDERSDB, PDB$SEED hidden) and the users.
  2. Wrong password for c##montest → a clear ORA-01017 box, nothing saved.
  3. Wrong service name (for example FREEX) → DPY-6005 / ORA-12514 hint.
  4. Wrong port (1523) or an unreachable host → timeout / connection refused hint.
  5. PDB service as the "root" (service ORDERSDB) → the "not the CDB root" warning; only that container is visible.
  6. orders_app (no monitoring rights) on service ORDERSDB → login works but the catalog views are not readable; check the message is understandable.
  7. Two connections at once: the lab (1521, c##pymon) in one browser tab and the test database (1522, c##montest) in another; check the detail windows open against the right database (token per connection).
  8. Stop the container (`./lab/oracle_test2.sh stop`) while connected, then press a button: the error should say the database is unreachable, not crash.

## Impact of the History section on a production database
- Read-only: only SELECT on AWR tables (dba_hist_*), the in-memory ASH and the data dictionary. No DML, no locks on application objects; AWR is written by the database's own snapshot job and reading it does not block that.
- Cost is the reading itself (SYSAUX I/O and CPU). Lab figures for the whole "Run analysis" (24 h vs 24 h): about 0.3 s, 25,000 logical reads, no temp use. It grows with AWR size (retention, number of distinct SQL per snapshot, ASH volume): measure on a copy before pointing it at a very large system.
- Safeguards in the code: the session is tagged module DBOPS (action HISTORY) so a DBA can see it in v$session; every History statement has a 90 second call timeout; the ASH queries read only the analysed span (not the whole ASH history); the snapshot list, instance list and load trend are cached for a couple of minutes instead of re-read on every click; only the section you open runs.
- Further options for a busy system: use a dedicated monitoring account in a Resource Manager consumer group with a CPU cap, run analyses off-peak, or run them against a clone/standby that has the AWR data.

## History: parameter changes, deadlocks and blocking, 360 degrees
- AWR saves a parameter only at snapshot time, so a parameter changed and set back between two snapshots never appears there. In the lab 16 ALTER SYSTEM statements were made inside the AWR window and AWR showed only the `pga_aggregate_limit` change that lasted across a snapshot. The Changes > Parameter changes view therefore shows BOTH: every ALTER SYSTEM from the alert log (`v$diag_alert_ext`) and the value changes AWR saw. The alert-log entries also feed the change timeline and the root-cause findings.
- This needs one extra grant for the monitoring account (run once as SYS in the root): `GRANT SELECT ON sys.v_$diag_alert_ext TO c##pymon CONTAINER = ALL;` (granted on the lab; revoke with `REVOKE SELECT ON sys.v_$diag_alert_ext FROM c##pymon CONTAINER = ALL;`). Without it the page says so and carries on with AWR only.
- Blocking section: (1) exact AWR counters for lock and contention waits (`dba_hist_system_event`) with the share ASH can explain (coverage), (2) enqueue activity by type and reason (`dba_hist_enqueue_stat`, exact), (3) deadlocks (`enqueue deadlocks` counter and ORA-00060 in the alert log), (4) who blocked whom from ASH samples. ASH is sampled (every second in memory, one in ten on disk), so the exact counters are what guarantee nothing is missed; the lab showed ASH explaining 59% of 3,423 s of row-lock waiting.

## Lab 30: a baseline workload for the History tab
`./lab/30_awr_baseline_lab.sh start 180` runs nine application-like jobs (CPU, indexed reads, direct path I/O, commit per row, hot-row updates, bind-variable searches, group-by/sort, join, batch update) with an AWR snapshot every 10 minutes. See `lab/30_awr_baseline_lab.md` for the jobs and the measured healthy numbers.

## Lab 31: ten problems to inject into the baseline
`./lab/31_awr_problems_lab.sh list | break N [min] | status | reset N|all`. Each `break` prints a customer-style ticket (symptom only). Find the evidence in PI (live) and History (past), the root cause, the fix and the prevention; `reset N` puts the baseline back. The answer key is `lab/31_awr_problems_ANSWERS.md` (spoilers). Problems: parse storm, dropped index, bad statistics, forgotten transaction (blocking), commit storm, data growth, function on an indexed column, parameter change, skewed column without histogram, deadlocks. Fix categories covered: bind variables / cursor_sharing, index creation (also function-based), statistics gather and restore, SQL plan baseline from AWR, SQL profile, session kill, batch commit, purge/shrink, parameter reset, lock ordering.

## Table and index details (new section) and sizes in the PI lookup
- PI > SQL ID lookup: the table under the execution plan now has `TABLE_MB` and `INDEX_MB` (allocated segment size) next to the clustering factor, statistics dates and used_in_plan.
- New main section **Table and index details** (`obj_queries.py`): choose the database (PDB), the schema (with table and index sizes) and a table. You get six cards (size, rows, index count and size, average row, statistics date and stale flag, % changed since the last gather), plain-language observations, and three views: **Indexes** (columns in order, type, unique, what constraint it backs, status, visibility, size, levels, leaf blocks, distinct keys, clustering factor, last analyzed, accesses and last used from dba_index_usage), **Columns** (type, nullable, distinct values, nulls, density, histogram, average bytes, which index covers the column) and **Foreign keys** (the table's own and the child tables that reference it).
- Observations: invalid or invisible indexes, indexes with no recorded use, clustering factor close to the row count, an index larger than its table, a redundant index (the leading part of a longer one), a foreign key (or a child table's foreign key) with no index on its columns (table locks).
- Read-only; every segment query is filtered by schema and table so it stays cheap on a large dictionary; sessions are tagged module DBOPS, action OBJECTS, with a 60 second call timeout.

## Overview redesigned: health first, tables and indexes inside it
- The separate "Table and index details" section is gone: it now lives in the Overview, under each pluggable database (switch "Show tables, columns and indexes").
- **Overview**: a server strip (version, instance and status, up since, CPUs, log mode and role); one line saying whether all databases are healthy; a table with one row per database (health, what needs attention, open mode, size, sessions, active, blocked, active sessions now, fullest tablespace); then the selected database in detail.
- **Health checks** (`health.py`, read-only, 2 minute cache, Refresh button): instance and open mode, sessions and processes against the limits, load against the CPUs (last 5 minutes), blocked sessions, idle open transactions over 10 minutes, tablespace usage (autoextend counted), PDB storage limit, undo errors (ORA-01555, out of space), datafiles offline or needing recovery, invalid objects and unusable indexes, optimizer statistics (stale, missing, auto task), locked or expiring application accounts, AWR snapshot age, alert-log errors (serious ones: 600, 7445, 4031, 1578; deadlocks), and for the root also backup / log mode and PGA against its limit. Each card shows OK / WARN / CRIT / UNKNOWN, the value, what it means and what to do next. UNKNOWN means the account cannot read the view (the alert log needs the one-line grant shown on the card).
- The databases are checked in parallel, so the first load takes a couple of seconds.
