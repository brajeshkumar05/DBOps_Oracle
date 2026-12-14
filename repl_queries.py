"""Read-only SQL of the Data Guard and GoldenGate tabs of DBOps.

Every query works from either side: on a primary it shows what the primary knows about its standbys, on a standby
(mounted or open read-only) what is received and applied. Views that only exist in newer releases are read with
SELECT * or have an older fallback, so a missing column never stops the page.
"""

# ------------------------------------------------------------------------------------------------ Data Guard
DG_DB_SQL = """
SELECT name, db_unique_name, primary_db_unique_name, database_role, open_mode, protection_mode, protection_level, switchover_status,
       dataguard_broker, guard_status, force_logging, flashback_on, supplemental_log_data_min, fs_failover_status, fs_failover_current_target,
       fs_failover_threshold, fs_failover_observer_present, fs_failover_observer_host, TO_CHAR(current_scn) current_scn,
       TO_CHAR(SYSDATE, 'YYYY-MM-DD HH24:MI:SS') now
FROM   v$database"""

DG_DB_OLD_SQL = """
SELECT name, db_unique_name, database_role, open_mode, protection_mode, protection_level, switchover_status, dataguard_broker,
       force_logging, flashback_on, TO_CHAR(SYSDATE, 'YYYY-MM-DD HH24:MI:SS') now
FROM   v$database"""

DG_CONFIG_SQL = "SELECT * FROM v$dataguard_config"

DG_DEST_SQL = """
SELECT s.inst_id, d.dest_id, d.dest_name, d.db_unique_name, d.target, d.status, d.destination, d.valid_role, d.transmit_mode, d.affirm,
       d.net_timeout, d.delay_mins, d.compression, s.database_mode, s.recovery_mode, s.protection_mode, s.synchronization_status, s.synchronized,
       s.gap_status, s.archived_thread#, s.archived_seq#, s.applied_thread#, s.applied_seq#, s.srl, s.standby_logfile_count,
       d.failure_count, d.error
FROM   gv$archive_dest d JOIN gv$archive_dest_status s ON s.inst_id = d.inst_id AND s.dest_id = d.dest_id
WHERE  d.status <> 'INACTIVE'
ORDER  BY d.dest_id, s.inst_id"""

DG_DEST_OLD_SQL = """
SELECT dest_id, dest_name, status, type, database_mode, recovery_mode, gap_status, error
FROM   v$archive_dest_status WHERE status <> 'INACTIVE' ORDER BY dest_id"""

# On the primary: per standby destination and redo thread, the last log generated, shipped and applied (as the primary records it).
DG_SEQ_PRIMARY_SQL = """
WITH inc AS (SELECT resetlogs_change# r FROM v$database),
cur AS (SELECT thread#, MAX(sequence#) current_seq FROM v$log WHERE status = 'CURRENT' GROUP BY thread#),
arc AS (SELECT thread#, MAX(sequence#) last_archived, TO_CHAR(MAX(next_time), 'YYYY-MM-DD HH24:MI:SS') last_archived_time
        FROM v$archived_log WHERE standby_dest = 'NO' AND resetlogs_change# = (SELECT r FROM inc) GROUP BY thread#),
rem AS (SELECT dest_id, thread#, MAX(sequence#) last_shipped, MAX(CASE WHEN applied = 'YES' THEN sequence# END) last_applied
        FROM v$archived_log WHERE standby_dest = 'YES' AND resetlogs_change# = (SELECT r FROM inc) GROUP BY dest_id, thread#)
SELECT rem.dest_id, d.db_unique_name standby, cur.thread#, cur.current_seq, arc.last_archived, arc.last_archived_time,
       rem.last_shipped, rem.last_applied, arc.last_archived - rem.last_shipped logs_not_shipped, arc.last_archived - rem.last_applied logs_not_applied
FROM   cur LEFT JOIN arc ON arc.thread# = cur.thread# LEFT JOIN rem ON rem.thread# = cur.thread#
       LEFT JOIN v$archive_dest d ON d.dest_id = rem.dest_id
ORDER  BY rem.dest_id, cur.thread#"""

# On a standby: per thread, the last log received and applied, and the sequence arriving in a standby redo log now.
DG_SEQ_STANDBY_SQL = """
WITH inc AS (SELECT resetlogs_change# r FROM v$database),
a AS (SELECT thread#, MAX(sequence#) last_received, MAX(CASE WHEN applied IN ('YES', 'IN-MEMORY') THEN sequence# END) last_applied,
             MAX(next_time) received_upto, MAX(CASE WHEN applied IN ('YES', 'IN-MEMORY') THEN next_time END) applied_upto
      FROM v$archived_log WHERE resetlogs_change# = (SELECT r FROM inc) GROUP BY thread#),
s AS (SELECT thread#, MAX(sequence#) receiving_now FROM v$standby_log WHERE status = 'ACTIVE' GROUP BY thread#)
SELECT a.thread#, s.receiving_now, a.last_received, a.last_applied, a.last_received - a.last_applied logs_not_applied,
       TO_CHAR(a.received_upto, 'YYYY-MM-DD HH24:MI:SS') received_redo_upto, TO_CHAR(a.applied_upto, 'YYYY-MM-DD HH24:MI:SS') applied_redo_upto
FROM   a LEFT JOIN s ON s.thread# = a.thread#
ORDER  BY a.thread#"""

DG_GAP_SQL = "SELECT * FROM v$archive_gap"

DG_STATS_SQL = "SELECT name, value, unit, time_computed, datum_time FROM v$dataguard_stats ORDER BY name"
DG_STATS_OLD_SQL = "SELECT name, value, unit, time_computed FROM v$dataguard_stats ORDER BY name"

DG_PROC_SQL = "SELECT * FROM gv$dataguard_process ORDER BY 1, 2"                     # 12.2 and later
DG_PROC_OLD_SQL = """
SELECT inst_id, process, pid, status, client_process, client_pid, group#, thread#, sequence#, block#, blocks
FROM   gv$managed_standby ORDER BY inst_id, process"""

DG_PROGRESS_SQL = """
SELECT inst_id, TO_CHAR(start_time, 'YYYY-MM-DD HH24:MI:SS') started, type, item, sofar, units,
       TO_CHAR(timestamp, 'YYYY-MM-DD HH24:MI:SS') at_time, comments
FROM   gv$recovery_progress
WHERE  start_time = (SELECT MAX(start_time) FROM gv$recovery_progress)
ORDER  BY inst_id, item"""

DG_REDO_LOGS_SQL = """
SELECT 'ONLINE' kind, thread#, COUNT(*) groups, ROUND(MIN(bytes) / 1048576) min_mb, ROUND(MAX(bytes) / 1048576) max_mb FROM v$log GROUP BY thread#
UNION ALL
SELECT 'STANDBY', thread#, COUNT(*), ROUND(MIN(bytes) / 1048576), ROUND(MAX(bytes) / 1048576) FROM v$standby_log GROUP BY thread#
ORDER  BY 2, 1"""

DG_PARAMS_SQL = r"""
SELECT DISTINCT name, value FROM gv$parameter
WHERE  (name IN ('db_unique_name', 'log_archive_config', 'fal_server', 'fal_client', 'standby_file_management', 'dg_broker_start',
                 'dg_broker_config_file1', 'dg_broker_config_file2', 'db_file_name_convert', 'log_file_name_convert', 'log_archive_max_processes',
                 'archive_lag_target', 'remote_login_passwordfile', 'db_recovery_file_dest', 'db_recovery_file_dest_size',
                 'db_flashback_retention_target', 'db_lost_write_protect', 'db_block_checksum', 'db_block_checking', 'data_guard_sync_latency',
                 'standby_db_preserve_states', 'adg_redirect_dml')
        OR (name LIKE 'log\_archive\_dest\_%' ESCAPE '\' AND name NOT LIKE 'log\_archive\_dest\_state\_%' ESCAPE '\' AND value IS NOT NULL)
        OR (name LIKE 'log\_archive\_dest\_state\_%' ESCAPE '\' AND UPPER(value) NOT IN ('ENABLE')))
ORDER  BY name"""

DG_MESSAGES_SQL = """
SELECT * FROM (
  SELECT inst_id, TO_CHAR(timestamp, 'YYYY-MM-DD HH24:MI:SS') at_time, facility, severity, dest_id, error_code, message
  FROM   gv$dataguard_status
  WHERE  timestamp > SYSDATE - :hours / 24 AND (:all_msgs = 1 OR severity IN ('Error', 'Fatal', 'Warning'))
  ORDER  BY timestamp DESC)
WHERE ROWNUM <= 200"""

DG_INSTANCES_SQL = "SELECT inst_id, instance_name, host_name, status FROM gv$instance ORDER BY inst_id"

DG_TRACE_DIR_SQL = "SELECT value FROM v$diag_info WHERE name = 'Diag Trace'"

# ------------------------------------------------------------------------------------------------ GoldenGate
GG_DB_SQL = """
SELECT d.name, d.db_unique_name, d.database_role, d.open_mode, d.log_mode, d.force_logging, d.supplemental_log_data_min min_suplog,
       d.supplemental_log_data_pk pk_suplog, d.supplemental_log_data_ui ui_suplog, d.supplemental_log_data_fk fk_suplog,
       d.supplemental_log_data_all all_suplog,
       (SELECT value FROM v$parameter WHERE name = 'enable_goldengate_replication') enable_goldengate_replication,
       (SELECT ROUND(value / 1048576) FROM v$parameter WHERE name = 'streams_pool_size') streams_pool_mb,
       (SELECT value FROM v$parameter WHERE name = 'compatible') compatible
FROM   v$database d"""

# {p} = cdb (every container, 12c and later) or dba (fallback); {c} = "con_id, " or "".
GG_CAPTURE_SQL = """
SELECT {c}capture_name, status, capture_type, purpose, capture_user, source_database, TO_CHAR(start_scn) start_scn,
       TO_CHAR(captured_scn) captured_scn, TO_CHAR(applied_scn) applied_scn, TO_CHAR(required_checkpoint_scn) required_checkpoint_scn,
       (SELECT TO_CHAR(MIN(a.first_time), 'YYYY-MM-DD HH24:MI:SS') FROM v$archived_log a
        WHERE  a.next_change# > c.required_checkpoint_scn AND a.standby_dest = 'NO') oldest_log_needed,
       TO_CHAR(status_change_time, 'YYYY-MM-DD HH24:MI:SS') status_changed, error_number, error_message
FROM   {p}_capture c ORDER BY capture_name"""

GG_CAPTURE_LIVE_SQL = """
SELECT inst_id, capture_name, state, total_messages_captured, total_messages_enqueued,
       TO_CHAR(capture_message_create_time, 'YYYY-MM-DD HH24:MI:SS') last_redo_captured,
       ROUND((SYSDATE - capture_message_create_time) * 86400) capture_latency_s,
       TO_CHAR(enqueue_message_create_time, 'YYYY-MM-DD HH24:MI:SS') last_redo_enqueued,
       ROUND((SYSDATE - enqueue_message_create_time) * 86400) enqueue_latency_s
FROM   gv$goldengate_capture ORDER BY capture_name, inst_id"""
GG_CAPTURE_LIVE_ANY_SQL = "SELECT * FROM gv$goldengate_capture"

GG_APPLY_SQL = """
SELECT {c}apply_name, status, purpose, apply_user, TO_CHAR(status_change_time, 'YYYY-MM-DD HH24:MI:SS') status_changed,
       error_number, error_message
FROM   {p}_apply ORDER BY apply_name"""

GG_APPLY_COORD_SQL = """
SELECT inst_id, apply_name, state, total_received, total_applied,
       TO_CHAR(lwm_message_create_time, 'YYYY-MM-DD HH24:MI:SS') applied_upto_lwm, ROUND((SYSDATE - lwm_message_create_time) * 86400) apply_latency_s,
       TO_CHAR(hwm_message_create_time, 'YYYY-MM-DD HH24:MI:SS') applied_upto_hwm
FROM   gv$gg_apply_coordinator ORDER BY apply_name, inst_id"""
GG_APPLY_COORD_ANY_SQL = "SELECT * FROM gv$gg_apply_coordinator"

GG_APPLY_READER_SQL = """
SELECT inst_id, apply_name, state, total_messages_dequeued,
       TO_CHAR(dequeued_message_create_time, 'YYYY-MM-DD HH24:MI:SS') last_dequeued, ROUND((SYSDATE - dequeued_message_create_time) * 86400) read_latency_s
FROM   gv$gg_apply_reader ORDER BY apply_name, inst_id"""
GG_APPLY_READER_ANY_SQL = "SELECT * FROM gv$gg_apply_reader"

GG_APPLY_ERRORS_SQL = """
SELECT {c}apply_name, source_database, COUNT(*) errors, MAX(error_number) last_error_number,
       TO_CHAR(MAX(error_creation_time), 'YYYY-MM-DD HH24:MI:SS') last_error_at, MAX(SUBSTR(error_message, 1, 200)) a_message
FROM   {p}_apply_error GROUP BY {c}apply_name, source_database ORDER BY apply_name"""

GG_INBOUND_SQL = "SELECT * FROM {p}_goldengate_inbound"

GG_ADMINS_SQL = "SELECT * FROM {p}_goldengate_privileges"

# Sessions of GoldenGate processes (Extract, Replicat, their database logins): machine = the GoldenGate server.
GG_SESSIONS_SQL = """
SELECT s.inst_id, s.machine gg_server, s.osuser, s.username, s.program, s.module, COUNT(*) sessions,
       SUM(CASE WHEN s.status = 'ACTIVE' THEN 1 ELSE 0 END) active, TO_CHAR(MIN(s.logon_time), 'YYYY-MM-DD HH24:MI') first_logon,
       MAX(s.event) an_event
FROM   gv$session s
WHERE  s.type = 'USER'
AND    (LOWER(s.program) LIKE '%extract%' OR LOWER(s.program) LIKE '%replicat%' OR UPPER(s.module) LIKE 'OGG%'
        OR UPPER(s.module) LIKE '%GOLDENGATE%' OR UPPER(s.program) LIKE '%GOLDENGATE%'
        OR s.username IN (SELECT username FROM {p}_goldengate_privileges))
GROUP  BY s.inst_id, s.machine, s.osuser, s.username, s.program, s.module
ORDER  BY s.machine, s.program"""


def gg(sql):
    """(CDB-wide version, single-container fallback) of a GoldenGate query."""
    return sql.format(p="cdb", c="con_id, "), sql.format(p="dba", c="")


# Objects GoldenGate creates in the database, found by their shape (the names are configurable).
GG_OBJECTS_SQL = """
SELECT c.con_id, c.owner, c.table_name object_name,
       CASE WHEN c.column_name = 'LOG_CMPLT_CSN' THEN 'Replicat checkpoint table'
            WHEN c.table_name = 'GG_LAG' THEN 'Heartbeat lag view'
            ELSE 'Heartbeat table' END kind
FROM   cdb_tab_columns c
WHERE  (c.column_name = 'LOG_CMPLT_CSN' AND c.table_name NOT LIKE '%\\_LOX' ESCAPE '\\')
   OR  (c.table_name IN ('GG_LAG', 'GG_HEARTBEAT') AND c.column_name = 'REMOTE_DATABASE')
ORDER  BY c.con_id, kind, c.owner, c.table_name"""

GG_TRANDATA_SQL = """
SELECT con_id, owner, COUNT(*) tables_with_log_groups, SUM(CASE WHEN log_group_type = 'PRIMARY KEY LOGGING' THEN 1 ELSE 0 END) pk_groups,
       SUM(CASE WHEN log_group_type = 'ALL COLUMN LOGGING' THEN 1 ELSE 0 END) all_column_groups,
       SUM(CASE WHEN log_group_type = 'USER LOG GROUP' THEN 1 ELSE 0 END) user_groups
FROM   cdb_log_groups
WHERE  owner NOT IN (SELECT username FROM cdb_users WHERE oracle_maintained = 'Y')
GROUP  BY con_id, owner ORDER BY con_id, tables_with_log_groups DESC"""

GG_SCHEMA_TRANDATA_SQL = "SELECT * FROM {p}_capture_prepared_schemas"
