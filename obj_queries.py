"""Table and index details: sizes, columns, indexes, foreign keys, with a few plain-language observations.

Everything runs inside the chosen database (its own service) with the monitoring account (SELECT_CATALOG_ROLE): dba_segments, dba_tables, dba_tab_columns, dba_indexes,
dba_ind_columns, dba_constraints, dba_index_usage. Read-only. Sizes are allocated segment bytes (what the object occupies on disk), not the bytes of live rows.
The segment queries are always filtered by owner (and table) so they stay cheap on a large dictionary.
"""

SCHEMAS_SQL = """
SELECT s.owner,
       COUNT(DISTINCT CASE WHEN s.segment_type LIKE 'TABLE%' THEN s.segment_name END) tables_,
       ROUND(SUM(CASE WHEN s.segment_type LIKE 'TABLE%' THEN s.bytes END) / 1048576, 1) table_mb,
       ROUND(SUM(CASE WHEN s.segment_type LIKE 'INDEX%' THEN s.bytes END) / 1048576, 1) index_mb
FROM   dba_segments s JOIN dba_users u ON u.username = s.owner AND u.oracle_maintained = 'N'
WHERE  s.segment_type LIKE 'TABLE%' OR s.segment_type LIKE 'INDEX%'
GROUP  BY s.owner ORDER BY SUM(s.bytes) DESC"""

TABLES_SQL = """
WITH sz AS (
  SELECT segment_name, SUM(bytes) seg_bytes, SUM(blocks) seg_blocks FROM dba_segments WHERE owner = :owner AND segment_type LIKE 'TABLE%'
  GROUP BY segment_name ORDER BY SUM(bytes) DESC FETCH FIRST 300 ROWS ONLY),
ic AS (SELECT table_name, COUNT(*) n FROM dba_indexes WHERE owner = :owner GROUP BY table_name)
SELECT sz.segment_name table_name, ROUND(sz.seg_bytes / 1048576, 2) size_mb, sz.seg_blocks allocated_blocks, t.num_rows, t.blocks stats_blocks, t.avg_row_len,
       TO_CHAR(t.last_analyzed, 'YYYY-MM-DD HH24:MI') last_analyzed, ts.stale_stats stale,
       ROUND(100 * (m.inserts + m.updates + m.deletes) / NULLIF(t.num_rows, 0), 1) changed_pct,
       NVL(ic.n, 0) indexes, t.partitioned, t.tablespace_name
FROM   sz LEFT JOIN dba_tables t ON t.owner = :owner AND t.table_name = sz.segment_name LEFT JOIN ic ON ic.table_name = sz.segment_name
       LEFT JOIN dba_tab_statistics ts ON ts.owner = :owner AND ts.table_name = sz.segment_name AND ts.object_type = 'TABLE'
       LEFT JOIN dba_tab_modifications m ON m.table_owner = :owner AND m.table_name = sz.segment_name AND m.partition_name IS NULL
ORDER  BY sz.seg_bytes DESC"""

STALE_LIST_SQL = """
SELECT ts.owner, ts.table_name, TO_CHAR(ts.last_analyzed, 'YYYY-MM-DD HH24:MI') last_analyzed, t.num_rows,
       ROUND(100 * (m.inserts + m.updates + m.deletes) / NULLIF(t.num_rows, 0), 1) changed_pct
FROM   dba_tab_statistics ts JOIN dba_users u ON u.username = ts.owner AND u.oracle_maintained = 'N'
       LEFT JOIN dba_tables t ON t.owner = ts.owner AND t.table_name = ts.table_name
       LEFT JOIN dba_tab_modifications m ON m.table_owner = ts.owner AND m.table_name = ts.table_name AND m.partition_name IS NULL
WHERE  ts.stale_stats = 'YES' AND ts.object_type = 'TABLE'
ORDER  BY NVL(m.inserts + m.updates + m.deletes, 0) DESC FETCH FIRST 10 ROWS ONLY"""

STALE_SQL = """
SELECT ts.stale_stats, ROUND(100 * (m.inserts + m.updates + m.deletes) / NULLIF(t.num_rows, 0), 1) pct_changed
FROM   dba_tables t LEFT JOIN dba_tab_statistics ts ON ts.owner = t.owner AND ts.table_name = t.table_name AND ts.object_type = 'TABLE'
       LEFT JOIN dba_tab_modifications m ON m.table_owner = t.owner AND m.table_name = t.table_name AND m.partition_name IS NULL
WHERE  t.owner = :owner AND t.table_name = :tbl"""

COLUMNS_SQL = """
SELECT c.column_id, c.column_name,
       c.data_type || CASE WHEN c.data_type LIKE '%CHAR%' THEN '(' || c.char_length || ')'
                           WHEN c.data_type = 'NUMBER' AND c.data_precision IS NOT NULL THEN '(' || c.data_precision || CASE WHEN c.data_scale > 0 THEN ',' || c.data_scale END || ')' END data_type,
       c.nullable, c.num_distinct, c.num_nulls, ROUND(c.density, 6) density, c.histogram, c.avg_col_len,
       (SELECT LISTAGG(ic.index_name || '(' || ic.column_position || ')', ', ') WITHIN GROUP (ORDER BY ic.index_name)
          FROM dba_ind_columns ic WHERE ic.table_owner = c.owner AND ic.table_name = c.table_name AND ic.column_name = c.column_name) indexed_in
FROM   dba_tab_columns c WHERE c.owner = :owner AND c.table_name = :tbl ORDER BY c.column_id"""

INDEXES_SQL = """
SELECT i.index_name, i.index_type, i.uniqueness, i.status, i.visibility, ROUND(sg.seg_bytes / 1048576, 2) size_mb, i.blevel, i.leaf_blocks, i.distinct_keys,
       i.clustering_factor, i.num_rows, TO_CHAR(i.last_analyzed, 'YYYY-MM-DD HH24:MI') last_analyzed,
       u.total_access_count accesses, TO_CHAR(u.last_used, 'YYYY-MM-DD HH24:MI') last_used,
       (SELECT MAX(c.constraint_type) FROM dba_constraints c WHERE c.owner = i.table_owner AND c.index_name = i.index_name) constraint_type, i.tablespace_name
FROM   dba_indexes i
       LEFT JOIN (SELECT segment_name, SUM(bytes) seg_bytes FROM dba_segments WHERE owner = :owner AND segment_type LIKE 'INDEX%' GROUP BY segment_name) sg ON sg.segment_name = i.index_name
       LEFT JOIN dba_index_usage u ON u.owner = i.owner AND u.name = i.index_name
WHERE  i.table_owner = :owner AND i.table_name = :tbl ORDER BY i.index_name"""

INDEX_COLS_SQL = """
SELECT index_name, column_position, column_name, descend FROM dba_ind_columns WHERE table_owner = :owner AND table_name = :tbl ORDER BY index_name, column_position"""

FK_SQL = """
SELECT c.constraint_name, c.status,
       (SELECT LISTAGG(cc.column_name, ',') WITHIN GROUP (ORDER BY cc.position) FROM dba_cons_columns cc WHERE cc.owner = c.owner AND cc.constraint_name = c.constraint_name) cols,
       (SELECT r.table_name FROM dba_constraints r WHERE r.owner = c.r_owner AND r.constraint_name = c.r_constraint_name) references_table
FROM   dba_constraints c WHERE c.owner = :owner AND c.table_name = :tbl AND c.constraint_type = 'R' ORDER BY c.constraint_name"""

CHILD_FK_SQL = """
SELECT c.table_name child_table, c.constraint_name,
       (SELECT LISTAGG(cc.column_name, ',') WITHIN GROUP (ORDER BY cc.position) FROM dba_cons_columns cc WHERE cc.owner = c.owner AND cc.constraint_name = c.constraint_name) cols
FROM   dba_constraints c
WHERE  c.constraint_type = 'R' AND (c.r_owner, c.r_constraint_name) IN
       (SELECT p.owner, p.constraint_name FROM dba_constraints p WHERE p.owner = :owner AND p.table_name = :tbl AND p.constraint_type IN ('P', 'U'))
ORDER  BY c.table_name, c.constraint_name"""

CHILD_INDEX_COLS_SQL = """
SELECT ic.table_name, ic.index_name, ic.column_name, ic.column_position FROM dba_ind_columns ic
WHERE  ic.table_owner = :owner AND ic.table_name IN
       (SELECT c.table_name FROM dba_constraints c WHERE c.constraint_type = 'R' AND (c.r_owner, c.r_constraint_name) IN
          (SELECT p.owner, p.constraint_name FROM dba_constraints p WHERE p.owner = :owner AND p.table_name = :tbl AND p.constraint_type IN ('P', 'U')))
ORDER  BY ic.table_name, ic.index_name, ic.column_position"""

SEGMENT_SIZES_SQL = """
SELECT segment_name, ROUND(SUM(bytes) / 1048576, 2) mb FROM dba_segments WHERE owner = :owner AND segment_name IN ({names}) GROUP BY segment_name"""


def segment_sizes(run_query, cur, owner, names):
    """{segment_name: MB} for some segments of one owner (tables and indexes)."""
    names = sorted({n for n in names if n})
    if not names:
        return {}
    binds = {"owner": owner}
    marks = []
    for i, n in enumerate(names):
        binds[f"n{i}"] = n
        marks.append(f":n{i}")
    rows = run_query(cur, SEGMENT_SIZES_SQL.format(names=", ".join(marks)), binds)
    return {r["SEGMENT_NAME"]: r["MB"] for r in rows}


def index_columns(rows):
    """{index_name: [column, ...]} in position order."""
    out = {}
    for r in rows:
        out.setdefault(r["INDEX_NAME"], []).append(r["COLUMN_NAME"] + (" DESC" if r.get("DESCEND") == "DESC" else ""))
    return out


def observations(table, indexes, idx_cols, fks, child_fks, child_idx):
    """Plain-language notes about the table's indexes: (level, text)."""
    notes = []
    rows = float(table.get("NUM_ROWS") or 0)
    blocks = float(table.get("ALLOCATED_BLOCKS") or 0)
    stats_blocks = float(table.get("STATS_BLOCKS") or 0)
    # statistics that contradict each other or the segment: the table says few rows / blocks, the indexes or the segment say otherwise
    inconsistent = []
    if blocks >= 100 and stats_blocks and stats_blocks < blocks / 10:
        inconsistent.append(f"the table statistics say {stats_blocks:,.0f} blocks but the segment has {blocks:,.0f} allocated")
    for ix in indexes:
        dk, cf_ = float(ix.get("DISTINCT_KEYS") or 0), float(ix.get("CLUSTERING_FACTOR") or 0)
        if rows and (dk > rows * 1.1 or cf_ > rows * 1.1):
            inconsistent.append(f"index {ix['INDEX_NAME']} has {dk:,.0f} distinct keys and a clustering factor of {cf_:,.0f}, more than the {rows:,.0f} rows the table statistics claim")
            break
    if inconsistent:
        notes.append(("error", "The optimizer statistics of this table contradict each other: " + "; ".join(inconsistent) + ". The optimizer costs every plan from the TABLE statistics, "
                      "so it will misjudge full scans against indexes. They were probably set or imported by hand, or gathered when the table was empty. See 'Statistics gathers' in History > Changes "
                      "(an operation called set_table_stats, or a gather at an unexpected time), and gather again or restore the previous version."))
    cols = {n: [c.replace(" DESC", "") for c in v] for n, v in idx_cols.items()}
    for n, v in cols.items():                                    # redundant: columns are the leading columns of a longer index
        for m, w in cols.items():
            if n != m and len(v) < len(w) and w[:len(v)] == v:
                notes.append(("info", f"Index {n} ({', '.join(v)}) is the leading part of {m} ({', '.join(w)}): it may be redundant (check the usage count and unique constraints before dropping; make it INVISIBLE first)."))
    for ix in indexes:
        n = ix["INDEX_NAME"]
        if ix["STATUS"] not in ("VALID", "N/A"):
            notes.append(("error", f"Index {n} is {ix['STATUS']}: queries cannot use it until it is rebuilt."))
        if ix["VISIBILITY"] == "INVISIBLE":
            notes.append(("warning", f"Index {n} is INVISIBLE: the optimizer ignores it (unless optimizer_use_invisible_indexes is set)."))
        if ix.get("ACCESSES") in ("0", 0) and not ix.get("CONSTRAINT_TYPE"):
            notes.append(("info", f"Index {n} has no recorded use (dba_index_usage shows 0 accesses since monitoring began): a drop candidate, after making it invisible for a while."))
        cf = float(ix.get("CLUSTERING_FACTOR") or 0)
        if rows and blocks and cf:
            if cf >= 0.7 * rows and rows > 1000:
                notes.append(("warning", f"Index {n}: clustering factor {cf:,.0f} is close to the row count ({rows:,.0f}): the table order does not follow this index, so range scans through it read about one block per row."))
        if ix.get("SIZE_MB") and table.get("SIZE_MB") and float(ix["SIZE_MB"]) > float(table["SIZE_MB"]) and float(table["SIZE_MB"]) > 1:
            notes.append(("info", f"Index {n} ({ix['SIZE_MB']} MB) is larger than the table ({table['SIZE_MB']} MB): check for bloat or a very wide key."))
    for fk in fks:
        want = fk["COLS"].split(",")
        if not any(set(v[:len(want)]) == set(want) for v in cols.values()):
            notes.append(("warning", f"Foreign key {fk['CONSTRAINT_NAME']} ({fk['COLS']}) has no index starting with those columns: deleting or updating the parent row locks this table (TM lock) and joins to the parent scan it."))
    child_cols = {}
    for r in child_idx:
        child_cols.setdefault((r["TABLE_NAME"], r["INDEX_NAME"]), []).append(r["COLUMN_NAME"])
    for ch in child_fks:
        want = ch["COLS"].split(",")
        has = any(t == ch["CHILD_TABLE"] and set(v[:len(want)]) == set(want) for (t, _), v in child_cols.items())
        if not has:
            notes.append(("warning", f"The child table {ch['CHILD_TABLE']} references this table with {ch['CONSTRAINT_NAME']} ({ch['COLS']}) and has no index on those columns: deletes or key updates here take a table lock on the child and scan it."))
    return notes
