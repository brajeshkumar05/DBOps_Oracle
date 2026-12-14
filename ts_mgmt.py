"""Tablespace self-service inside a PDB: read storage, create a tablespace, add a datafile in the same
directory as the tablespace's existing files, extend or limit a datafile.

All changes go through the package TS_OWNER.TS_ADMIN (definer's rights). The delegated login TS_MGR has only
EXECUTE on that package, so it never holds ALTER DATABASE. The package, not this Python code, is the authority:
it checks names, sizes and that only ordinary permanent tablespaces are touched.
"""
import oracledb

import ora_common as oc

PACKAGE_SPEC = """CREATE OR REPLACE PACKAGE ts_owner.ts_admin AUTHID DEFINER AS
  allowed_prefix CONSTANT VARCHAR2(400) := '&PREFIX&';
  PROCEDURE create_tablespace(p_name IN VARCHAR2, p_size_mb IN NUMBER, p_autoextend IN VARCHAR2, p_max_mb IN NUMBER,
                              p_directory IN VARCHAR2 DEFAULT NULL, p_file_name IN VARCHAR2 DEFAULT NULL);
  PROCEDURE add_datafile(p_tablespace IN VARCHAR2, p_size_mb IN NUMBER, p_autoextend IN VARCHAR2, p_max_mb IN NUMBER,
                         p_directory IN VARCHAR2 DEFAULT NULL, p_file_name IN VARCHAR2 DEFAULT NULL);
  PROCEDURE resize_datafile(p_file_id IN NUMBER, p_new_mb IN NUMBER);
  PROCEDURE set_autoextend(p_file_id IN NUMBER, p_autoextend IN VARCHAR2, p_max_mb IN NUMBER);
END ts_admin;"""

PACKAGE_BODY = """CREATE OR REPLACE PACKAGE BODY ts_owner.ts_admin AS
  PROCEDURE check_size(p_size_mb IN NUMBER) IS
  BEGIN
    IF p_size_mb IS NULL OR p_size_mb < 10 THEN
      RAISE_APPLICATION_ERROR(-20001, 'size must be at least 10 MB');
    END IF;
  END;
  FUNCTION auto_clause(p_autoextend IN VARCHAR2, p_max_mb IN NUMBER, p_size_mb IN NUMBER) RETURN VARCHAR2 IS
  BEGIN
    IF UPPER(p_autoextend) = 'Y' THEN
      IF p_max_mb IS NULL THEN
        RETURN ' AUTOEXTEND ON NEXT 10M MAXSIZE UNLIMITED';
      END IF;
      IF p_max_mb < p_size_mb THEN
        RAISE_APPLICATION_ERROR(-20002, 'maximum size must not be smaller than the size');
      END IF;
      RETURN ' AUTOEXTEND ON NEXT 10M MAXSIZE ' || TO_CHAR(TRUNC(p_max_mb)) || 'M';
    END IF;
    RETURN ' AUTOEXTEND OFF';
  END;
  FUNCTION user_tablespace(p_name IN VARCHAR2) RETURN VARCHAR2 IS
    v_name VARCHAR2(128) := UPPER(DBMS_ASSERT.SIMPLE_SQL_NAME(p_name));
    v_contents VARCHAR2(9);
  BEGIN
    SELECT contents INTO v_contents FROM dba_tablespaces WHERE tablespace_name = v_name;
    IF v_contents <> 'PERMANENT' OR v_name IN ('SYSTEM', 'SYSAUX') THEN
      RAISE_APPLICATION_ERROR(-20003, 'only ordinary permanent tablespaces may be changed, not ' || v_name);
    END IF;
    RETURN v_name;
  END;
  FUNCTION dir_of(p_tablespace IN VARCHAR2) RETURN VARCHAR2 IS
    v_file VARCHAR2(513);
  BEGIN
    SELECT file_name INTO v_file FROM (SELECT file_name FROM dba_data_files WHERE tablespace_name = p_tablespace ORDER BY file_id DESC) WHERE ROWNUM = 1;
    RETURN SUBSTR(v_file, 1, INSTR(v_file, '/', -1));
  END;
  FUNCTION build_path(p_default_dir IN VARCHAR2, p_default_name IN VARCHAR2, p_dir IN VARCHAR2, p_file IN VARCHAR2) RETURN VARCHAR2 IS
    v_dir VARCHAR2(513) := NVL(TRIM(p_dir), p_default_dir);
    v_file VARCHAR2(200) := NVL(TRIM(p_file), p_default_name);
    v_n PLS_INTEGER;
  BEGIN
    IF SUBSTR(v_dir, -1) <> '/' THEN v_dir := v_dir || '/'; END IF;
    IF NOT REGEXP_LIKE(v_dir, '^/[A-Za-z0-9_./-]+/$') OR INSTR(v_dir, '..') > 0 OR INSTR(v_dir, '//') > 0 THEN
      RAISE_APPLICATION_ERROR(-20005, 'directory: an absolute path with letters, digits and _ . / - only, and no ..');
    END IF;
    IF allowed_prefix IS NOT NULL AND SUBSTR(v_dir, 1, LENGTH(allowed_prefix)) <> allowed_prefix THEN
      RAISE_APPLICATION_ERROR(-20006, 'directory must be under ' || allowed_prefix);
    END IF;
    IF NOT REGEXP_LIKE(v_file, '^[A-Za-z0-9_-]+(\\.dbf)?$') THEN
      RAISE_APPLICATION_ERROR(-20007, 'file name: letters, digits, _ and - only (the .dbf ending is added if missing)');
    END IF;
    IF LOWER(SUBSTR(v_file, -4)) <> '.dbf' THEN v_file := v_file || '.dbf'; END IF;
    SELECT COUNT(*) INTO v_n FROM dba_data_files WHERE LOWER(file_name) = LOWER(v_dir || v_file);
    IF v_n > 0 THEN RAISE_APPLICATION_ERROR(-20008, 'a datafile with this path already exists'); END IF;
    RETURN v_dir || v_file;
  END;
  PROCEDURE create_tablespace(p_name IN VARCHAR2, p_size_mb IN NUMBER, p_autoextend IN VARCHAR2, p_max_mb IN NUMBER,
                              p_directory IN VARCHAR2 DEFAULT NULL, p_file_name IN VARCHAR2 DEFAULT NULL) IS
    v_name VARCHAR2(30);
  BEGIN
    IF NOT REGEXP_LIKE(p_name, '^[A-Za-z][A-Za-z0-9_]{0,29}$') THEN
      RAISE_APPLICATION_ERROR(-20004, 'tablespace name: letters, digits and _, starting with a letter');
    END IF;
    v_name := UPPER(p_name);
    check_size(p_size_mb);
    EXECUTE IMMEDIATE 'CREATE SMALLFILE TABLESPACE ' || v_name || ' DATAFILE ''' || build_path(dir_of('SYSTEM'), LOWER(v_name) || '01.dbf', p_directory, p_file_name)
      || ''' SIZE ' || TO_CHAR(TRUNC(p_size_mb)) || 'M' || auto_clause(p_autoextend, p_max_mb, p_size_mb);
  END;
  PROCEDURE add_datafile(p_tablespace IN VARCHAR2, p_size_mb IN NUMBER, p_autoextend IN VARCHAR2, p_max_mb IN NUMBER,
                         p_directory IN VARCHAR2 DEFAULT NULL, p_file_name IN VARCHAR2 DEFAULT NULL) IS
    v_ts VARCHAR2(128);
    v_n PLS_INTEGER;
  BEGIN
    v_ts := user_tablespace(p_tablespace);
    check_size(p_size_mb);
    SELECT COUNT(*) + 1 INTO v_n FROM dba_data_files WHERE tablespace_name = v_ts;
    EXECUTE IMMEDIATE 'ALTER TABLESPACE ' || v_ts || ' ADD DATAFILE ''' || build_path(dir_of(v_ts), LOWER(v_ts) || LPAD(v_n, 2, '0') || '.dbf', p_directory, p_file_name)
      || ''' SIZE ' || TO_CHAR(TRUNC(p_size_mb)) || 'M' || auto_clause(p_autoextend, p_max_mb, p_size_mb);
  END;
  PROCEDURE resize_datafile(p_file_id IN NUMBER, p_new_mb IN NUMBER) IS
    v_ts VARCHAR2(128);
  BEGIN
    check_size(p_new_mb);
    SELECT tablespace_name INTO v_ts FROM dba_data_files WHERE file_id = p_file_id;
    v_ts := user_tablespace(v_ts);
    EXECUTE IMMEDIATE 'ALTER DATABASE DATAFILE ' || TO_CHAR(TRUNC(p_file_id)) || ' RESIZE ' || TO_CHAR(TRUNC(p_new_mb)) || 'M';
  END;
  PROCEDURE set_autoextend(p_file_id IN NUMBER, p_autoextend IN VARCHAR2, p_max_mb IN NUMBER) IS
    v_ts VARCHAR2(128);
    v_size NUMBER;
  BEGIN
    SELECT tablespace_name, bytes / 1048576 INTO v_ts, v_size FROM dba_data_files WHERE file_id = p_file_id;
    v_ts := user_tablespace(v_ts);
    EXECUTE IMMEDIATE 'ALTER DATABASE DATAFILE ' || TO_CHAR(TRUNC(p_file_id)) || ' ' || TRIM(auto_clause(p_autoextend, p_max_mb, v_size));
  END;
END ts_admin;"""

READ_VIEWS = ("DBA_TABLESPACES", "DBA_DATA_FILES", "DBA_TEMP_FILES", "DBA_FREE_SPACE", "DBA_TABLESPACE_USAGE_METRICS")


def policy():
    parser = oc.configparser.ConfigParser()
    parser.read(oc.POLICY_PATH)
    section = parser["tablespace_management"]
    budgets = {k.lower(): int(v) for k, v in parser["storage_budget_mb"].items()} if parser.has_section("storage_budget_mb") else {}
    return {"user": section.get("delegated_user", "TS_MGR").upper(), "owner": section.get("owner_user", "TS_OWNER").upper(),
            "budgets": budgets, "prefix": section.get("allowed_directory_prefix", "").strip()}


def install(admin_conn, pol, password):
    """Run by the DBA (SYSDBA connected to that PDB). Installs or UPDATES the checking package. With a password it also creates the
    login (or resets its password); with an empty password an existing login is left untouched."""
    if password and (len(password) < 8 or '"' in password):
        raise ValueError("Password: at least 8 characters, no double quote.")
    cur = admin_conn.cursor()
    done = []
    exists = lambda name: bool(oc.run_query(cur, "SELECT 1 FROM dba_users WHERE username = :n", {"n": name}))
    if not password and not exists(pol["user"]):
        raise ValueError(f"{pol['user']} does not exist in this PDB yet: enter a password for it.")
    if not exists(pol["owner"]):
        cur.execute(f"CREATE USER {pol['owner']} NO AUTHENTICATION")
        done.append(f"created {pol['owner']} (a schema that owns the checking package; nobody can log in as it)")
    for privilege in ("CREATE TABLESPACE", "ALTER TABLESPACE", "ALTER DATABASE"):
        cur.execute(f"GRANT {privilege} TO {pol['owner']}")
    for view in ("DBA_DATA_FILES", "DBA_TABLESPACES"):
        cur.execute(f"GRANT SELECT ON {view} TO {pol['owner']}")
    prefix = pol["prefix"]
    if prefix and not oc.DIR_RE.match(prefix):
        raise ValueError("policy.ini allowed_directory_prefix: letters, digits and _ . / - only")
    cur.execute(PACKAGE_SPEC.replace("&PREFIX&", prefix))
    cur.execute(PACKAGE_BODY)
    errors = oc.run_query(cur, "SELECT line, text FROM dba_errors WHERE owner = :o AND name = 'TS_ADMIN' ORDER BY sequence", {"o": pol["owner"]})
    if errors:
        raise ValueError("The package did not compile: " + "; ".join(e["TEXT"] for e in errors[:3]))
    done.append(f"installed/updated package {pol['owner']}.TS_ADMIN (no size cap; datafile paths only under {pol['prefix'] or 'any directory'})")
    if password:
        if not exists(pol["user"]):
            cur.execute(f'CREATE USER {pol["user"]} IDENTIFIED BY "{password}"')          # owns nothing: no tablespace or quota needed
            done.append(f"created {pol['user']}")
        else:
            cur.execute(f'ALTER USER {pol["user"]} IDENTIFIED BY "{password}"')
            done.append(f"{pol['user']} already existed: password reset")
    else:
        done.append(f"{pol['user']} left unchanged (its password was not touched)")
    cur.execute(f"GRANT CREATE SESSION TO {pol['user']}")
    cur.execute(f"GRANT EXECUTE ON {pol['owner']}.ts_admin TO {pol['user']}")
    for view in READ_VIEWS:
        cur.execute(f"GRANT SELECT ON {view} TO {pol['user']}")
    cur.execute(f"GRANT SELECT ON v_$asm_diskgroup TO {pol['user']}")
    done.append(f"{pol['user']} may only read tablespace/datafile information and execute the package")
    return done


def set_pdb_storage_limit(admin_conn, max_mb):
    """Oracle-enforced cap on the total size of the PDB (blank/None = UNLIMITED). SYSDBA connected to the PDB."""
    cur = admin_conn.cursor()
    if max_mb in (None, ""):
        cur.execute("ALTER PLUGGABLE DATABASE STORAGE (MAXSIZE UNLIMITED)")
        return "storage limit removed (UNLIMITED)"
    value = int(max_mb)
    if not 100 <= value <= 10_000_000:
        raise ValueError("Storage limit must be between 100 and 10,000,000 MB.")
    cur.execute(f"ALTER PLUGGABLE DATABASE STORAGE (MAXSIZE {value}M)")
    return f"Oracle will refuse to grow this PDB beyond {value} MB in total"


DATAFILE_SQL = """
    SELECT d.con_id, d.tablespace_name, ts.contents, ts.status, ts.bigfile, d.file_id, d.file_name, ROUND(d.bytes / 1048576) size_mb,
           NVL(ROUND(f.free_bytes / 1048576), 0) free_mb, d.autoextensible, ROUND(d.maxbytes / 1048576) max_mb
    FROM cdb_data_files d
    JOIN cdb_tablespaces ts ON ts.con_id = d.con_id AND ts.tablespace_name = d.tablespace_name
    LEFT JOIN (SELECT con_id, file_id, SUM(bytes) free_bytes FROM cdb_free_space GROUP BY con_id, file_id) f
           ON f.con_id = d.con_id AND f.file_id = d.file_id
    WHERE d.con_id > 2 ORDER BY d.con_id, d.tablespace_name, d.file_id"""


def load_storage(cur):
    """Read the storage of EVERY PDB from the CDB root with the read-only monitoring account (no extra login needed)."""
    data = {
        "pdbs": oc.run_query(cur, "SELECT con_id, name, open_mode, ROUND(total_size / 1048576) total_mb, ROUND(max_size / 1048576) limit_mb "
                                  "FROM v$pdbs WHERE con_id > 2 ORDER BY con_id"),
        "files": oc.run_query(cur, DATAFILE_SQL),
        "temps": oc.run_query(cur, "SELECT con_id, tablespace_name, file_name, ROUND(bytes / 1048576) size_mb, autoextensible, "
                                   "ROUND(maxbytes / 1048576) max_mb FROM cdb_temp_files WHERE con_id > 2 ORDER BY con_id, file_name"),
        "defaults": oc.run_query(cur, "SELECT con_id, property_value FROM cdb_properties WHERE property_name = 'DEFAULT_PERMANENT_TABLESPACE'"),
        "filesystems": None,
        "asm": [],
        "edition": oc.run_query(cur, "SELECT banner FROM v$version WHERE ROWNUM = 1")[0]["BANNER"],
    }
    try:     # filled by the collector (lab/fs_collector.sh); absent until it is installed
        data["filesystems"] = oc.run_query(cur, "SELECT host, directory, mount, total_mb, used_mb, free_mb, "
                                                "TO_CHAR(collected_at, 'YYYY-MM-DD HH24:MI') collected FROM c##fsmon.fs_usage")
    except oracledb.Error:
        pass
    try:
        data["asm"] = oc.run_query(cur, "SELECT name, ROUND(free_mb) free_mb, ROUND(total_mb) total_mb FROM v$asm_diskgroup")
    except oracledb.Error:
        pass
    return data


def user_tablespaces(storage, pdb_name):
    """(ordinary permanent tablespaces of one PDB, its default permanent tablespace): what a new user can really be given."""
    pdb = next((p for p in storage["pdbs"] if p["NAME"] == pdb_name), None)
    if pdb is None:
        return [], None
    names = sorted({f["TABLESPACE_NAME"] for f in storage["files"]
                    if f["CON_ID"] == pdb["CON_ID"] and f["CONTENTS"] == "PERMANENT" and f["TABLESPACE_NAME"] not in ("SYSTEM", "SYSAUX")})
    default = next((d["PROPERTY_VALUE"] for d in storage["defaults"] if d["CON_ID"] == pdb["CON_ID"]), None)
    return names, default


def _pct(part, whole):
    return f"{100 * part / whole:.1f}" if whole else "0.0"


def _grow(mb):
    """Show the 32 TB 'unlimited' autoextend maximum as the word unlimited."""
    return "unlimited" if int(mb) >= 1_000_000 else int(mb)


def _directory(path):
    return path.rsplit("/", 1)[0]


def _filesystem_for(directory, filesystems):
    """The collector row for a datafile directory: exact directory first, else the longest matching mount."""
    best = None
    for row in filesystems or []:
        if row["DIRECTORY"] == directory:
            return row
        if directory.startswith(row["MOUNT"].rstrip("/") + "/") or row["MOUNT"] == "/":
            if best is None or len(row["MOUNT"]) > len(best["MOUNT"]):
                best = row
    return best


def pdb_view(storage, con_id):
    """Everything the tab shows for one PDB, plus the 'info' structure the calculators use."""
    pdb = next(p for p in storage["pdbs"] if p["CON_ID"] == con_id)
    files = [f for f in storage["files"] if f["CON_ID"] == con_id]
    temps = [t for t in storage["temps"] if t["CON_ID"] == con_id]
    file_rows, by_ts = [], {}
    for f in files:
        size, free = int(f["SIZE_MB"]), int(f["FREE_MB"])
        used = size - free
        file_rows.append({"TABLESPACE": f["TABLESPACE_NAME"], "DATAFILE": f["FILE_NAME"], "SIZE_MB": size, "USED_MB": used,
                          "USED_PCT": _pct(used, size), "FREE_MB": free, "FREE_PCT": _pct(free, size),
                          "AUTOEXTEND": f["AUTOEXTENSIBLE"], "MAX_MB": _grow(f["MAX_MB"]) if f["AUTOEXTENSIBLE"] == "YES" else "-"})
        slot = by_ts.setdefault(f["TABLESPACE_NAME"], {"TYPE": f["CONTENTS"], "STATUS": f["STATUS"], "BIGFILE": f["BIGFILE"], "FILES": 0, "SIZE": 0, "USED": 0, "FREE": 0, "GROW": 0})
        slot["FILES"] += 1
        slot["SIZE"] += size
        slot["USED"] += used
        slot["FREE"] += free
        slot["GROW"] += int(f["MAX_MB"]) if f["AUTOEXTENSIBLE"] == "YES" else size
    for t in temps:
        size = int(t["SIZE_MB"])
        file_rows.append({"TABLESPACE": t["TABLESPACE_NAME"], "DATAFILE": t["FILE_NAME"], "SIZE_MB": size, "USED_MB": "n/a",
                          "USED_PCT": "n/a", "FREE_MB": "n/a", "FREE_PCT": "n/a", "AUTOEXTEND": t["AUTOEXTENSIBLE"], "MAX_MB": _grow(t["MAX_MB"]) if t["AUTOEXTENSIBLE"] == "YES" else "-"})
        slot = by_ts.setdefault(t["TABLESPACE_NAME"], {"TYPE": "TEMPORARY", "STATUS": "ONLINE", "FILES": 0, "SIZE": 0, "USED": 0, "FREE": 0, "GROW": 0, "TEMP": True})
        slot["FILES"] += 1
        slot["SIZE"] += size
        slot["GROW"] += int(t["MAX_MB"]) if t["AUTOEXTENSIBLE"] == "YES" else size
    ts_rows = []
    for name, s in sorted(by_ts.items()):
        temp = s.get("TEMP", False)
        ts_rows.append({"TABLESPACE": name, "TYPE": s["TYPE"], "BIGFILE": s.get("BIGFILE", "NO"), "FILES": s["FILES"], "SIZE_MB": s["SIZE"],
                        "USED_MB": "n/a" if temp else s["USED"], "USED_PCT": "n/a" if temp else _pct(s["USED"], s["SIZE"]),
                        "FREE_MB": "n/a" if temp else s["FREE"], "FREE_PCT": "n/a" if temp else _pct(s["FREE"], s["SIZE"]),
                        "CAN_GROW_TO_MB": _grow(s["GROW"])})
    # file systems under the datafiles
    mounts = {}
    for path, size, tablespace in [(f["FILE_NAME"], int(f["SIZE_MB"]), f["TABLESPACE_NAME"]) for f in files] + \
                                  [(t["FILE_NAME"], int(t["SIZE_MB"]), t["TABLESPACE_NAME"]) for t in temps]:
        directory = _directory(path)
        fs = _filesystem_for(directory, storage["filesystems"])
        key = fs["MOUNT"] if fs else directory
        slot = mounts.setdefault(key, {"fs": fs, "pdb_mb": 0, "tablespaces": set()})
        slot["pdb_mb"] += size
        slot["tablespaces"].add(tablespace)
    fs_rows = []
    for key, slot in sorted(mounts.items()):
        fs = slot["fs"]
        row = {"FILE_SYSTEM": key, "TABLESPACES": ", ".join(sorted(slot["tablespaces"])), "THIS_PDB_FILES_MB": slot["pdb_mb"]}
        if fs:
            total, used, free = int(fs["TOTAL_MB"]), int(fs["USED_MB"]), int(fs["FREE_MB"])
            row.update({"FS_TOTAL_MB": total, "FS_USED_MB": used, "FS_USED_PCT": _pct(used, total), "FS_FREE_MB": free,
                        "FS_FREE_PCT": _pct(free, total), "AS_OF": fs["COLLECTED"]})
        else:
            row.update({"FS_TOTAL_MB": "n/a", "FS_USED_MB": "n/a", "FS_USED_PCT": "n/a", "FS_FREE_MB": "n/a", "FS_FREE_PCT": "n/a",
                        "AS_OF": "no collector data"})
        fs_rows.append(row)
    info = {
        "tablespaces": [{"TABLESPACE_NAME": n, "CONTENTS": s["TYPE"], "STATUS": s["STATUS"], "BIGFILE": s.get("BIGFILE", "NO"), "FILES": s["FILES"], "FILE_MB": s["SIZE"],
                         "USED_MB": s["USED"], "FREE_IN_FILES_MB": s["FREE"], "MAX_MB": s["GROW"]} for n, s in sorted(by_ts.items())],
        "datafiles": [{"FILE_ID": f["FILE_ID"], "TABLESPACE_NAME": f["TABLESPACE_NAME"], "SIZE_MB": f["SIZE_MB"],
                       "AUTOEXTENSIBLE": f["AUTOEXTENSIBLE"], "MAX_MB": f["MAX_MB"], "DIRECTORY": _directory(f["FILE_NAME"]) + "/",
                       "FILE_NAME": f["FILE_NAME"].rsplit("/", 1)[1]} for f in files],
        "total_mb": int(pdb["TOTAL_MB"]), "limit_mb": int(pdb["LIMIT_MB"]) or None, "asm": storage["asm"],
    }
    return {"pdb": pdb, "files": file_rows, "tablespaces": ts_rows, "filesystems": fs_rows, "info": info}


def headroom(info, budget_mb):
    """Return (rows, room_mb): the limits that apply and how many MB the PDB may still grow (None = nothing known)."""
    size, rows, room = info["total_mb"], [], []
    if info["limit_mb"] is not None:
        rows.append({"LIMIT": "Oracle storage limit for this PDB", "MB": str(info["limit_mb"]), "STILL_AVAILABLE_MB": str(info["limit_mb"] - size)})
        room.append(info["limit_mb"] - size)
    if budget_mb:
        rows.append({"LIMIT": "Storage budget declared in policy.ini", "MB": str(budget_mb), "STILL_AVAILABLE_MB": str(budget_mb - size)})
        room.append(budget_mb - size)
    for group in info["asm"]:
        rows.append({"LIMIT": f"ASM disk group {group['NAME']} (free)", "MB": group["TOTAL_MB"], "STILL_AVAILABLE_MB": group["FREE_MB"]})
        room.append(int(group["FREE_MB"]))
    return rows, (min(room) if room else None)


def call(cur, pol, procedure, *args):
    """Run one package procedure with bind variables; return the SQL-free description for the audit log."""
    placeholders = ", ".join(f":{i + 1}" for i in range(len(args)))
    cur.execute(f"BEGIN {pol['owner']}.ts_admin.{procedure}({placeholders}); END;", list(args))
