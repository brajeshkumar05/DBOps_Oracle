#!/usr/bin/env python3
"""Step 1 of the Oracle automation work: connect and report instance/database status, users and tables.

Run:   ./run.sh db_overview.py [--owner LAB]
Reads the connection settings from automation/.env (or the environment), uses python-oracledb in thin mode
(no Oracle client needed) and a least-privilege account (CREATE SESSION + SELECT_CATALOG_ROLE).
Everything is read-only. RAC-ready: gv$ views, inst_id in the output.
"""
import argparse
import os
import sys
from pathlib import Path

import oracledb


def load_env(path):
    """Tiny .env reader: KEY=VALUE lines; real environment variables win."""
    if path.exists():
        for line in path.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                os.environ.setdefault(key.strip(), value.strip())


def show(title, cursor, sql, binds=None):
    """Run a query and print it as an aligned text table."""
    print(f"\n=== {title}")
    cursor.execute(sql, binds or {})
    headers = [d[0] for d in cursor.description]
    rows = [["" if v is None else str(v) for v in row] for row in cursor.fetchall()]
    if not rows:
        print("(no rows)")
        return
    widths = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(headers)]
    print("  ".join(h.ljust(w) for h, w in zip(headers, widths)))
    print("  ".join("-" * w for w in widths))
    for r in rows:
        print("  ".join(v.ljust(w) for v, w in zip(r, widths)))


def main():
    parser = argparse.ArgumentParser(description="Oracle status, users and tables (read-only)")
    parser.add_argument("--owner", help="also list the tables of this schema, e.g. LAB")
    args = parser.parse_args()

    load_env(Path(__file__).with_name(".env"))
    try:
        user = os.environ["ORA_USER"]
        password = os.environ["ORA_PASSWORD"]
        dsn = f"{os.environ.get('ORA_HOST', 'localhost')}:{os.environ.get('ORA_PORT', '1521')}/{os.environ['ORA_SERVICE']}"
    except KeyError as missing:
        sys.exit(f"missing setting {missing}: fill automation/.env")

    try:
        connection = oracledb.connect(user=user, password=password, dsn=dsn)
    except oracledb.Error as err:
        sys.exit(f"cannot connect to {dsn} as {user}: {err}")

    with connection:
        print(f"connected to {dsn} as {user} (python-oracledb {oracledb.__version__}, "
              f"thin mode: {connection.thin}, server {connection.version})")
        cur = connection.cursor()
        show("Instance status (all RAC instances)", cur,
             "SELECT inst_id, instance_name, host_name, version_full, status, database_status, "
             "TO_CHAR(startup_time, 'YYYY-MM-DD HH24:MI') startup FROM gv$instance ORDER BY inst_id")
        show("Database", cur,
             "SELECT name, open_mode, log_mode, database_role, "
             "SYS_CONTEXT('USERENV', 'CON_NAME') connected_to FROM v$database")
        show("Users created by people (not Oracle-maintained)", cur,
             "SELECT username, account_status, profile, TO_CHAR(created, 'YYYY-MM-DD') created, "
             "TO_CHAR(last_login, 'YYYY-MM-DD HH24:MI') last_login FROM dba_users "
             "WHERE oracle_maintained = 'N' ORDER BY username")
        show("Tables per user", cur,
             "SELECT owner, COUNT(*) tables FROM dba_tables WHERE owner IN "
             "(SELECT username FROM dba_users WHERE oracle_maintained = 'N') GROUP BY owner ORDER BY owner")
        if args.owner:
            show(f"Tables of {args.owner.upper()}", cur,
                 "SELECT table_name, num_rows, TO_CHAR(last_analyzed, 'YYYY-MM-DD') last_analyzed "
                 "FROM dba_tables WHERE owner = :owner ORDER BY table_name",
                 {"owner": args.owner.upper()})


if __name__ == "__main__":
    main()
