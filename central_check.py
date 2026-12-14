#!/usr/bin/env python3
"""Step 4: ONE connection to the CDB root with a common user shows every PDB (central monitoring).

Run:   ./run.sh central_check.py [--target lab_cdb]
Needs a common user (C##PYMON) with CREATE SESSION + SELECT_CATALOG_ROLE granted CONTAINER=ALL and
SET CONTAINER_DATA = ALL. Read-only. RAC-ready: gv$ and inst_id.
"""
import argparse
import sys

import oracledb

import ora_common

QUERIES = {
    "Containers (root, seed and every PDB)":
        "SELECT con_id, name, open_mode, restricted, ROUND(total_size/1048576) size_mb FROM gv$containers ORDER BY con_id, inst_id",
    "Services running, per container":
        "SELECT con_id, inst_id, name FROM gv$services WHERE name NOT IN ('SYS$BACKGROUND', 'SYS$USERS') ORDER BY con_id, name, inst_id",
    "Users created by people, per container":
        "SELECT con_id, username, common, account_status FROM cdb_users WHERE oracle_maintained = 'N' ORDER BY con_id, username",
    "Tables per owner, per container":
        ("SELECT con_id, owner, COUNT(*) tables FROM cdb_tables WHERE owner IN "
         "(SELECT username FROM cdb_users WHERE oracle_maintained = 'N') GROUP BY con_id, owner ORDER BY con_id, owner"),
    "Datafile space per container (MB)":
        "SELECT con_id, ROUND(SUM(bytes)/1048576) mb FROM cdb_data_files GROUP BY con_id ORDER BY con_id",
}


def table(rows):
    if not rows:
        print("(no rows)")
        return
    heads = list(rows[0])
    widths = [max(len(h), *(len(r[h]) for r in rows)) for h in heads]
    print("  ".join(h.ljust(w) for h, w in zip(heads, widths)))
    print("  ".join("-" * w for w in widths))
    for r in rows:
        print("  ".join(r[h].ljust(w) for h, w in zip(heads, widths)))


def main():
    parser = argparse.ArgumentParser(description="Central view of all PDBs through the CDB root")
    parser.add_argument("--target", default="lab_cdb")
    args = parser.parse_args()
    ora_common.load_env()
    targets = ora_common.load_targets()
    if args.target not in targets:
        sys.exit(f"unknown target {args.target}; known: {', '.join(targets)}")
    try:
        connection = ora_common.connect(targets[args.target])
    except oracledb.Error as err:
        sys.exit(f"cannot connect to target {args.target}: {err}")
    with connection:
        cur = connection.cursor()
        con_name = ora_common.run_query(cur, "SELECT SYS_CONTEXT('USERENV','CON_NAME') con FROM dual")[0]["CON"]
        print(f"connected to {args.target} as {targets[args.target]['user']}, container {con_name}")
        if con_name != "CDB$ROOT":
            print("warning: not the CDB root; you will only see this one PDB (use the root service, e.g. FREE)")
        for title, sql in QUERIES.items():
            print(f"\n=== {title}")
            try:
                table(ora_common.run_query(cur, sql))
            except oracledb.Error as err:
                print("not available:", str(err).strip().splitlines()[0])


if __name__ == "__main__":
    main()
