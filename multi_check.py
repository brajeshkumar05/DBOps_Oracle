#!/usr/bin/env python3
"""Step 2: check many databases from this Mac (the client) in one run.

Run:   ./run.sh multi_check.py [--target lab_pdb]
Reads targets.ini, tries every target and prints one status line each. A target that fails
(wrong password, no listener, timeout) is reported and the run continues with the next one.
Exit code 0 = every target answered (some may be WARN), 1 = at least one failed (so cron/CI can alert on it).
Read-only. RAC-ready: counts the instances of the database with gv$instance.
"""
import argparse
import re
import sys
import time

import oracledb

import ora_common

SQL_INSTANCES = ("SELECT COUNT(*), SUM(CASE WHEN status = 'OPEN' THEN 1 ELSE 0 END), MIN(version_full) "
                 "FROM gv$instance")
SQL_DATABASE = "SELECT open_mode, log_mode, database_role FROM v$database"
SQL_CLIENT = ("SELECT SYS_CONTEXT('USERENV', 'HOST'), SYS_CONTEXT('USERENV', 'IP_ADDRESS'), "
              "SYS_CONTEXT('USERENV', 'SERVICE_NAME') FROM dual")


def short_error(err):
    """One readable line: drop the Help: link and the CONNECTION_ID, keep the cause on the 2nd line."""
    text = " ".join(l.strip() for l in str(err).splitlines() if l.strip() and not l.strip().startswith("Help:"))
    return re.sub(r"\s*\(CONNECTION_ID=[^)]*\)\.?", "", text)


def check(name, target):
    """Return a result dict for one target; never raises."""
    started = time.monotonic()
    result = {"target": name, "status": "OK", "detail": "", "client_seen_as": "", "ms": 0}
    try:
        with ora_common.connect(target) as connection:
            cur = connection.cursor()
            total, open_count, version = cur.execute(SQL_INSTANCES).fetchone()
            open_mode, log_mode, role = cur.execute(SQL_DATABASE).fetchone()
            host, ip, service = cur.execute(SQL_CLIENT).fetchone()
            result["detail"] = f"{version} {role} {open_mode} {log_mode} instances {open_count}/{total} OPEN"
            result["client_seen_as"] = f"{host} {ip}"
            # a primary should be READ WRITE; a standby is normally MOUNTED or READ ONLY (WITH APPLY)
            expected = open_mode == "READ WRITE" if role == "PRIMARY" else open_mode in ("MOUNTED", "READ ONLY", "READ ONLY WITH APPLY")
            if open_count != total or not expected:
                result["status"] = "WARN"
    except oracledb.Error as err:
        result["status"] = "FAIL"
        result["detail"] = short_error(err)
    except RuntimeError as err:
        result["status"] = "FAIL"
        result["detail"] = str(err)
    result["ms"] = round((time.monotonic() - started) * 1000)
    return result


def main():
    parser = argparse.ArgumentParser(description="Health check of the databases in targets.ini")
    parser.add_argument("--target", help="check only this target")
    args = parser.parse_args()

    ora_common.load_env()
    targets = ora_common.load_targets()
    if args.target:
        if args.target not in targets:
            sys.exit(f"unknown target {args.target}; known: {', '.join(targets)}")
        targets = {args.target: targets[args.target]}

    results = [check(name, t) for name, t in targets.items()]

    print(f"{'TARGET':<18} {'STATUS':<6} {'MS':>6}  DETAIL  [server sees this client as]")
    for r in results:
        seen = f"  [{r['client_seen_as']}]" if r["client_seen_as"] else ""
        print(f"{r['target']:<18} {r['status']:<6} {r['ms']:>6}  {r['detail']}{seen}")
    failed = sum(1 for r in results if r["status"] == "FAIL")
    print(f"\n{len(results)} target(s) checked, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
