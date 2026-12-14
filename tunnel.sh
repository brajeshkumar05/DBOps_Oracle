#!/usr/bin/env bash
# Open an SSH tunnel so DBOps on this Mac can reach a database listener that is only reachable from inside the network.
# The tunnel listens on 127.0.0.1 only. Leave this terminal open while you use the explorer; Ctrl-C closes the tunnel.
#
# Usage:
#   ./tunnel.sh <db-host>                                  straight to the database server (one password)
#   ./tunnel.sh <db-host> --jump <jump-host>               hop through the jump server to the database server (password for each hop)
#   ./tunnel.sh <db-host> --jump <jump-host> --from-jump   forward from the jump server itself (one password; the jump server must
#                                                          be allowed to reach <db-host>:1521, which firewalls often block)
# Options: --port <listener port, default 1521>  --local <local port, default 15210>  --user <ssh user, default: your ~/.ssh/config>
#
# Then in the explorer: server localhost, port 15210 (or --local), the service name, and your database account.
# RAC: give one NODE host name, not the SCAN name. A SCAN listener redirects the client to a node VIP, which the tunnel does not carry.
set -euo pipefail

usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }
[[ $# -ge 1 && $1 != -* ]] || usage
DB_HOST=$1; shift
JUMP="" PORT=1521 LOCAL=15210 SSH_USER="" FROM_JUMP=no
while [[ $# -gt 0 ]]; do
  case $1 in
    --jump) JUMP=${2:?}; shift 2 ;;
    --port) PORT=${2:?}; shift 2 ;;
    --local) LOCAL=${2:?}; shift 2 ;;
    --user) SSH_USER=${2:?}; shift 2 ;;
    --from-jump) FROM_JUMP=yes; shift ;;
    *) usage ;;
  esac
done

at() { [[ -n $SSH_USER ]] && echo "$SSH_USER@$1" || echo "$1"; }

if lsof -nP -iTCP:"$LOCAL" -sTCP:LISTEN >/dev/null 2>&1; then
  echo "Local port $LOCAL is already in use (an earlier tunnel?). Close it, or choose another with --local." >&2
  exit 1
fi

OPTS=(-N -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -L "127.0.0.1:$LOCAL:$DB_HOST:$PORT")
if [[ -z $JUMP ]]; then
  CMD=(ssh "${OPTS[@]}" "$(at "$DB_HOST")")
elif [[ $FROM_JUMP == yes ]]; then
  CMD=(ssh "${OPTS[@]}" "$(at "$JUMP")")
else
  CMD=(ssh -J "$(at "$JUMP")" "${OPTS[@]}" "$(at "$DB_HOST")")
fi

echo "Tunnel: localhost:$LOCAL  ->  $DB_HOST:$PORT${JUMP:+  (via $JUMP)}"
echo "In the explorer use: server localhost, port $LOCAL, and the database service name."
echo "Leave this window open; Ctrl-C closes the tunnel."
echo "+ ${CMD[*]}"
exec "${CMD[@]}"
