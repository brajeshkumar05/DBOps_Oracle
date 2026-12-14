"""Run the explorer's read-only SQL on a database server the way a DBA does by hand:

    ssh <server>                  (your own ssh command and ~/.ssh/config: ProxyJump, ProxyCommand, ControlMaster all apply)
    sudo su - oracle              (must not ask for a password)
    sqlplus -s / as sysdba        (OS authentication: no database password)

The app starts /usr/bin/ssh in a pseudo-terminal, exactly as you would type it, and types your password when ssh asks for one (the jump host
and the server: same password). With ControlMaster in ~/.ssh/config the sessions share one login, so most of the time no password is asked.
No database password and no listener access are needed. Each database you open gets its own sqlplus process on the server, kept open
between clicks, so a query costs one round trip. Results come back as CSV (SET MARKUP CSV ON, SQL*Plus 12.2 or later) and are handed to the UI
through a small cursor that looks like python-oracledb's (execute / description / fetchall / fetchone), so the UI's SQL is unchanged.

Read-only: the cursor accepts only SELECT / WITH and ALTER SESSION SET (container, NLS). Anything else is refused before it leaves this Mac.
Host keys: ssh checks them as always (~/.ssh/known_hosts). A host never seen before is not accepted here: ssh to it once in Terminal first.
"""
import codecs
import datetime as dt
import errno
import os
import pty
import re
import secrets
import select
import shutil
import signal
import socket
import threading
import time

import oracledb

HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")             # a host name or an alias from ~/.ssh/config
JUMP_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9._-]{0,63}@)?[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$")   # [user@]host[:port]
USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,63}$")
SID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_$#]{0,63}$")
HOME_RE = re.compile(r"^/[A-Za-z0-9_./+-]{1,400}$")

DEFAULT_CALL_TIMEOUT = 300.0        # seconds, when the UI gives none
PROCESSES_PER_DB = 3                 # sqlplus processes per database (the Overview checks PDBs in parallel)
LOGGED_IN = "__SSH_LOGGED_IN__"


class SshDbError(oracledb.DatabaseError):
    """Raised for every failure of this module, so the UI's 'except oracledb.Error' handling keeps working."""


# ------------------------------------------------------------------------------------------------ SSH plumbing
class PtyChannel:
    """A local program (ssh) on its own pseudo-terminal, with the few methods Shell needs (the same names as a paramiko channel).
    pty.fork makes the terminal the program's controlling tty, so ssh asks for passwords on it as it does in Terminal."""

    def __init__(self, argv, env=None):
        pid, fd = pty.fork()
        if pid == 0:                                       # child: become the program
            try:
                os.execvpe(argv[0], argv, env or os.environ)
            finally:
                os._exit(127)
        self.pid, self.fd, self.timeout, self.closed, self._status = pid, fd, 0.2, False, None

    def settimeout(self, seconds):
        self.timeout = seconds

    def recv(self, n):
        if self.closed:
            return b""
        ready, _, _ = select.select([self.fd], [], [], self.timeout)
        if not ready:
            raise socket.timeout()
        try:
            return os.read(self.fd, n)
        except OSError as err:                            # EIO: the program ended and the terminal closed
            if err.errno in (errno.EIO, errno.EBADF):
                return b""
            raise

    def send_ready(self):
        return not self.closed and bool(select.select([], [self.fd], [], 0)[1])

    def send(self, data):
        return os.write(self.fd, data)

    def exit_status_ready(self):
        if self._status is None:
            try:
                pid, status = os.waitpid(self.pid, os.WNOHANG)
            except ChildProcessError:
                pid, status = self.pid, 0
            if pid:
                self._status = status
        return self._status is not None

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            os.kill(self.pid, signal.SIGTERM)             # ssh ends the remote session: sqlplus gets SIGHUP and its query stops
        except ProcessLookupError:
            pass
        try:
            os.close(self.fd)
        except OSError:
            pass
        for _ in range(20):
            if self.exit_status_ready():
                break
            time.sleep(0.05)


class Shell:
    """An interactive shell on a pty channel, read with markers (a random token the command prints when it is done)."""

    def __init__(self, chan):
        self.chan = chan
        self.chan.settimeout(0.2)
        self.buf = ""
        self._dec = codecs.getincrementaldecoder("utf-8")("replace")

    @property
    def closed(self):
        return self.chan.closed or self.chan.exit_status_ready()

    def _pump(self):
        try:
            data = self.chan.recv(65536)
        except socket.timeout:
            return False
        if not data:
            raise SshDbError("SSH-CLOSED: the session on the server ended. Output was:\n" + self.buf[-2000:].strip())
        self.buf += self._dec.decode(data)
        return True

    def send(self, text):
        """Send while reading, so a large reply can never block a large request."""
        data = text.encode()
        while data:
            if self.chan.closed:
                raise SshDbError("SSH-CLOSED: the session on the server ended.")
            if self.chan.send_ready():
                n = self.chan.send(data[:32768])
                data = data[n:]
            else:
                self._pump()

    def expect(self, pattern, timeout):
        """Read until the regex matches; return (text before the match, match) and drop both from the buffer."""
        rx = re.compile(pattern)
        deadline = time.monotonic() + timeout
        start = 0
        while True:
            m = rx.search(self.buf, start)
            if m:
                before, self.buf = self.buf[:m.start()], self.buf[m.end():]
                return before, m
            start = max(0, len(self.buf) - 400)        # the marker may arrive split over two reads
            if time.monotonic() > deadline:
                raise TimeoutError
            self._pump()

    def quiet(self, seconds=1.0, timeout=15.0):
        """Read until nothing arrives for `seconds`; return what came."""
        deadline = time.monotonic() + timeout
        last = time.monotonic()
        while time.monotonic() < deadline and time.monotonic() - last < seconds:
            if self._pump():
                last = time.monotonic()
        text, self.buf = self.buf, ""
        return text

    def close(self):
        try:
            self.chan.close()
        except Exception:
            pass


def become_oracle(shell, os_user="oracle", timeout=25.0):
    """In a fresh login shell: sudo su - <os_user>, then make the shell quiet and scriptable."""
    shell.quiet(0.8, 10)                                   # banner, MOTD, first prompt
    shell.send(f"sudo su - {os_user}\n")
    said = shell.quiet(1.5, 10)
    if re.search(r"(?i)password", said):
        shell.send("\x03\n")                               # never type the password into sudo: stop here
        raise SshDbError(f"SUDO: 'sudo su - {os_user}' asked for a password. This app only works where it does not (NOPASSWD).")
    if re.search(r"(?i)not allowed|not in the sudoers|may not run sudo|incident will be reported", said):
        raise SshDbError(f"SUDO: not allowed to run 'sudo su - {os_user}': {said.strip()[-300:]}")
    deadline = time.monotonic() + timeout
    while True:                                            # the probe prints __OK_42_<user>__ only when it really runs
        shell.send("echo __OK_$((6*7))_$(id -un)__\n")
        try:
            _, m = shell.expect(r"__OK_42_([A-Za-z0-9._-]+)__", 3)
            if m.group(1) == os_user:
                break
        except TimeoutError:
            pass
        if time.monotonic() > deadline:
            raise SshDbError(f"SUDO: did not become {os_user} after 'sudo su - {os_user}'. Output was:\n{shell.buf[-800:].strip()}")
    # no line editing, no echo, no CR: the output is exactly what the commands print
    shell.send("set +o emacs +o vi 2>/dev/null; stty -echo -onlcr 2>/dev/null; unset TMOUT 2>/dev/null; echo __QT_$((1+1))__\n")
    shell.expect(r"__QT_2__\n?", 10)
    shell.quiet(0.3, 2)


def run_command(shell, cmd, timeout=30.0):
    """Run one shell command in an oracle shell; return (exit status, output)."""
    tok = secrets.token_hex(4)
    shell.send(f"echo __B{tok}_$((1+1))__; {cmd}; echo __E{tok}_$((1+1))_$?__\n")
    try:
        shell.expect(rf"__B{tok}_2__\n", timeout)
        out, m = shell.expect(rf"__E{tok}_2_(\d+)__\n?", timeout)
    except TimeoutError:
        raise SshDbError(f"SSH-TIMEOUT: '{cmd[:60]}' did not finish in {timeout:.0f} s") from None
    return int(m.group(1)), out


# ------------------------------------------------------------------------------------------------ the server
SSH = shutil.which("ssh") or "/usr/bin/ssh"
PASSWORD_PROMPT_RE = r"[Pp]assword[^\n]{0,40}:\s*$"


class SshHost:
    """One database server, reached with your own ssh command (so ~/.ssh/config applies). Keep it in the UI session; close() when done."""

    def __init__(self, host, user, password, jump=None, os_user="oracle", timeout=20.0):
        if not HOST_RE.match(host or ""):
            raise ValueError(f"Unexpected server name: {host!r}")
        if user and not USER_RE.match(user):
            raise ValueError(f"Unexpected user name: {user!r}")
        if jump and not JUMP_RE.match(jump):
            raise ValueError(f"Unexpected jump server: {jump!r}")
        if not USER_RE.match(os_user or ""):
            raise ValueError(f"Unexpected OS user: {os_user!r}")
        self.host, self.user, self.jump, self.os_user, self.timeout = host, user or None, jump or None, os_user, float(timeout)
        self._password = password or ""
        self.notes = []
        self.route = "ssh " + " ".join(self._ssh_args()[1:]) + "   (your ~/.ssh/config applies)"
        self._lock = threading.Lock()
        self._os_shell = None
        self._user_shells = {}          # other OS user (GoldenGate owner) -> shell after sudo su - <user>
        self._pools = {}                # (sid, home) -> SqlPlusPool

    def _ssh_args(self):
        args = [SSH, "-tt", "-e", "none", "-o", f"ConnectTimeout={int(self.timeout)}", "-o", "ServerAliveInterval=30",
                "-o", "StrictHostKeyChecking=yes", "-o", "NumberOfPasswordPrompts=1"]
        if self.user:
            args += ["-l", self.user]
        if self.jump:
            args += ["-J", self.jump]
        return args + [self.host]

    def _login_shell(self):
        """ssh to the server and wait for a marker printed by the remote side: only then is anything typed that is not a password."""
        argv = self._ssh_args() + [f"echo {LOGGED_IN}; exec sh -i"]
        shell = Shell(PtyChannel(argv))
        deadline, answered = time.monotonic() + 3 * self.timeout + 10, 0
        try:
            while True:
                try:
                    before, m = shell.expect(rf"{LOGGED_IN}\r?\n|{PASSWORD_PROMPT_RE}|\(yes/no[^\n]*\?\s*$", 2)
                except TimeoutError:
                    if time.monotonic() > deadline:
                        raise SshDbError(f"SSH-CONNECT: no login to {self.host} after {deadline:.0f} s. ssh said:\n{shell.buf.strip()[-600:]}") from None
                    continue
                if m.group(0).startswith(LOGGED_IN):
                    return shell
                if "yes/no" in m.group(0):
                    raise SshDbError(f"SSH-HOSTKEY: ssh has never seen the host key of this server (or the jump server). Run 'ssh {self.host}' "
                                     f"once in Terminal, check and accept the key, then log in here again.")
                if re.search(r"(?i)permission denied", before) or not self._password:
                    raise SshDbError(f"SSH-AUTH: the password was not accepted ({m.group(0).strip()}). Is the dynamic password still valid?")
                answered += 1
                if answered > 3:
                    raise SshDbError("SSH-AUTH: ssh keeps asking for a password: stopped so the account is not locked.")
                shell.send(self._password + "\n")         # the jump server first, then the server: the same password
        except SshDbError as err:
            text = shell.buf.strip()
            shell.close()
            if str(err).startswith("SSH-CLOSED"):          # ssh ended: show what it said
                said = str(err).split("Output was:", 1)[-1].strip()
                hint = " (Permission denied: wrong or expired password?)" if re.search(r"(?i)permission denied", said) else ""
                raise SshDbError(f"SSH-CONNECT: ssh {self.host} ended{hint}: {said[-600:] or text[-600:]}") from None
            raise

    def oracle_shell(self):
        shell = self._login_shell()
        try:
            become_oracle(shell, self.os_user)
        except Exception:
            shell.close()
            raise
        return shell

    def run(self, cmd, timeout=30.0):
        """A shell command as the oracle user (one shell kept open for these)."""
        with self._lock:
            if self._os_shell is None or self._os_shell.closed:
                self._os_shell = self.oracle_shell()
            try:
                return run_command(self._os_shell, cmd, timeout)
            except SshDbError:
                self._os_shell.close()
                self._os_shell = None
                raise

    def run_as(self, os_user, cmd, timeout=30.0):
        """A shell command as another OS user (for example the GoldenGate owner): sudo su - <os_user> in its own shell,
        kept open. Refused like the oracle login when sudo asks for a password or is not allowed."""
        if not os_user or os_user == self.os_user:
            return self.run(cmd, timeout)
        if not USER_RE.match(os_user):
            raise ValueError(f"Unexpected OS user: {os_user!r}")
        with self._lock:
            shell = self._user_shells.get(os_user)
            if shell is None or shell.closed:
                shell = self._login_shell()
                try:
                    become_oracle(shell, os_user)
                except Exception:
                    shell.close()
                    raise
                self._user_shells[os_user] = shell
            try:
                return run_command(shell, cmd, timeout)
            except SshDbError:
                shell.close()
                self._user_shells.pop(os_user, None)
                raise

    # -- databases on this server
    def databases(self):
        """Running instances (pmon) and /etc/oratab entries: [{sid, home, running, note}]."""
        script = ("for p in $(ps -eo pid,args | awk '$2 ~ /^ora_pmon_/ {print $1 \":\" substr($2, 10)}'); do "
                  "h=$(readlink /proc/${p%%:*}/exe 2>/dev/null); echo \"PMON|${p#*:}|${h%/bin/oracle*}\"; done; "
                  "cat /etc/oratab /var/opt/oracle/oratab 2>/dev/null | sed -e 's/#.*//' -e '/^ *$/d' -e 's/^/TAB|/'")
        _, out = self.run(script)
        return parse_databases(out)

    def pool(self, sid, home):
        if not SID_RE.match(sid or "") or not HOME_RE.match(home or ""):
            raise ValueError(f"Unexpected ORACLE_SID or ORACLE_HOME: {sid!r} {home!r}")
        with self._lock:
            key = (sid, home)
            if key not in self._pools:
                self._pools[key] = SqlPlusPool(self, sid, home)
            return self._pools[key]

    def connection(self, sid, home, container=None, call_timeout=None):
        return SshConnection(self.pool(sid, home), container, call_timeout)

    def close(self):
        for pool in self._pools.values():
            pool.close()
        self._pools = {}
        if self._os_shell:
            self._os_shell.close()
            self._os_shell = None
        for shell in self._user_shells.values():
            shell.close()
        self._user_shells = {}


def parse_databases(out):
    """pmon lines (PMON|sid|home from /proc, empty on AIX) and oratab lines (TAB|name:home:flag) -> list of databases.
    A RAC instance PRD1 takes its home from the oratab entry PRD (or PRD_1); ASM and the management database are left out."""
    running, tab = {}, {}
    for line in out.splitlines():
        parts = line.strip().split("|")
        if parts[0] == "PMON" and len(parts) >= 3:
            running[parts[1]] = parts[2].replace(" (deleted)", "").strip()
        elif parts[0] == "TAB" and len(parts) >= 2:
            fields = parts[1].split(":")
            if len(fields) >= 2 and fields[0].strip():
                tab[fields[0].strip()] = fields[1].strip()
    skip = lambda name: name.startswith(("+", "-")) or name.upper().startswith(("ASM", "MGMTDB", "APX"))
    homes = sorted({h for n, h in tab.items() if not skip(n)})
    result, used = [], set()
    for sid, home in sorted(running.items()):
        if skip(sid):
            continue
        note = "home from the running process" if home else ""
        if not home:
            base = re.sub(r"_?\d+$", "", sid)
            for name in (sid, base):
                if name in tab:
                    home, note = tab[name], f"home from oratab entry {name}"
                    used.add(name)
                    break
        if not home and len(homes) == 1:
            home, note = homes[0], "the only database home in oratab"
        for name in (sid, re.sub(r"_?\d+$", "", sid)):
            if tab.get(name) == home:
                used.add(name)
        result.append({"sid": sid, "home": home, "running": True, "note": note or "home unknown: type it"})
    for name, home in sorted(tab.items()):
        if not skip(name) and name not in used and name not in running:
            result.append({"sid": name, "home": home, "running": False, "note": "in oratab, no instance with this SID is running here"})
    return result


# ------------------------------------------------------------------------------------------------ sqlplus
SETUP = """SET ECHO OFF FEEDBACK OFF VERIFY OFF HEADING ON TIMING OFF TERMOUT ON PAUSE OFF
SET PAGESIZE 50000 LINESIZE 32767 TRIMOUT ON TRIMSPOOL ON TAB OFF
SET LONG 2000000 LONGCHUNKSIZE 32767 NUMWIDTH 38 ARRAYSIZE 500
SET SQLBLANKLINES ON DEFINE OFF SERVEROUTPUT OFF
SET SQLTERMINATOR OFF
SET MARKUP CSV ON DELIMITER , QUOTE ON
"""
NLS = ("ALTER SESSION SET NLS_DATE_FORMAT = 'YYYY-MM-DD HH24:MI:SS'\n/\n"
       "ALTER SESSION SET NLS_TIMESTAMP_FORMAT = 'YYYY-MM-DD HH24:MI:SS.FF6'\n/\n"
       "ALTER SESSION SET NLS_NUMERIC_CHARACTERS = '.,'\n/\n")


class SqlPlus:
    """One `sqlplus -s / as sysdba` running as oracle on the server, fed SQL and read as CSV."""

    def __init__(self, host, sid, home):
        self.sid, self.home = sid, home
        self.container = None           # None = where the login lands (CDB$ROOT, or the non-CDB)
        self.shell = host.oracle_shell()
        env = (f"export ORACLE_SID={sid} ORACLE_HOME={home} NLS_LANG=AMERICAN_AMERICA.AL32UTF8; "
               f"export PATH=$ORACLE_HOME/bin:$PATH LD_LIBRARY_PATH=$ORACLE_HOME/lib LIBPATH=$ORACLE_HOME/lib; "
               f"unset TWO_TASK ORACLE_PATH SQLPATH; cd /tmp; ")
        self.shell.send(env + "stty raw -echo 2>/dev/null; exec $ORACLE_HOME/bin/sqlplus -s -L / as sysdba\n")
        tok = "__READY_" + secrets.token_hex(6) + "__"
        self.shell.send(SETUP + NLS + "EXEC DBMS_APPLICATION_INFO.SET_MODULE('DBOPS', 'SSH')\n" + f"PROMPT {tok}\n")
        try:
            out, _ = self.shell.expect(re.escape(tok) + r"\n?", 60)
        except (TimeoutError, SshDbError) as err:
            text = self.shell.buf.strip() or str(err)
            self.close()
            raise SshDbError(f"SQLPLUS: could not start sqlplus / as sysdba for {sid} ({home}): {text[-800:]}") from None
        errors = [ln for ln in out.splitlines() if re.match(r"^(SP2-\d+|ORA-\d+|ERROR)", ln.strip())]
        if errors:
            self.close()
            hint = " (SET MARKUP CSV needs SQL*Plus 12.2 or later)" if any("SP2-0158" in e or "SP2-0735" in e for e in errors) else ""
            raise SshDbError(f"SQLPLUS: {sid}: " + " ".join(errors)[:800] + hint)

    @property
    def alive(self):
        return self.shell is not None and not self.shell.closed

    def query(self, sql, binds, timeout):
        """Run one statement; return (column names, rows as lists of str/None). Raises SshDbError with the ORA- text."""
        script = bind_script(binds) + wrap_sql(inline_dates(sql, binds)) + "\n/\n"
        tok = "__END_" + secrets.token_hex(6) + "__"
        self.shell.send(script + f"PROMPT {tok}\n")
        try:
            out, _ = self.shell.expect(re.escape(tok) + r"\n?", timeout)
        except TimeoutError:
            self.close()                # the only way to stop a running statement here: end the session (sqlplus gets SIGHUP)
            raise SshDbError(f"DPY-4024: call timeout of {timeout:.0f} s exceeded: the query was cancelled") from None
        except SshDbError:
            self.close()
            raise
        return parse_csv_output(out)

    def switch(self, container):
        """Move this session to a PDB (or back to CDB$ROOT) and set the NLS formats again for the new container."""
        self.query(f'ALTER SESSION SET CONTAINER = "{container or "CDB$ROOT"}"', {}, 60)
        for stmt in NLS.split("\n/\n"):
            if stmt.strip():
                self.query(stmt, {}, 60)
        self.container = container

    def close(self):
        if self.shell:
            self.shell.close()
        self.shell = None


class SqlPlusPool:
    """Up to PROCESSES_PER_DB sqlplus sessions for one database, created when needed."""

    def __init__(self, host, sid, home):
        self.host, self.sid, self.home = host, sid, home
        self.idle, self.count = [], 0
        self.cond = threading.Condition()
        self.is_cdb = None
        self._version = None

    def acquire(self, timeout=120):
        deadline = time.monotonic() + timeout
        with self.cond:
            while True:
                while self.idle:
                    proc = self.idle.pop()
                    if proc.alive:
                        return proc
                    self.count -= 1
                if self.count < PROCESSES_PER_DB:
                    self.count += 1
                    break
                if not self.cond.wait(max(0.1, deadline - time.monotonic())) and time.monotonic() > deadline:
                    raise SshDbError("SSH-BUSY: all sqlplus sessions for this database are busy")
        try:
            return SqlPlus(self.host, self.sid, self.home)
        except Exception:
            with self.cond:
                self.count -= 1
                self.cond.notify()
            raise

    def release(self, proc):
        with self.cond:
            if proc.alive:
                self.idle.append(proc)
            else:
                self.count -= 1
            self.cond.notify()

    def run(self, sql, binds, container, timeout):
        proc = self.acquire()
        try:
            if container != proc.container:
                proc.switch(container)
            return proc.query(sql, binds, timeout)
        finally:
            self.release(proc)

    def version(self):
        if self._version is None:
            try:
                _, rows = self.run("SELECT version_full FROM v$instance", {}, None, 60)
            except SshDbError:
                _, rows = self.run("SELECT version FROM v$instance", {}, None, 60)
            self._version = rows[0][0] if rows else ""
        return self._version

    def close(self):
        with self.cond:
            for proc in self.idle:
                proc.close()
            self.idle, self.count = [], 0


# ------------------------------------------------------------------------------------------------ python-oracledb look-alike
ALLOWED_RE = re.compile(r"^(SELECT|WITH)\b|^ALTER\s+SESSION\s+SET\s+(CONTAINER|NLS_\w+|CURRENT_SCHEMA|STATISTICS_LEVEL)\s*=", re.I)
CONTAINER_SQL_RE = re.compile(r'^ALTER\s+SESSION\s+SET\s+CONTAINER\s*=\s*"?([A-Za-z][A-Za-z0-9_$#]*)"?\s*$', re.I)


def _strip_comments(sql):
    return re.sub(r"^(\s+|--[^\n]*\n|/\*.*?\*/)+", "", sql, flags=re.S)


class SshCursor:
    def __init__(self, conn):
        self.connection = conn
        self.description = None
        self._rows = []

    def execute(self, sql, parameters=None, **kwargs):
        binds = dict(parameters or {}, **kwargs)
        body = _strip_comments(sql).strip().rstrip(";").strip()
        if not ALLOWED_RE.match(body) or re.search(r"\bFOR\s+UPDATE\b", body, re.I):
            raise SshDbError("ORA-EXPLORER: refused: only queries run over the SSH connection (read-only). Statement: " + body[:80])
        m = CONTAINER_SQL_RE.match(body)
        if m:                           # remembered per connection; the shared sqlplus session switches before each query
            name = m.group(1).upper()
            self.connection.container = None if name == "CDB$ROOT" else name
            self.description, self._rows = None, []
            return self
        cols, rows = self.connection.run(body, binds)
        self.description = [(c, None, None, None, None, None, True) for c in cols] if cols else []      # a query with no rows: sqlplus prints no heading at all
        self._rows = [tuple(r) for r in rows]
        return self

    def fetchall(self):
        rows, self._rows = self._rows, []
        return rows

    def fetchone(self):
        return self._rows.pop(0) if self._rows else None

    def close(self):
        pass


class SshConnection:
    """What pi_connect returns in SSH mode: a container choice plus a call timeout over the shared sqlplus pool."""

    def __init__(self, pool, container=None, call_timeout=None):
        self.pool = pool
        self.container = container.upper() if container else None
        self.call_timeout = call_timeout or 0          # milliseconds, like python-oracledb
        self.module = self.action = None

    def cursor(self):
        return SshCursor(self)

    def run(self, sql, binds):
        timeout = self.call_timeout / 1000.0 if self.call_timeout else DEFAULT_CALL_TIMEOUT
        return self.pool.run(sql, binds, self.container, timeout)

    @property
    def version(self):
        return self.pool.version()

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


# ------------------------------------------------------------------------------------------------ text helpers (tested offline)
def _sql_literal(value):
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, (int, float)):
        return repr(value)
    return "'" + str(value).replace("'", "''") + "'"


def bind_script(binds):
    """SQL*Plus bind variables for the statement: VARIABLE declarations and one PL/SQL block that sets them. Dates are inlined instead."""
    plain = {k: v for k, v in (binds or {}).items() if not isinstance(v, (dt.date, dt.datetime))}
    if not plain:
        return ""
    lines = []
    for name, value in plain.items():
        if not re.match(r"^[A-Za-z][A-Za-z0-9_]{0,29}$", name):
            raise ValueError(f"Unexpected bind name: {name!r}")
        kind = "NUMBER" if isinstance(value, (int, float)) else "VARCHAR2(4000)"      # bool is an int too
        lines.append(f"VARIABLE {name} {kind}")
    lines.append("BEGIN")
    lines += [f"  :{name} := {_sql_literal(value)};" for name, value in plain.items()]
    lines += ["END;", "/"]
    return "\n".join(lines) + "\n"


def inline_dates(sql, binds):
    """SQL*Plus has no DATE bind variables: put date/time values into the text as TIMESTAMP literals."""
    for name, value in (binds or {}).items():
        if isinstance(value, (dt.date, dt.datetime)):
            if not isinstance(value, dt.datetime):
                value = dt.datetime(value.year, value.month, value.day)
            sql = re.sub(rf":{name}\b", f"TIMESTAMP '{value.strftime('%Y-%m-%d %H:%M:%S.%f')}'", sql)
    return sql


def wrap_sql(sql, width=2000):
    """SQL*Plus rejects input lines over 2499 characters: break long lines at a space outside quotes (lines with -- comments are left alone)."""
    out = []
    for line in sql.splitlines():
        while len(line) > width and "--" not in line:
            in_quote, cut = False, -1
            for i, ch in enumerate(line[:width]):
                if ch == "'":
                    in_quote = not in_quote
                elif ch == " " and not in_quote:
                    cut = i
            if cut <= 0:
                break
            out.append(line[:cut])
            line = line[cut + 1:]
        out.append(line)
    return "\n".join(out)


ERROR_START_RE = re.compile(r"(ERROR( at line \d+)?:|SP2-\d{4}|ORA-\d{5}|PLS-\d{5})")


def _error_text(text):
    lines = [ln for ln in text.splitlines() if re.match(r"^\s*(ORA|SP2|PLS)-\d+", ln)]
    return "\n".join(lines) if lines else text.strip()[-800:]


def _normalise_number(text):
    if text.startswith("."):
        return "0" + text
    if text.startswith("-."):
        return "-0" + text[1:]
    return text


def parse_csv_output(text):
    """SET MARKUP CSV ON QUOTE ON output -> (column names, rows). The header is all quoted; text values are quoted (\"\" escapes \"),
    numbers are not. An unquoted line that starts with ERROR / ORA- / SP2- at a record boundary is an error."""
    pos, n = 0, len(text)
    header, rows = None, []
    while pos < n:
        if text[pos] == "\n":
            pos += 1
            continue
        if text[pos] != '"' and (header is None or ERROR_START_RE.match(text, pos)):
            raise SshDbError(_error_text(text[pos:]))      # the heading is always quoted: anything else first is an error message
        fields, quoted = [], []
        while True:
            if pos < n and text[pos] == '"':
                pos += 1
                parts = []
                while True:
                    j = text.find('"', pos)
                    if j < 0:
                        raise SshDbError("SQLPLUS-PARSE: unterminated quoted value in the output")
                    parts.append(text[pos:j])
                    if j + 1 < n and text[j + 1] == '"':
                        parts.append('"')
                        pos = j + 2
                        continue
                    pos = j + 1
                    break
                fields.append("".join(parts))
                quoted.append(True)
                while pos < n and text[pos] not in ",\n":
                    pos += 1
            else:
                ends = [k for k in (text.find(",", pos), text.find("\n", pos)) if k >= 0]
                j = min(ends) if ends else n
                fields.append(text[pos:j].strip())
                quoted.append(False)
                pos = j
            if pos < n and text[pos] == ",":
                pos += 1
                continue
            pos += 1
            break
        if header is None:
            header = fields
        elif all(quoted) and fields == header:
            continue                    # the heading repeats after PAGESIZE rows
        else:
            rows.append([None if v == "" else (v if q else _normalise_number(v)) for v, q in zip(fields, quoted)])
    return (header or []), rows


# ------------------------------------------------------------------------------------------------ clusterware (run on demand from the UI)
# Where the Grid home is: olr.loc (written by the Grid install), the +ASM line of oratab, or the running ocssd.bin. Prints one line: GRID|<home>
GRID_HOME_SCRIPT = (
    "gh=$(sed -n 's/^crs_home=//p' /etc/oracle/olr.loc /var/opt/oracle/olr.loc 2>/dev/null | head -1); "
    "[ -z \"$gh\" ] && gh=$(sed -n 's/^+ASM[0-9]*:\\([^:]*\\):.*/\\1/p' /etc/oratab /var/opt/oracle/oratab 2>/dev/null | head -1); "
    "[ -z \"$gh\" ] && gh=$(ps -eo args | awk '$1 ~ /\\/bin\\/ocssd.bin$/ {sub(/\\/bin\\/ocssd.bin$/, \"\", $1); print $1; exit}'); "
    "echo \"GRID|$gh\"")

DB_UNIQUE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_$#]{0,29}$")


CW_GROUPS = ("crsctl", "srvctl", "ASM", "Other")
CW_DEFAULT = ("crsctl: cluster stack on every node", "crsctl: nodes (olsnodes)", "crsctl: every resource",
              "crsctl: resources not ONLINE", "srvctl: this database", "ASM: disk groups (lsdg)")


def clusterware_commands(grid_home, db_home, db_unique_name):
    """The read-only checks of the Instances tab, as (group, title, shell command). Fixed list: nothing typed by the user
    reaches the shell except the two homes and the database name, which are checked first."""
    if not HOME_RE.match(grid_home or "") or not HOME_RE.match(db_home or "") or not DB_UNIQUE_RE.match(db_unique_name or ""):
        raise ValueError(f"Unexpected grid home, database home or database name: {grid_home!r} {db_home!r} {db_unique_name!r}")
    g = f"ORACLE_HOME={grid_home} {grid_home}/bin"
    d = f"ORACLE_HOME={db_home} {db_home}/bin"
    dbn = db_unique_name
    asm = f"ORACLE_SID=$(ps -eo args | awk -F_ '$1 == \"asm\" && $2 == \"pmon\" {{print $3; exit}}') {g}/asmcmd"
    not_online = "awk '/^[^ -]/ {r = $1; next} /OFFLINE|INTERMEDIATE|UNKNOWN/ {print r \": \" $0; n++} END {if (!n) print \"none: every resource is ONLINE\"}'"

    def typed(t):
        return f"{g}/crsctl stat res -t -w \"TYPE = {t}\""
    checks = [
        # crsctl
        ("crsctl", "crsctl: cluster stack on every node", "check cluster -all", f"{g}/crsctl check cluster -all"),
        ("crsctl", "crsctl: stack on this node", "check crs", f"{g}/crsctl check crs"),
        ("crsctl", "crsctl: nodes (olsnodes)", "olsnodes -n -s -t -i", f"{g}/olsnodes -n -s -t -i"),
        ("crsctl", "crsctl: every resource", "stat res -t", f"{g}/crsctl stat res -t"),
        ("crsctl", "crsctl: resources not ONLINE", "stat res -t, filtered", f"{g}/crsctl stat res -t | {not_online}"),
        ("crsctl", "crsctl: lower stack on this node (-init)", "stat res -t -init", f"{g}/crsctl stat res -t -init"),
        ("crsctl", "crsctl: database resources", "stat res -t -w TYPE = ora.database.type", typed("ora.database.type")),
        ("crsctl", "crsctl: service resources", "stat res -t -w TYPE = ora.service.type", typed("ora.service.type")),
        ("crsctl", "crsctl: listener and SCAN resources", "stat res -t -w TYPE co listener",
         f"{g}/crsctl stat res -t -w \"TYPE co listener\""),
        ("crsctl", "crsctl: VIP resources", "stat res -t -w TYPE co vip", f"{g}/crsctl stat res -t -w \"TYPE co vip\""),
        ("crsctl", "crsctl: disk group and ASM resources", "stat res -t -w TYPE co ASM / diskgroup",
         f"{g}/crsctl stat res -t -w \"((TYPE co diskgroup) OR (TYPE co asm))\""),
        ("crsctl", "crsctl: server pools", "stat serverpool", f"{g}/crsctl stat serverpool"),
        ("crsctl", "crsctl: servers", "stat server", f"{g}/crsctl stat server"),
        ("crsctl", "crsctl: voting disks", "query css votedisk", f"{g}/crsctl query css votedisk"),
        ("crsctl", "crsctl: CSS timeouts (misscount, disktimeout, reboottime)", "get css misscount / disktimeout / reboottime",
         f"for p in misscount disktimeout reboottime; do {g}/crsctl get css $p; done"),
        ("crsctl", "crsctl: versions (active, release, software)", "query crs activeversion -f / releaseversion / softwareversion",
         f"{g}/crsctl query crs activeversion -f; {g}/crsctl query crs releaseversion; {g}/crsctl query crs softwareversion"),
        ("crsctl", "crsctl: patches (release patch, software patch)", "query crs releasepatch / softwarepatch",
         f"{g}/crsctl query crs releasepatch; {g}/crsctl query crs softwarepatch"),
        ("crsctl", "crsctl: cluster mode and node roles", "get cluster mode status / get node role status -all",
         f"{g}/crsctl get cluster mode status; {g}/crsctl get node role status -all"),
        ("crsctl", "crsctl: OCR location (ocrcheck -config)", "ocrcheck -config", f"{g}/ocrcheck -config"),
        ("crsctl", "crsctl: OCR backups", "ocrconfig -showbackup", f"{g}/ocrconfig -showbackup"),
        ("crsctl", "crsctl: network interfaces (oifcfg getif)", "oifcfg getif", f"{g}/oifcfg getif"),
        # srvctl
        ("srvctl", "srvctl: this database", f"status database -d {dbn} -v", f"{d}/srvctl status database -d {dbn} -v"),
        ("srvctl", "srvctl: this database's configuration", f"config database -d {dbn}", f"{d}/srvctl config database -d {dbn}"),
        ("srvctl", "srvctl: this database's services", f"status service -d {dbn}", f"{d}/srvctl status service -d {dbn}"),
        ("srvctl", "srvctl: service configuration (preferred and available)", f"config service -d {dbn}",
         f"{d}/srvctl config service -d {dbn}"),
        ("srvctl", "srvctl: every database in the cluster", "config database (each one's status)",
         f"for x in $({d}/srvctl config database); do {d}/srvctl status database -d $x; done"),
        ("srvctl", "srvctl: node applications (VIP, ONS, network)", "status nodeapps", f"{g}/srvctl status nodeapps"),
        ("srvctl", "srvctl: node applications configuration", "config nodeapps", f"{g}/srvctl config nodeapps"),
        ("srvctl", "srvctl: SCAN VIPs", "status scan / config scan", f"{g}/srvctl status scan; {g}/srvctl config scan"),
        ("srvctl", "srvctl: SCAN listeners", "status scan_listener / config scan_listener",
         f"{g}/srvctl status scan_listener; {g}/srvctl config scan_listener"),
        ("srvctl", "srvctl: listeners", "status listener / config listener", f"{g}/srvctl status listener; {g}/srvctl config listener"),
        ("srvctl", "srvctl: ASM", "status asm -detail / config asm", f"{g}/srvctl status asm -detail; {g}/srvctl config asm"),
        ("srvctl", "srvctl: disk groups", "status diskgroup for each", f"for x in $({asm} lsdg --suppressheader 2>/dev/null | awk '{{print $NF}}' | tr -d /); "
                                                                   f"do {g}/srvctl status diskgroup -g $x -detail; done"),
        ("srvctl", "srvctl: networks", "config network", f"{g}/srvctl config network"),
        ("srvctl", "srvctl: management database and CVU", "status mgmtdb / status cvu",
         f"{g}/srvctl status mgmtdb; {g}/srvctl status cvu"),
        # ASM
        ("ASM", "ASM: disk groups (lsdg)", "asmcmd lsdg", f"{asm} lsdg"),
        ("ASM", "ASM: disks (lsdsk -k)", "asmcmd lsdsk -k", f"{asm} lsdsk -k"),
        ("ASM", "ASM: running rebalance (lsop)", "asmcmd lsop", f"{asm} lsop"),
        ("ASM", "ASM: clients of each disk group (lsct)", "asmcmd lsct", f"{asm} lsct"),
        # other
        ("Other", "Clusterware alert log, last 100 lines", "tail -100 alert.log",
         f"gb=$(ORACLE_HOME={grid_home} {grid_home}/bin/orabase 2>/dev/null); tail -100 \"$gb/diag/crs/$(hostname -s)/crs/trace/alert.log\""),
    ]
    return checks


# ------------------------------------------------------------------------------------------------ Data Guard checks
TNS_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
SECRET_RE = re.compile(r"(?i)\b(PASSWORD|PASSWD|ENCRYPTKEY|AESKEY|IDENTIFIED\s+BY)(\s*=?\s*)(\"[^\"]*\"|'[^']*'|[^\s,;)]+)")


def mask_secrets(text):
    """Hide what follows PASSWORD, ENCRYPTKEY, IDENTIFIED BY ... (GoldenGate parameter files, dgmgrl output)."""
    return SECRET_RE.sub(lambda m: m.group(1) + m.group(2) + "*****", text or "")


def dataguard_commands(db_home, sid, members, aliases, trace_dir):
    """Read-only Data Guard checks: (group, title, what it runs, shell command). members = broker / db_unique names,
    aliases = TNS names of the standby destinations and fal_server, trace_dir = the database's Diag Trace directory."""
    if not HOME_RE.match(db_home or "") or not SID_RE.match(sid or ""):
        raise ValueError(f"Unexpected ORACLE_HOME or ORACLE_SID: {db_home!r} {sid!r}")
    members = [m for m in dict.fromkeys(members) if DB_UNIQUE_RE.match(m or "")]
    aliases = [a for a in dict.fromkeys(aliases) if TNS_ALIAS_RE.match(a or "")]
    env = f"ORACLE_SID={sid} ORACLE_HOME={db_home} {db_home}/bin"

    def dgmgrl(*cmds):
        return "; ".join(f"{env}/dgmgrl -silent / \"{c}\"" for c in cmds)
    checks = [
        ("Broker", "dgmgrl: configuration", "show configuration verbose", dgmgrl("show configuration verbose")),
        ("Broker", "dgmgrl: fast-start failover", "show fast_start failover", dgmgrl("show fast_start failover")),
        ("Broker", "dgmgrl: observers", "show observer", dgmgrl("show observer")),
        ("Broker", "dgmgrl: network between members", "validate network configuration for all", dgmgrl("validate network configuration for all")),
        ("Broker", "dgmgrl: static connect identifiers", "validate static connect identifier for all",
         dgmgrl("validate static connect identifier for all")),
    ]
    for m in members:
        checks.append(("Broker", f"dgmgrl: database {m} (status, lag, instances)", f"show database verbose {m}", dgmgrl(f"show database verbose {m}")))
        checks.append(("Broker", f"dgmgrl: is {m} ready for a switchover (validate)", f"validate database {m}", dgmgrl(f"validate database {m}")))
    for a in aliases:
        checks.append(("Network", f"tnsping {a} (where the other side is)", f"tnsping {a}", f"ORACLE_HOME={db_home} {db_home}/bin/tnsping {a}"))
    if trace_dir and HOME_RE.match(trace_dir):
        log = f"{trace_dir}/alert_{sid}.log"
        checks.append(("Alert log", "Alert log: Data Guard lines, last 80", "grep MRP|RFS|TT0|LNS|FAL|Media Recovery|ORA- alert.log",
                       f"grep -E 'MRP|RFS|TT0|LNS|NSS|FAL|Media Recovery|Recovery of Online Redo|Archived Log entry|Data Guard|ORA-|Fatal NI' "
                       f"{log} | tail -80"))
        checks.append(("Alert log", "Alert log: last 100 lines", "tail -100 alert.log", f"tail -100 {log}"))
    checks.append(("Network", "Listener status", "lsnrctl status", f"ORACLE_HOME={db_home} {db_home}/bin/lsnrctl status"))
    return checks


def dg_instance_hosts_command(db_home, sid, members):
    """For each broker member: its instances (show database), then each instance's StaticConnectIdentifier (show instance verbose),
    which holds the address of that node's local listener: the physical host or its VIP, not the SCAN."""
    if not HOME_RE.match(db_home or "") or not SID_RE.match(sid or ""):
        raise ValueError(f"Unexpected ORACLE_HOME or ORACLE_SID: {db_home!r} {sid!r}")
    env = f"ORACLE_SID={sid} ORACLE_HOME={db_home} {db_home}/bin/dgmgrl -silent /"
    awk = "awk '/Instance\\(s\\):/ {f = 1; next} f && (!NF || /:/) {f = 0} f && $1 ~ /^[A-Za-z0-9_$#]+$/ {print $1}'"
    parts = []
    for m in dict.fromkeys(members):
        if not DB_UNIQUE_RE.match(m or ""):
            continue
        parts.append(f"for i in $({env} \"show database {m}\" | {awk}); do echo \"DGI|{m}|$i\"; "
                     f"{env} \"show instance verbose $i on database {m}\" | grep -iE 'StaticConnectIdentifier|HostName|Host Name'; done")
    return "; ".join(parts) or "echo no member"


def parse_dg_instance_hosts(out):
    rows, cur = [], None
    for line in out.splitlines():
        if line.startswith("DGI|"):
            _, member, inst = line.strip().split("|", 2)
            cur = {"MEMBER": member, "INSTANCE": inst, "ADDRESS": ""}
            rows.append(cur)
        elif cur is not None:
            hosts = parse_tns_hosts(line)
            m = re.search(r"(?i)host\s?name\s*=\s*'?([A-Za-z0-9._-]+)", line)
            found = hosts + ([m.group(1)] if m else [])
            if found and not cur["ADDRESS"]:
                cur["ADDRESS"] = ", ".join(dict.fromkeys(found))
    return rows


def parse_tns_addresses(text):
    """(host, port) of every ADDRESS in a connect descriptor or tnsping output (HOST and PORT in either order)."""
    out = []
    for chunk in re.split(r"(?i)\(\s*ADDRESS\s*=", text or "")[1:]:
        h = re.search(r"(?i)\(\s*HOST\s*=\s*([^)\s]+)\s*\)", chunk)
        p = re.search(r"(?i)\(\s*PORT\s*=\s*(\d+)\s*\)", chunk)
        if h:
            out.append((h.group(1), p.group(1) if p else "1521"))
    return list(dict.fromkeys(out))


def tnsping_script(db_home, aliases):
    if not HOME_RE.match(db_home or ""):
        raise ValueError(f"Unexpected ORACLE_HOME: {db_home!r}")
    parts = [f"echo \"TNS|{a}\"; ORACLE_HOME={db_home} {db_home}/bin/tnsping {a} 2>&1 | grep -i 'HOST'"
             for a in dict.fromkeys(aliases) if TNS_ALIAS_RE.match(a or "")]
    return "; ".join(parts) or "echo no alias"


def parse_tnsping_script(out):
    """{alias: [(host, port)]} from tnsping_script output."""
    res, cur = {}, None
    for line in out.splitlines():
        if line.startswith("TNS|"):
            cur = line[4:].strip()
            res[cur] = []
        elif cur:
            res[cur] += [a for a in parse_tns_addresses(line) if a not in res[cur]]
    return res


def listener_services_script(db_home, addresses):
    """lsnrctl services against a remote listener address (the standby's SCAN): each instance it serves is listed with the
    address of its node listener (the node VIP). Read-only; a listener may refuse remote requests (TNS-01189 / TNS-01190)."""
    if not HOME_RE.match(db_home or ""):
        raise ValueError(f"Unexpected ORACLE_HOME: {db_home!r}")
    parts = []
    for h, p in list(dict.fromkeys(addresses))[:6]:
        if not RESOLVE_RE.match(h or "") or not str(p).isdigit():
            continue
        parts.append(f"echo \"LSN|{h}|{p}\"; ORACLE_HOME={db_home} {db_home}/bin/lsnrctl services "
                     f"'(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST={h})(PORT={int(p)})))' 2>&1 | head -600")
    return "; ".join(parts) or "echo no address"


def parse_listener_services(out):
    """-> (rows, errors). rows: LISTENER, SERVICE, INSTANCE, STATUS, ADDRESS (the node listener behind each instance)."""
    rows, errors, lsn, service, inst = {}, {}, "", "", None
    for line in out.splitlines():
        if line.startswith("LSN|"):
            lsn = ":".join(line[4:].strip().split("|")[:2])
            service, inst = "", None
            continue
        m = re.search(r'Service "([^"]+)" has', line)
        if m:
            service, inst = m.group(1), None
            continue
        m = re.search(r'Instance "([^"]+)", status (\w+)', line)
        if m:
            inst = rows.setdefault((lsn, service, m.group(1)), {"LISTENER": lsn, "SERVICE": service, "INSTANCE": m.group(1),
                                                                 "STATUS": m.group(2), "ADDRESS": []})
            continue
        if re.search(r"TNS-\d+|ORA-\d+", line):
            errors.setdefault(lsn, []).append(line.strip())
        if inst is not None:
            inst["ADDRESS"] += [h for h in parse_tns_hosts(line) if h not in inst["ADDRESS"]]
    out_rows = []
    for r in rows.values():
        r["ADDRESS"] = ", ".join(r["ADDRESS"])
        out_rows.append(r)
    return out_rows, {k: " ".join(dict.fromkeys(v))[:400] for k, v in errors.items()}


def dg_redo_peers_script(sid, extra_pids=()):
    """The other end of this node's redo transport, read from the live TCP connections: on a primary the redo shipping
    background processes (ora_tt*, ora_nss*, ora_nsa*, ora_lns*, ora_arc*) of this instance, on a standby the RFS processes
    (their pids come from v$dataguard_process / v$managed_standby). Needs ss (Linux)."""
    if not SID_RE.match(sid or ""):
        raise ValueError(f"Unexpected ORACLE_SID: {sid!r}")
    pids = " ".join(str(int(p)) for p in extra_pids if str(p).strip().isdigit())
    rfs = f"; for x in {pids}; do echo \"$x rfs\"; done" if pids else ""
    return ("p=$(ps -eo pid,args | awk -v s=\"_" + sid + "\" '$2 ~ /^ora_(tt|nss|nsa|lns|arc)[0-9a-z]*_/ && "
            "length($2) > length(s) && substr($2, length($2) - length(s) + 1) == s {print $1, $2}'" + rfs + "); "
            "echo \"$p\" | sed -e '/^$/d' -e 's/^/DGP|/'; "
            "l=$(echo \"$p\" | awk 'NF {printf \"%s%s\", (n++ ? \"|\" : \"\"), $1}'); "
            "if command -v ss >/dev/null 2>&1; then [ -z \"$l\" ] || ss -tnp state established 2>/dev/null | "
            "grep -E \"pid=($l),\" | head -300 | sed 's/^/NET|/'; else echo 'NOSS|'; fi")


def parse_dg_redo_peers(out):
    """-> (rows, ss_available). rows: PROCESS, PEER_IP, PEER_PORT, CONNECTIONS."""
    names, rows, has_ss = {}, {}, "NOSS|" not in out
    for line in out.splitlines():
        if line.startswith("DGP|"):
            f = line[4:].split()
            if len(f) >= 2:
                names[f[0]] = f[1]
        elif line.startswith("NET|"):
            addrs = [m for m in (ADDR_RE.match(t) for t in line[4:].split()) if m and m.group(2) != "*"]
            pid = re.search(r"pid=(\d+)", line)
            if len(addrs) < 2 or not pid:
                continue
            pip, pport = addrs[1].groups()
            pip = re.sub(r"^::ffff:", "", pip)
            name = names.get(pid.group(1), "pid " + pid.group(1))
            m = re.match(r"^(ora_[^_]+)_", name)
            prog = m.group(1) if m else name
            r = rows.setdefault((prog, pip, pport), {"PROCESS": prog, "PEER_IP": pip, "PEER_PORT": pport, "CONNECTIONS": 0})
            r["CONNECTIONS"] += 1
    return list(rows.values()), has_ss


RESOLVE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$")


def resolve_hosts(runner, names):
    """{name or IP: (ip, [names])} through getent hosts (or nslookup) on the server, which sees the same DNS as the databases."""
    names = [n for n in dict.fromkeys(names) if RESOLVE_RE.match(n or "")]
    if not names:
        return {}
    script = "; ".join(f"echo \"RES|{n}|$( (getent hosts {n} || nslookup {n} | awk '/name =|Name:|Address: / {{print $NF}}' | tr '\\n' ' ') 2>/dev/null | head -1)\""
                       for n in names[:40])
    _, out = runner(script, 60)
    res = {}
    for line in out.splitlines():
        if line.startswith("RES|"):
            _, n, ans = (line.rstrip() + "|").split("|", 3)[:3]
            words = [w.rstrip(".") for w in ans.split()]
            ips = [w for w in words if re.match(r"^[0-9.]+$|^[0-9a-fA-F:]+:[0-9a-fA-F:]*$", w)]
            hosts = [w for w in words if w not in ips]
            res[n] = (ips[0] if ips else "", list(dict.fromkeys(hosts)))
    return res


def physical_name(names):
    """The node name behind a VIP name (drnode1-vip.example.com -> drnode1): the usual naming, so a likely answer only."""
    for n in names:
        short = n.split(".")[0]
        if re.search(r"(?i)[-_]vip$", short):
            return re.sub(r"(?i)[-_]vip$", "", short)
    return names[0].split(".")[0] if names else ""


def parse_tns_hosts(text):
    """HOST=... values of a connect descriptor (tnsping output or a log_archive_dest service)."""
    return list(dict.fromkeys(re.findall(r"(?i)\(\s*HOST\s*=\s*([^)\s]+)\s*\)", text or "")))


# ------------------------------------------------------------------------------------------------ GoldenGate
GG_PROGRAMS = ("mgr", "extract", "replicat", "ServiceManager", "adminsrvr", "distsrvr", "recvsrvr", "pmsrvr")
# ps prints user names longer than 8 characters cut short (svcsgguser -> svcsggu+), so it prints the numeric uid here and the
# full name comes from getent passwd (or /etc/passwd).
GG_PS_SCRIPT = ("p=$(ps -eo uid,pid,etime,args | awk 'NR > 1 {n = split($4, p, \"/\"); b = p[n]; "
                "if (b ~ /^(mgr|extract|replicat|ServiceManager|adminsrvr|distsrvr|recvsrvr|pmsrvr)$/) {sub(/^ +/, \"\"); print \"GGP|\" $0}}'); "
                "echo \"$p\"; for u in $(echo \"$p\" | awk '{print substr($1, 5)}' | sort -u); do case $u in *[!0-9]*) continue;; esac; "
                "n=$(getent passwd $u 2>/dev/null | cut -d: -f1 | head -1); "
                "[ -n \"$n\" ] || n=$(awk -F: -v u=$u '$3 == u {print $1; exit}' /etc/passwd 2>/dev/null); echo \"UID|$u|$n\"; done")


def parse_gg_processes(out):
    """ps lines of GoldenGate programs -> (processes, {home: kind}); kind = classic (dirprm), deployment (Microservices) or software."""
    procs, homes = [], {}
    rank = {"software": 0, "classic": 1, "deployment": 1}
    names = {}
    for line in out.splitlines():
        if line.startswith("UID|"):
            _, uid, name = (line.strip() + "|").split("|")[:3]
            if name and USER_RE.match(name):
                names[uid] = name
    for line in out.splitlines():
        if not line.startswith("GGP|"):
            continue
        f = line[4:].split(None, 3)
        if len(f) < 4:
            continue
        user, pid, etime, args = f
        user = names.get(user, user)
        argv = args.split()
        prog = argv[0]
        base = prog.rsplit("/", 1)[-1]
        opts = {argv[i].upper(): argv[i + 1] for i in range(1, len(argv) - 1) if argv[i].upper() in ("PARAMFILE", "REPORTFILE", "PROCESSID", "INIFILE")}
        param = opts.get("PARAMFILE") or opts.get("INIFILE") or ""
        home, kind = "", ""
        m = re.match(r"^(/\S*?)/dirprm/[^/]+$", param)
        d = re.search(r"(/\S*?)/(etc/conf|var/lib|var/log)/", args)
        if m:
            home, kind = m.group(1), "classic"
        elif d:
            home, kind = d.group(1), "deployment"
        elif prog.startswith("/") and prog.endswith("/bin/" + base):
            home, kind = prog.rsplit("/", 2)[0], "software"
        elif prog.startswith("/"):
            home, kind = prog.rsplit("/", 1)[0], "classic"
        group = opts.get("PROCESSID") or ("MGR" if base == "mgr" else base)
        procs.append({"PROGRAM": base, "GROUP": group.upper() if base in ("mgr", "extract", "replicat") else group, "OS_USER": user,
                      "PID": pid, "RUNNING_FOR": etime, "HOME": home, "KIND": kind, "PARAM_FILE": param})
        if home and HOME_RE.match(home) and rank.get(kind, 0) >= rank.get(homes.get(home), -1):
            homes[home] = kind
        if kind == "deployment" and prog.startswith("/") and prog.endswith("/bin/" + base):
            homes.setdefault(prog.rsplit("/", 2)[0], "software")
    return procs, homes


def find_goldengate(host):
    _, out = host.run(GG_PS_SCRIPT)
    return parse_gg_processes(out)


def goldengate_commands(homes, db_home):
    """Read-only GoldenGate checks per home: (group, title, what it runs, shell command). homes = {path: classic | deployment | software}."""
    if not HOME_RE.match(db_home or ""):
        raise ValueError(f"Unexpected ORACLE_HOME: {db_home!r}")
    checks = []
    many = len(homes) > 1
    for h, kind in homes.items():
        if not HOME_RE.match(h or ""):
            raise ValueError(f"Unexpected GoldenGate home: {h!r}")
        tag = f" [{h}]" if many else ""
        if kind == "classic":
            def ggsci(*cmds, h=h):
                script = "\\n".join(cmds) + "\\n"
                return f"cd {h} && printf '{script}' | ORACLE_HOME={db_home} LD_LIBRARY_PATH={db_home}/lib:{h} ./ggsci"
            checks += [
                ("GGSCI", f"GGSCI: every process (info all){tag}", "info all", ggsci("info all")),
                ("GGSCI", f"GGSCI: Extract details{tag}", "info extract *, detail", ggsci("info extract *, detail")),
                ("GGSCI", f"GGSCI: Replicat details{tag}", "info replicat *, detail", ggsci("info replicat *, detail")),
                ("GGSCI", f"GGSCI: lag of every process{tag}", "lag extract * / lag replicat *", ggsci("lag extract *", "lag replicat *")),
                ("GGSCI", f"GGSCI: trails{tag}", "info exttrail * / info rmttrail *", ggsci("info exttrail *", "info rmttrail *")),
                ("GGSCI", f"GGSCI: Manager{tag}", "info mgr", ggsci("info mgr")),
                ("GGSCI", f"GGSCI: credential store aliases{tag}", "info credentialstore", ggsci("info credentialstore")),
                ("GGSCI", f"GGSCI: version{tag}", "ggsci -v", f"cd {h} && ORACLE_HOME={db_home} LD_LIBRARY_PATH={db_home}/lib:{h} ./ggsci -v"),
                ("Files", f"Error log ggserr.log, last 100 lines{tag}", "tail -100 ggserr.log", f"tail -100 {h}/ggserr.log"),
                ("Files", f"Errors and warnings in the reports{tag}", "grep ERROR|WARNING dirrpt/*.rpt",
                 f"grep -E 'ERROR|WARNING|OGG-[0-9]+' {h}/dirrpt/*.rpt 2>/dev/null | tail -60"),
                ("Files", f"Trail files, newest 20{tag}", "ls -lt dirdat; du -sh dirdat", f"ls -lt {h}/dirdat | head -21; du -sh {h}/dirdat"),
                ("Files", f"Discard files{tag}", "ls -lt dirrpt/*.dsc", f"ls -lt {h}/dirrpt/*.dsc 2>/dev/null | head -20; echo done"),
                ("Files", f"Parameter files (passwords hidden){tag}", "cat dirprm/*.prm, GLOBALS",
                 f"for f in {h}/GLOBALS {h}/dirprm/*.prm; do [ -r \"$f\" ] && echo \"===== $f\" && head -300 \"$f\"; done; echo"),
                ("Files", f"Patches (opatch lspatches){tag}", "OPatch/opatch lspatches", f"ORACLE_HOME={h} {h}/OPatch/opatch lspatches"),
            ]
        elif kind == "deployment":
            checks += [
                ("Files", f"Error log ggserr.log, last 100 lines{tag}", "tail -100 var/log/ggserr.log", f"tail -100 {h}/var/log/ggserr.log"),
                ("Files", f"Errors and warnings in the reports{tag}", "grep ERROR|WARNING var/lib/report/*.rpt",
                 f"grep -E 'ERROR|WARNING|OGG-[0-9]+' {h}/var/lib/report/*.rpt 2>/dev/null | tail -60"),
                ("Files", f"Trail files, newest 20{tag}", "ls -lt var/lib/data", f"ls -ltR {h}/var/lib/data | head -30; du -sh {h}/var/lib/data"),
                ("Files", f"Parameter files (passwords hidden){tag}", "cat etc/conf/ogg/*.prm",
                 f"for f in {h}/etc/conf/ogg/*.prm; do [ -r \"$f\" ] && echo \"===== $f\" && head -300 \"$f\"; done; echo"),
            ]
        else:
            checks += [("Files", f"Patches (opatch lspatches){tag}", "OPatch/opatch lspatches", f"ORACLE_HOME={h} {h}/OPatch/opatch lspatches")]
    return checks


def gg_home_kind(runner, home):
    """classic (has dirprm), deployment (has etc/conf/ogg) or '' for a GoldenGate home typed by the user."""
    if not HOME_RE.match(home or ""):
        raise ValueError(f"Unexpected GoldenGate home: {home!r}")
    _, out = runner(f"if [ -d {home}/dirprm ]; then echo KIND=classic; elif [ -d {home}/etc/conf/ogg ]; then echo KIND=deployment; else echo KIND=; fi")
    m = re.search(r"KIND=(\w*)", out)
    return m.group(1) if m else ""


def gg_params_script(homes):
    dirs = []
    for h, kind in homes.items():
        if not HOME_RE.match(h or ""):
            raise ValueError(f"Unexpected GoldenGate home: {h!r}")
        if kind == "classic":
            dirs.append(f"{h}/dirprm/*.prm")
        elif kind == "deployment":
            dirs.append(f"{h}/etc/conf/ogg/*.prm")
    if not dirs:
        return None
    return f"for f in {' '.join(dirs)}; do [ -r \"$f\" ] && echo \"PRM|$f\" && head -1000 \"$f\" | sed 's/^/L|/'; done; echo"


def parse_gg_params(out):
    """Parameter files -> one row per Extract / Replicat: what it reads, where it writes, which database and remote host."""
    files, cur = {}, None
    for line in out.splitlines():
        if line.startswith("PRM|"):
            cur = line[4:].strip()
            files[cur] = []
        elif line.startswith("L|") and cur:
            files[cur].append(line[2:])
    rows = []
    for path, lines in files.items():
        text = "\n".join(re.sub(r"--.*$", "", x) for x in lines)
        first = re.search(r"(?im)^\s*(EXTRACT|REPLICAT)\s+(\S+)", text)
        if not first:
            continue
        kind, group = first.group(1).upper(), first.group(2).upper()
        login = re.search(r"(?im)^\s*USERIDALIAS\s+(\S+)(?:\s+DOMAIN\s+(\S+))?", text)
        userid = re.search(r"(?im)^\s*USERID\s+([^\s,]+)", text)
        rmt = re.search(r"(?im)^\s*RMTHOST\s+([^\s,]+)(?:\s*,\s*(?:MGRPORT|PORT)\s+(\d+))?", text)
        trail = re.findall(r"(?im)^\s*(EXTTRAIL|RMTTRAIL)\s+([^\s,]+)", text)
        source_pdb = re.findall(r"(?im)^\s*SOURCECATALOG\s+(\S+)", text)
        stmts = re.findall(r"(?is)\b(TABLE|MAP|SEQUENCE)\s+([^;]+);", text)
        tables = [t for k, t in stmts if k.upper() == "TABLE"]
        maps = [t for k, t in stmts if k.upper() == "MAP"]
        sample = []
        for m in maps[:3]:
            mt = re.match(r"\s*([^,\s]+)\s*,\s*TARGET\s+([^,\s]+)", m, re.I)
            sample.append(f"{mt.group(1)} -> {mt.group(2)}" if mt else m.split(",")[0].strip())
        sample += [t.split(",")[0].strip() for t in tables[:3]]
        if kind == "EXTRACT":
            role = "Pump (trail -> remote)" if rmt and not (login or userid) or re.search(r"(?im)^\s*PASSTHRU", text) else "Extract (capture)"
            if rmt and role == "Extract (capture)":
                role = "Extract (capture) -> remote"
        else:
            role = "Replicat (apply)"
            if re.search(r"(?im)^\s*DBOPTIONS\s+.*INTEGRATEDPARAMS", text):
                role += ", integrated"
        rows.append({"GROUP": group, "ROLE": role, "DB_LOGIN": (f"alias {login.group(1)}" + (f" ({login.group(2)})" if login.group(2) else "")) if login
                     else mask_secrets(userid.group(1)) if userid else "",
                     "SOURCE_PDB": ", ".join(dict.fromkeys(source_pdb)), "WRITES_TO": ", ".join(f"{k.lower()} {v}" for k, v in trail),
                     "REMOTE_HOST": f"{rmt.group(1)}:{rmt.group(2)}" if rmt and rmt.group(2) else rmt.group(1) if rmt else "",
                     "TABLE_LINES": len(tables), "MAP_LINES": len(maps), "EXAMPLES": "; ".join(sample)[:300], "PARAM_FILE": path})
    return rows


def goldengate_params(runner, homes):
    script = gg_params_script(homes)
    if not script:
        return []
    _, out = runner(script, 60)
    return parse_gg_params(out)


GG_NET_PROCS = ("server", "recvsrvr", "distsrvr", "extract", "replicat", "mgr", "adminsrvr", "pmsrvr", "ServiceManager")


def gg_flow_script(homes, extra_ports=()):
    """Where the trails come from and go to: the TCP connections of the GoldenGate processes (collector 'server -p <port>',
    recvsrvr, extract, distsrvr ...) and the header of the newest file of every trail (its URI names the host that wrote it)."""
    ports = " ".join(str(int(p)) for p in extra_ports if str(p).isdigit())
    lines = ["echo \"ME|$(id -un)\"",
             "cp=$(ps -eo args | awk '{n = split($1, p, \"/\"); if (p[n] == \"server\") for (i = 2; i < NF; i++) if ($i == \"-p\") print $(i + 1)}' "
             "| sort -u | tr '\\n' ' ')",
             "echo \"COLLECTORS|$cp\"",
             "{ ss -tnp state established 2>/dev/null || netstat -an 2>/dev/null | grep -i estab; } | awk -v P=\" $cp " + ports + " \" "
             "'/\"(server|recvsrvr|distsrvr|extract|replicat|mgr)\"/ {print \"NET|\" $0; next} "
             "{for (i = 1; i <= NF; i++) {n = split($i, a, /[:.]/); if (n > 1 && a[n] != \"\" && index(P, \" \" a[n] \" \")) {print \"NET|\" $0; next}}}' | head -300"]
    for h, kind in homes.items():
        if not HOME_RE.match(h or ""):
            raise ValueError(f"Unexpected GoldenGate home: {h!r}")
        d = f"{h}/dirdat" if kind == "classic" else f"{h}/var/lib/data" if kind == "deployment" else None
        if not d:
            continue
        lines.append(f"for f in $(find {d} -type f 2>/dev/null | sed -e 's/[0-9]\\{{9\\}}$//' -e 't' -e 's/[0-9]\\{{6\\}}$//' | sort -u | head -40); do "
                     f"n=$(ls -t \"$f\"[0-9]* 2>/dev/null | head -1); [ -n \"$n\" ] || continue; "
                     f"echo \"TRAIL|$n|$(ls -l \"$n\" | awk '{{print $6, $7, $8}}')\"; "
                     f"head -c 8192 \"$n\" | tr -c '[:print:]' '\\n' | grep -E '^.{{4,}}$' | head -40 | sed 's/^/HDR|/'; done")
    return "; ".join(lines)


ADDR_RE = re.compile(r"^\[?([0-9A-Za-z.:%*_-]*?)\]?[:.](\d+|\*)$")


def parse_gg_flow(out):
    """-> (connections, trails). connections: direction (from the source / to the target), process, ports, peer address.
    trails: newest file of each trail with the host that wrote it (from the URI in its header) and the readable header words."""
    collectors, conns, trails, cur = set(), {}, [], None
    for line in out.splitlines():
        if line.startswith("COLLECTORS|"):
            collectors = set(line[11:].split())
        elif line.startswith("NET|"):
            f = line[4:].split()
            addrs = [m for m in (ADDR_RE.match(t) for t in f) if m and m.group(2) != "*"]
            if len(addrs) < 2:
                continue
            (_, lport), (pip, pport) = addrs[0].groups(), addrs[1].groups()
            pip = re.sub(r"^::ffff:", "", pip)
            proc = re.search(r'users:\(\("([^"]+)"', line)
            proc = proc.group(1) if proc else ""
            if lport in collectors or proc in ("server", "recvsrvr", "mgr"):
                direction = "IN: sends trails to this server (source side)"
            elif proc in ("extract", "distsrvr") or (not proc and pport not in collectors):
                direction = "OUT: this server sends trails to it (target side)"
            elif proc == "replicat":
                direction = "Replicat's database connection"
            else:
                direction = "other"
            key = (direction, pip, proc, lport if direction.startswith("IN") else pport)
            c = conns.setdefault(key, {"DIRECTION": direction, "PEER_IP": pip, "PEER_HOST": "", "PROCESS": proc or "(owned by another user)",
                                       "PORT": key[3], "CONNECTIONS": 0})
            c["CONNECTIONS"] += 1
        elif line.startswith("TRAIL|"):
            _, path, when = (line + "|").split("|")[:3]
            cur = {"TRAIL_FILE": path, "MODIFIED": when.strip(), "WRITTEN_BY_HOST": "", "SOURCE_PATH": "", "HEADER_WORDS": []}
            trails.append(cur)
        elif line.startswith("HDR|") and cur is not None:
            word = line[4:].strip()
            cur["HEADER_WORDS"].append(word)
            m = re.search(r"uri:([A-Za-z0-9_:-]*?)::(\S*)", word)
            if m and not cur["WRITTEN_BY_HOST"]:
                cur["WRITTEN_BY_HOST"] = m.group(1).replace(":", ".")
                cur["SOURCE_PATH"] = "/" + m.group(2).replace(":", "/")
    for t in trails:
        t["HEADER_WORDS"] = " | ".join(t["HEADER_WORDS"][:25])[:600]
    return list(conns.values()), trails


DF_SCRIPT = ("if command -v timeout >/dev/null 2>&1; then timeout 30 df -Pk; else df -Pk; fi 2>/dev/null | sed 's/^/DF|/'; "
             "echo \"NODE|$(hostname -s)\"")
PSEUDO_FS = ("tmpfs", "devtmpfs", "proc", "sysfs", "overlay", "shm", "udev", "/proc", "cgroup")


def parse_df(out):
    """df -Pk lines into [{file system, mount, size/used/free GB, used %}]: pseudo file systems are left out."""
    rows = []
    for line in out.splitlines():
        if not line.startswith("DF|"):
            continue
        f = line[3:].split()
        if len(f) < 6 or not f[1].isdigit():
            continue
        fs, size, used, free, mount = f[0], int(f[1]), int(f[2]) if f[2].isdigit() else 0, int(f[3]) if f[3].isdigit() else 0, " ".join(f[5:])
        if fs in PSEUDO_FS or mount.startswith(("/proc", "/sys", "/dev", "/run")) or size == 0:
            continue
        rows.append({"MOUNTED_ON": mount, "FILE_SYSTEM": fs, "SIZE_GB": round(size / 1048576, 1), "USED_GB": round(used / 1048576, 1),
                     "FREE_GB": round(free / 1048576, 1), "USED_PCT": round(100 * used / (used + free), 1) if used + free else 0.0})
    return sorted(rows, key=lambda r: r["MOUNTED_ON"])


def server_file_systems(host):
    """(node name, file systems) of the server logged in to, read with df as the oracle user."""
    _, out = host.run(DF_SCRIPT, timeout=60)
    node = re.search(r"NODE\|(\S*)", out)
    return (node.group(1) if node else host.host), parse_df(out)


def mount_of(path, mounts):
    """The mount point holding path: the longest mount point that is a prefix of it."""
    best = None
    for m in mounts:
        if path == m or path.startswith(m.rstrip("/") + "/"):
            if best is None or len(m) > len(best):
                best = m
    return best


def find_grid_home(host):
    _, out = host.run(GRID_HOME_SCRIPT)
    m = re.search(r"GRID\|(\S*)", out)
    return m.group(1) if m else ""
