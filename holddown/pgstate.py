"""The state of holddown.state and holddown.ledger in PostgreSQL, for two or more bastions
in front of the same routers.

The files of one machine are not seen by another: a second bastion would commit on top of
the first one's unconfirmed commit, which on Junos confirms it. With HOLDDOWN_STATE_URL
set, every bastion keeps the unconfirmed commits, the lock on a router, the dry runs, the
approval requests and their answers, the ledger and the audit log in one database.

What holds as it does with files:
- a router is held by a lock that goes when its holder does (an advisory lock on a
  connection of its own, where the files have flock);
- of two proxies that take an unconfirmed commit off the list, one gets it;
- an approval is checked against the request as the proxy recorded it. The table of
  answers can be written by approvers, as the folder can.

When the database cannot be reached, a call fails: nothing is committed by a proxy that
cannot see what the others did. A router is reserved before its commit is forwarded, so
that failure comes before the router is touched.

The deadlines in these records are times of the bastion that wrote them: the bastions'
clocks have to agree (NTP).
"""
import asyncio
import contextlib
import json
import socket
import time
from collections.abc import MutableMapping
from dataclasses import asdict

from . import state as st

try:
    import psycopg
    from psycopg import conninfo, sql
    from psycopg.types.json import Jsonb
except ImportError:
    psycopg = None

TABLES = {
    "hd_pending": "scope text not null, router text not null, record jsonb not null, "
                  "written double precision not null, primary key (scope, router)",
    "hd_records": "folder text not null, prefix text not null, key text not null, "
                  "value jsonb not null, written double precision not null, "
                  "primary key (folder, prefix, key)",
    "hd_approvals": "id text primary key, record jsonb not null",
    "hd_ledger": "id text primary key, scope text not null, entry jsonb not null",
    "hd_audit": "n bigserial primary key, host text not null, record jsonb not null",
    "hd_kept": "name text primary key, value jsonb not null",
}
# What a person who approves, and the Slack service, may do: read and write answers, see
# the unconfirmed commits, add to the audit log and read it. Not the dry runs, the
# requests as the proxy recorded them or the ledger: those are the proxy's alone.
APPROVER = {
    "hd_approvals": "select, insert, update",
    "hd_pending": "select",
    "hd_audit": "select, insert",
    "hd_kept": "select, insert, update",
}
LOCK = "select pg_try_advisory_lock(hashtextextended(%s, 0))"


class Unreachable(Exception):
    """The database that holds the state cannot be reached, or refused."""


def _where(url):
    """The database's address for a message, without a password."""
    try:
        info = conninfo.conninfo_to_dict(url)
    except Exception:       # noqa: BLE001
        return "the state database"
    return f"the state database ({info.get('host', 'local')}/{info.get('dbname', '')})"


class Store:
    def __init__(self, url):
        if psycopg is None:
            raise SystemExit("holddown: state in PostgreSQL needs the psycopg package: "
                             "install holddown[postgres]")
        self.url, self.host = url, socket.gethostname()
        self._conn = None

    def connect(self):
        """A new connection. A lock is taken on one of its own, and goes with it."""
        more = {} if "connect_timeout" in self.url else {"connect_timeout": 5}
        try:
            return psycopg.connect(self.url, autocommit=True, **more)
        except psycopg.Error as error:
            raise Unreachable(f"{_where(self.url)} cannot be reached, so nothing is "
                              f"committed: {str(error).strip()}") from None

    def run(self, sql, args=(), again=False):
        """The rows of one statement. `again`: it only reads, so it is tried once more on
        a new connection when the old one turns out to be gone. A write is not: whether
        the first try was carried out is not known."""
        for last in ((False, True) if again else (True,)):
            try:
                if self._conn is None or self._conn.closed:
                    self._conn = self.connect()
                    self._tables()
                with self._conn.cursor() as cursor:
                    cursor.execute(sql, args)
                    return cursor.fetchall() if cursor.description else []
            except psycopg.Error as error:
                gone = isinstance(error, psycopg.OperationalError | psycopg.InterfaceError)
                if gone:
                    with contextlib.suppress(Exception):
                        self._conn.close()
                    self._conn = None
                if last or not gone:
                    raise Unreachable(f"{_where(self.url)} failed, so nothing is "
                                      f"committed: {str(error).strip()}") from None
        return []

    def clock(self):
        """Seconds this machine's clock is ahead of the database's; below zero, behind."""
        before = time.time()
        there = self.run("select extract(epoch from clock_timestamp())", again=True)[0][0]
        return (before + time.time()) / 2 - float(there)

    def _tables(self):
        """Make the tables where the first of them is missing, as their owner. A role
        that only approves finds them made."""
        with self._conn.cursor() as cursor:
            cursor.execute("select to_regclass(%s)", (list(TABLES)[-1],))
            if cursor.fetchone()[0] is not None:
                return
            # Two proxies that start on an empty database: one at a time.
            cursor.execute("select pg_advisory_lock(hashtextextended('holddown/tables', 0))")
            try:
                for name, columns in TABLES.items():
                    cursor.execute(f"create table if not exists {name} ({columns})")
            finally:
                cursor.execute(
                    "select pg_advisory_unlock(hashtextextended('holddown/tables', 0))")

    def grant(self, role):
        """Let `role` do what an approver does (APPROVER), and nothing else."""
        name = sql.Identifier(role)
        for table in TABLES:
            self.run(sql.SQL("revoke all on {} from {}").format(sql.Identifier(table), name))
        for table, rights in APPROVER.items():
            self.run(sql.SQL("grant {} on {} to {}").format(
                sql.SQL(rights), sql.Identifier(table), name))
        self.run(sql.SQL("grant usage on sequence hd_audit_n_seq to {}").format(name))

    # A lock that goes when its holder does.

    @contextlib.contextmanager
    def locked(self, name, wait=True):
        """Hold the lock `name`; gives whether it is held."""
        conn = self.connect()
        try:
            if wait:
                conn.execute("select pg_advisory_lock(hashtextextended(%s, 0))", (name,))
                yield True
            else:
                yield conn.execute(LOCK, (name,)).fetchone()[0]
        except psycopg.Error as error:
            raise Unreachable(f"{_where(self.url)} failed: {str(error).strip()}") from None
        finally:
            conn.close()

    def hold(self, name):
        """The lock `name` for as long as the connection this gives is open, or None
        where another process holds it. still() says whether it is held yet."""
        conn = self.connect()
        if conn.execute(LOCK, (name,)).fetchone()[0]:
            return conn
        conn.close()
        return None

    @staticmethod
    def still(conn):
        try:
            conn.execute("select 1")
            return True
        except psycopg.Error:
            return False

    # The answers to approval requests.

    def read_approval(self, request_id):
        rows = self.run("select record from hd_approvals where id = %s", (request_id,), True)
        return rows[0][0] if rows else None

    def write_approval(self, request_id, record):
        self.run("insert into hd_approvals (id, record) values (%s, %s) "
                 "on conflict (id) do update set record = excluded.record",
                 (request_id, Jsonb(record)))

    def list_approvals(self):
        return [row[0] for row in self.run("select record from hd_approvals order by id",
                                           again=True)]

    # The audit log: every bastion's lines, each with the bastion it is from.

    def audit(self, record):
        self.run("insert into hd_audit (host, record) values (%s, %s)",
                 (self.host, Jsonb(record)))

    def audit_lines(self, last):
        rows = self.run("select host, record from hd_audit order by n desc limit %s",
                        (last,), True)
        return [{**record, "bastion": host} for host, record in reversed(rows)]

    # What a service keeps between its runs (holddown slack: what is in the channel).

    def kept(self, name):
        rows = self.run("select value from hd_kept where name = %s", (name,), True)
        return rows[0][0] if rows else None

    def keep(self, name, value):
        self.run("insert into hd_kept (name, value) values (%s, %s) "
                 "on conflict (name) do update set value = excluded.value",
                 (name, Jsonb(value)))

    # The ledger (holddown.ledger): entries as dictionaries.

    def ledger_read(self, key):
        rows = self.run("select entry from hd_ledger where id = %s", (key,), True)
        return rows[0][0] if rows else None

    def ledger_all(self, scope):
        return [row[0] for row in self.run(
            "select entry from hd_ledger where scope = %s order by id", (scope,), True)]

    def ledger_save(self, key, scope, entry):
        self.run("insert into hd_ledger (id, scope, entry) values (%s, %s, %s) "
                 "on conflict (id) do update set scope = excluded.scope, "
                 "entry = excluded.entry", (key, scope, Jsonb(entry)))

    def ledger_drop(self, key):
        self.run("delete from hd_ledger where id = %s", (key,))

    def pending(self, scope):
        return Pending(self, scope)

    def records(self, folder, scope, kind, keep):
        return Records(self, folder, scope, kind, keep)

    def pending_all(self):
        """Every unconfirmed commit on record as (scope, router, Pending)."""
        found = []
        for scope, router, record, written in self.run(
                "select scope, router, record, written from hd_pending "
                "order by scope, router", again=True):
            found.append((scope, router, _pending(record, written)))
        return found


def _pending(record, written):
    """A Pending from its record. One that cannot be read (written by another version of
    Holddown) still stands for an unconfirmed commit, for as long as a file would."""
    try:
        return st.Pending(**record)
    except TypeError:
        return st.Pending("", written + st.UNREADABLE,
                          differs="its record in the state database cannot be read")


class Pending(MutableMapping):
    """state.DiskPending, in the database: the unconfirmed commits on the routers of one
    scope, for every proxy on every bastion."""

    def __init__(self, store, scope):
        self.store, self.adapter = store, scope

    def __getitem__(self, router):
        rows = self.store.run("select record, written from hd_pending "
                              "where scope = %s and router = %s",
                              (self.adapter, str(router)), True)
        if not rows:
            raise KeyError(router)
        record, written = rows[0]
        pending = _pending(record, written)
        if not pending.change_hash and time.time() > written + st.UNREADABLE:
            self.store.run("delete from hd_pending where scope = %s and router = %s "
                           "and written = %s", (self.adapter, str(router), written))
            st.audit("pending-unreadable", router=router,
                     note="the record of an unconfirmed commit could not be read and was "
                          "dropped; its router was not looked at")
            raise KeyError(router)
        return pending

    def __setitem__(self, router, pending):
        self.store.run(
            "insert into hd_pending (scope, router, record, written) values (%s, %s, %s, %s) "
            "on conflict (scope, router) do update set record = excluded.record, "
            "written = excluded.written",
            (self.adapter, str(router), Jsonb(asdict(pending)), time.time()))

    def _take(self, router):
        return self.store.run("delete from hd_pending where scope = %s and router = %s "
                              "returning 1", (self.adapter, str(router)))

    def __delitem__(self, router):
        if not self._take(router):
            raise KeyError(router)

    def pop(self, router, *default):
        """Take a commit off the list. Of two proxies that try, one gets it: the row can
        be deleted once."""
        try:
            pending = self[router]
            del self[router]
        except KeyError:
            if default:
                return default[0]
            raise
        return pending

    def __iter__(self):
        for row in self.store.run("select router from hd_pending where scope = %s "
                                  "order by router", (self.adapter,), True):
            yield row[0]

    def __len__(self):
        return self.store.run("select count(*) from hd_pending where scope = %s",
                              (self.adapter,), True)[0][0]

    @contextlib.asynccontextmanager
    async def reserve(self, router):
        """state.reserved, across bastions: hold the router for one call of the commit
        tool. On a connection of its own: a lock taken twice on one connection is given
        twice, and two calls of one proxy have to exclude each other too."""
        conn = self.store.connect()
        try:
            give_up = time.monotonic() + st.RESERVE_WAIT
            while True:
                try:
                    held = conn.execute(LOCK, (f"pending/{self.adapter}/{router}",))
                    if held.fetchone()[0]:
                        break
                except psycopg.Error as error:
                    raise Unreachable(f"{_where(self.store.url)} failed, so nothing is "
                                      f"committed: {str(error).strip()}") from None
                if time.monotonic() >= give_up:
                    raise st.Busy(router)
                await asyncio.sleep(0.2)
            yield
        finally:
            conn.close()                # which lets go of the lock


class Records(MutableMapping):
    """state.DiskRecords, in the database: the dry-run plans or the approval requests of
    one person's agent in one scope. A dry run made through one bastion can be committed
    through another, and so can its approval."""

    def __init__(self, store, folder, scope, kind, keep):
        self.store, self.folder, self.kind = store, folder, kind
        self.prefix = st.hashlib.sha256("\0".join(scope).encode()).hexdigest()[:16]
        store.run("delete from hd_records where folder = %s and written < %s",
                  (folder, time.time() - keep))

    def _at(self, key):
        return (self.folder, self.prefix, str(key))

    def __getitem__(self, key):
        rows = self.store.run("select value from hd_records where folder = %s and "
                              "prefix = %s and key = %s", self._at(key), True)
        if not rows:
            raise KeyError(key)
        try:
            return self.kind(**rows[0][0])
        except TypeError:
            # Unreadable: as if it was never made. The agent dry-runs or asks again.
            self.store.run("delete from hd_records where folder = %s and prefix = %s "
                           "and key = %s", self._at(key))
            raise KeyError(key) from None

    def __setitem__(self, key, value):
        self.store.run(
            "insert into hd_records (folder, prefix, key, value, written) "
            "values (%s, %s, %s, %s, %s) on conflict (folder, prefix, key) do update "
            "set value = excluded.value, written = excluded.written",
            (*self._at(key), Jsonb(json.loads(json.dumps(asdict(value)))), time.time()))

    def __delitem__(self, key):
        if not self.store.run("delete from hd_records where folder = %s and prefix = %s "
                              "and key = %s returning 1", self._at(key)):
            raise KeyError(key)

    def __iter__(self):
        for row in self.store.run("select key from hd_records where folder = %s and "
                                  "prefix = %s order by key", self._at("")[:2], True):
            yield row[0]

    def __len__(self):
        return sum(1 for _ in self)
