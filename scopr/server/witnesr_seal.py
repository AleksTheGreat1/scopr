# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
# Commercial use requires a separate licence from the Licensor.
"""Scopr -> Witnesr auto-sealing: verdicts seal themselves.

When configured (SCOPR_WITNESR_DB + a signing key), every done-claim
verdict, every issued receipt, and every claim conflict stop
(stop_and_ask / duplicate_session) is sealed into a Witnesr ledger by
the server itself -- no manual append step, so the three products
behave as one loop: Scopr authorizes, Tripwr detects, Witnesr proves.

Design rules, in order:

* Off by default. No SCOPR_WITNESR_DB = no sealing, no Witnesr import,
  no behaviour change. Witnesr is never a hard dependency.
* Configured but broken = fail closed at startup. If the operator
  asked for sealing and the package, key, or ledger cannot be opened,
  serving anyway would silently lose the evidence the product exists
  to keep. (Same rule as weak server keys.)
* Sealing failure must never break the verdict path. A verdict is
  issued on reality, not on ledger availability: seal attempts that
  fail (locked/corrupt/missing Witnesr DB, disk full) land in a
  durable queue table in Scopr's own database and are retried with
  backoff by a background thread. Callers get an honest status --
  sealed / pending / failed / off -- never an exception.
* No double-seal on retry. Every seal carries a stable idempotency
  key (verdict_id, receipt content digest, conflict event id); the
  queue row is keyed by it and Witnesr's own idempotency index
  deduplicates the append itself, so retries, restarts, and
  multi-worker races converge on one entry.
* Oversize / rejected payloads seal by digest reference (SHA-256 of
  the canonical payload + byte length + reason), the same fallback
  the quickstart used for large receipts, instead of being dropped.

Honest residuals: if Scopr's own database is unwritable the queue
insert can fail too -- the verdict still stands, the seal status
reports failed, and an audit event records the loss; there is no
second durable store to fall back to. Sealed queue rows are pruned
after 90 days; re-issuing an identical receipt after pruning may
flag failed (Witnesr holds the original issuance under the same
idempotency key with a different issued_at) rather than double-seal.
"""
import hashlib
import json
import os
import sqlite3
import threading
import time

# Witnesr's payload cap; larger payloads seal by digest reference.
_WITNESR_MAX_PAYLOAD_BYTES = 64 * 1024
_DEFAULT_MAX_PENDING = 10_000
_DEFAULT_MAX_ATTEMPTS = 20
_DEFAULT_RETRY_SECONDS = 30.0
_SEALED_RETENTION_SECONDS = 90 * 86400

_QUEUE_SCHEMA = """
CREATE TABLE IF NOT EXISTS witnesr_seal_queue (
    idem_key TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    contract_id TEXT,
    payload TEXT NOT NULL,
    by_reference INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK(status IN ('pending', 'sealed', 'failed')),
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    witnesr_seq INTEGER,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    next_attempt_at REAL NOT NULL DEFAULT 0
)
"""


class SealConfigError(ValueError):
    """Auto-sealing was configured but cannot work as configured."""


def _canonical(payload) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def _reference_payload(kind, payload, reason, detail=""):
    """Digest-reference stand-in for a payload Witnesr cannot take
    verbatim. Deterministic for a given payload (modulo detail), so
    idempotent retries produce the same reference entry."""
    try:
        raw = _canonical(payload).encode("utf-8", "surrogatepass")
    except (ValueError, TypeError, RecursionError):
        try:
            raw = repr(payload).encode("utf-8", "replace")
        except RecursionError:
            # Pathologically nested: repr recurses too. The reference
            # still records that something unserialisable was sealed
            # by reference rather than crashing the verdict path.
            raw = f"<unserialisable {type(payload).__name__}>".encode()
    return {
        "sealed_by_reference": True,
        "source_kind": kind,
        "payload_digest_sha256": hashlib.sha256(raw).hexdigest(),
        "payload_bytes": len(raw),
        "reason": reason,
        "detail": str(detail)[:200],
    }


def _payload_json_exact(payload):
    """True iff payload survives JSON storage byte-for-byte in
    meaning. Canonical dumps alone silently ALTERS some payloads:
    int/bool dict keys collapse ({1:'a', True:'b'} -> {'1':'b'}),
    tuples become lists, and lone surrogates encode via
    surrogatepass only to crash the SQLite queue insert -- the seal
    then reports failed instead of sealing by reference. Walk
    iteratively (bounded depth/nodes) so pathological nesting is a
    reference seal, not a RecursionError into the verdict path."""
    stack = [(payload, 0)]
    nodes = 0
    while stack:
        obj, depth = stack.pop()
        nodes += 1
        if depth > 64 or nodes > 100_000:
            return False
        if isinstance(obj, dict):
            for k, v in obj.items():
                if not isinstance(k, str) or any(
                        0xD800 <= ord(c) <= 0xDFFF for c in k):
                    return False
                stack.append((v, depth + 1))
        elif isinstance(obj, list):
            stack.extend((v, depth + 1) for v in obj)
        elif isinstance(obj, str):
            if any(0xD800 <= ord(c) <= 0xDFFF for c in obj):
                return False
        elif obj is None or isinstance(obj, bool) \
                or isinstance(obj, int):
            pass
        elif isinstance(obj, float):
            if obj != obj or obj in (float("inf"), float("-inf")):
                return False
        else:
            return False
    return True


def _prepare_payload(kind, payload):
    """Return (payload_to_seal, by_reference). Oversize or
    non-JSON payloads become digest references up front, which also
    bounds queue-row size."""
    if not _payload_json_exact(payload):
        return _reference_payload(kind, payload,
                                  "payload_not_json_exact"), True
    try:
        raw = _canonical(payload).encode("utf-8")
    except (ValueError, TypeError, RecursionError) as exc:
        return _reference_payload(kind, payload, "payload_not_json",
                                  exc), True
    if len(raw) > _WITNESR_MAX_PAYLOAD_BYTES:
        return _reference_payload(kind, payload, "payload_too_large"), True
    return payload, False


def _default_ledger_factory(db_path, private_key=None, hmac_key=None):
    try:
        from witnesr import Ledger
    except ImportError as exc:
        raise SealConfigError(
            "SCOPR_WITNESR_DB is set but the witnesr package is not "
            "installed; pip install "
            "git+https://github.com/markovskisystems/witnesr.git "
            "or unset SCOPR_WITNESR_DB to run without auto-sealing"
        ) from exc
    return Ledger(db_path, private_key=private_key, key=hmac_key)


def queue_counts(queue_db_path, timeout=1.0):
    """{pending, sealed, failed} counts; zeros if no queue table yet
    (sealing never enabled). Never raises: status reporting must not
    break health checks."""
    counts = {"pending": 0, "sealed": 0, "failed": 0}
    try:
        conn = sqlite3.connect(queue_db_path, timeout=timeout)
        try:
            rows = conn.execute(
                "SELECT status, COUNT(*) FROM witnesr_seal_queue"
                " GROUP BY status").fetchall()
        finally:
            conn.close()
        for status, n in rows:
            if status in counts:
                counts[status] = n
    except sqlite3.Error:
        pass
    return counts


class WitnesrSealer:
    """Seals Scopr events into a Witnesr ledger, durably queued.

    queue_db_path is Scopr's own SQLite file (the queue table lives
    beside verdicts, so a pending seal survives restarts with the
    same backup/retention story as the verdict itself).
    ledger_factory is injectable for tests; production uses the real
    witnesr.Ledger, imported lazily so Scopr runs without Witnesr
    installed when sealing is off.
    """

    def __init__(self, witnesr_db, *, queue_db_path,
                 private_key=None, hmac_key=None,
                 ledger_factory=None,
                 retry_interval=_DEFAULT_RETRY_SECONDS,
                 max_attempts=_DEFAULT_MAX_ATTEMPTS,
                 max_pending=_DEFAULT_MAX_PENDING,
                 forbidden_hmac_keys=(),
                 on_event=None, clock=time.time):
        if not witnesr_db or not isinstance(witnesr_db, str):
            raise SealConfigError("SCOPR_WITNESR_DB must be a non-empty path")
        if bool(private_key) == bool(hmac_key):
            raise SealConfigError(
                "set exactly one of SCOPR_WITNESR_PRIVATE_KEY "
                "(Ed25519, preferred) or SCOPR_WITNESR_KEY (HMAC)")
        if hmac_key and len(hmac_key) < 32:
            raise SealConfigError(
                "SCOPR_WITNESR_KEY must be >=32 chars "
                "(or use an Ed25519 SCOPR_WITNESR_PRIVATE_KEY)")
        if hmac_key and hmac_key in tuple(forbidden_hmac_keys or ()):
            # Key separation: the evidence-signing key must not double
            # as the token-signing or admin key.
            raise SealConfigError(
                "SCOPR_WITNESR_KEY must differ from SCOPR_JWT_SECRET, "
                "SCOPR_ADMIN_KEY and SCOPR_AUDIT_SIGNING_KEY")
        self.witnesr_db = witnesr_db
        self.queue_db_path = queue_db_path
        self._private_key = private_key
        self._hmac_key = hmac_key
        self._factory = ledger_factory or _default_ledger_factory
        self.retry_interval = max(1.0, float(retry_interval))
        self.max_attempts = max(1, int(max_attempts))
        self.max_pending = max(1, int(max_pending))
        self._on_event = on_event
        self._clock = clock
        self._ledger = None
        self._ledger_file_seen = False
        self._ledger_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self._last_error = None
        # Eager validation: configured-but-broken fails here, at
        # startup, not on the first verdict. Opening the ledger also
        # creates/validates the Witnesr DB and checks the key.
        try:
            self._ensure_queue_table()
            self._get_ledger()
        except SealConfigError:
            raise
        except Exception as exc:
            raise SealConfigError(
                f"auto-sealing configured but cannot open Witnesr "
                f"ledger at {witnesr_db!r}: {type(exc).__name__}: {exc}"
            ) from exc

    # -- configuration -------------------------------------------------

    @classmethod
    def from_env(cls, queue_db_path, environ=None, **kwargs):
        """Sealer from environment, or None when not configured.

        SCOPR_WITNESR_DB unset/empty = off (a key alone does not
        enable sealing). SCOPR_WITNESR_PRIVATE_KEY / SCOPR_WITNESR_KEY
        take precedence over the WITNESR_PRIVATE_KEY / WITNESR_KEY
        names `witnesr keygen` prints.
        """
        env = os.environ if environ is None else environ
        witnesr_db = env.get("SCOPR_WITNESR_DB") or None
        if not witnesr_db:
            return None
        private_key = (env.get("SCOPR_WITNESR_PRIVATE_KEY")
                       or env.get("WITNESR_PRIVATE_KEY") or None)
        hmac_key = (env.get("SCOPR_WITNESR_KEY")
                    or env.get("WITNESR_KEY") or None)
        retry = env.get("SCOPR_WITNESR_RETRY_SECONDS")
        if retry:
            try:
                kwargs.setdefault("retry_interval", float(retry))
            except ValueError:
                raise SealConfigError(
                    "SCOPR_WITNESR_RETRY_SECONDS must be a number")
            if kwargs["retry_interval"] <= 0:
                raise SealConfigError(
                    "SCOPR_WITNESR_RETRY_SECONDS must be positive")
        return cls(witnesr_db, queue_db_path=queue_db_path,
                   private_key=private_key, hmac_key=hmac_key, **kwargs)

    # -- queue plumbing ------------------------------------------------

    def _queue_conn(self, timeout=5.0):
        conn = sqlite3.connect(self.queue_db_path, timeout=timeout)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute(f"PRAGMA busy_timeout = {int(timeout * 1000)}")
        return conn

    def _ensure_queue_table(self):
        parent = os.path.dirname(os.path.abspath(self.queue_db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        conn = self._queue_conn()
        try:
            conn.execute(_QUEUE_SCHEMA)
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_witnesr_seal_queue_status"
                " ON witnesr_seal_queue(status, next_attempt_at)")
            conn.commit()
        finally:
            conn.close()

    def _get_ledger(self):
        with self._ledger_lock:
            if self._ledger is None:
                # A ledger file that existed and then vanished must
                # not be silently recreated as a fresh empty chain
                # (seq restarts at 1, status reports ok, the old
                # evidence is gone). Fail the attempt; seals queue
                # until the operator restores the file. Injected
                # fake ledgers never create the file, so only a
                # file actually seen at open arms this guard.
                if self._ledger_file_seen \
                        and not os.path.exists(self.witnesr_db):
                    raise RuntimeError(
                        "Witnesr ledger file disappeared; refusing to "
                        "recreate an empty chain (restore the file)")
                self._ledger = self._factory(
                    self.witnesr_db, private_key=self._private_key,
                    hmac_key=self._hmac_key)
                if os.path.exists(self.witnesr_db):
                    self._ledger_file_seen = True
            return self._ledger

    def _drop_ledger(self):
        with self._ledger_lock:
            ledger, self._ledger = self._ledger, None
        if ledger is not None:
            try:
                ledger.close()
            except Exception:
                pass

    def _emit(self, event, details):
        if self._on_event is None:
            return
        try:
            self._on_event(event, details)
        except Exception:
            pass  # audit callback must never break sealing/verdicts

    # -- sealing ---------------------------------------------------------

    def seal(self, kind, payload, contract_id=None, idempotency_key=None):
        """Seal one event; return honest status dict, never raise.

        {"status": "sealed"|"pending"|"failed", "seq": int|None,
         "idempotency_key": str, "by_reference": bool}
        """
        if not idempotency_key:
            idempotency_key = f"scopr:{kind}:{os.urandom(16).hex()}"
        idempotency_key = str(idempotency_key)
        # Never truncate: two distinct keys sharing a 128-char prefix
        # collided in the queue and the second payload was reported
        # sealed when only the first ever reached the ledger.
        # Likewise an unusable kind/contract would poison the queue
        # with a row Witnesr can never accept. Fail honestly, queue
        # nothing.
        def _bad_text(v, limit):
            return not isinstance(v, str) or not v.strip() \
                or len(v) > limit or any(
                    ord(c) < 32 or ord(c) == 127
                    or 0xD800 <= ord(c) <= 0xDFFF for c in v)
        if len(idempotency_key) > 128 or _bad_text(kind, 64) \
                or (contract_id is not None
                    and _bad_text(contract_id, 128)):
            self._last_error = "seal kind/contract/idempotency_key invalid"
            self._emit("witnesr_seal_failed",
                       {"kind": str(kind)[:64],
                        "idempotency_key": idempotency_key[:128],
                        "error": "invalid seal identifiers"})
            return {"status": "failed", "seq": None,
                    "idempotency_key": idempotency_key[:128],
                    "by_reference": False}
        payload, by_reference = _prepare_payload(kind, payload)
        now = self._clock()
        try:
            row = self._enqueue(idempotency_key, kind, contract_id,
                                payload, by_reference, now)
        except Exception as exc:
            # Queue itself unwritable (Scopr DB down/full). The
            # verdict path must not break; report the loss honestly.
            self._last_error = f"seal queue unavailable: {exc}"
            self._emit("witnesr_seal_failed",
                       {"kind": kind, "idempotency_key": idempotency_key,
                        "error": str(exc)[:200]})
            return {"status": "failed", "seq": None,
                    "idempotency_key": idempotency_key,
                    "by_reference": by_reference}
        if row is None:
            # Pending cap reached: try a direct append without a
            # queue row rather than growing the queue without bound
            # under an authenticated flood while the ledger is down.
            return self._attempt_direct(kind, payload, contract_id,
                                        idempotency_key, by_reference)
        # Idempotency-key reuse for a DIFFERENT event must not report
        # the first event's seal as this one's (Witnesr itself
        # rejects this; the queue shortcut bypassed that check).
        # Receipts are the one legit re-seal with volatile fields:
        # issued_at/signature change per issuance while the content
        # digest (the idem key) does not, so compare content only.
        def _comparable(p):
            if isinstance(p, dict):
                return {k: v for k, v in p.items() if k not in (
                    "issued_at", "signature", "signature_scheme")}
            return p
        try:
            same = row["kind"] == kind \
                and row["contract_id"] == contract_id \
                and _canonical(_comparable(json.loads(row["payload"]))) \
                == _canonical(_comparable(payload))
        except Exception:
            same = False
        if not same:
            self._last_error = ("idempotency_key already used for a "
                                "different seal")
            self._emit("witnesr_seal_failed",
                       {"kind": kind,
                        "idempotency_key": idempotency_key,
                        "error": "idempotency_key reuse for different "
                                 "payload/kind/contract"})
            return {"status": "failed", "seq": None,
                    "idempotency_key": idempotency_key,
                    "by_reference": by_reference}
        if row["status"] == "sealed":
            return {"status": "sealed", "seq": row["witnesr_seq"],
                    "idempotency_key": idempotency_key,
                    "by_reference": bool(row["by_reference"])}
        if row["status"] == "failed":
            # Terminal until operator flush (include_failed): a
            # caller re-sealing in a loop must not resurrect it.
            return {"status": "failed", "seq": None,
                    "idempotency_key": idempotency_key,
                    "by_reference": bool(row["by_reference"])}
        if row["next_attempt_at"] and row["next_attempt_at"] > now:
            # Respect backoff: re-sealing the same event (e.g. a
            # receipt re-GET loop while the ledger is down) used to
            # burn all max_attempts in seconds and mark the seal
            # failed long before the ledger could recover.
            return {"status": "pending", "seq": None,
                    "idempotency_key": idempotency_key,
                    "by_reference": bool(row["by_reference"])}
        return self._attempt_row(row)

    def _enqueue(self, idem_key, kind, contract_id, payload,
                 by_reference, now):
        conn = self._queue_conn()
        try:
            existing = conn.execute(
                "SELECT * FROM witnesr_seal_queue WHERE idem_key = ?",
                (idem_key,)).fetchone()
            if existing is not None:
                return existing
            pending = conn.execute(
                "SELECT COUNT(*) FROM witnesr_seal_queue"
                " WHERE status = 'pending'").fetchone()[0]
            if pending >= self.max_pending:
                return None
            conn.execute(
                "INSERT OR IGNORE INTO witnesr_seal_queue"
                " (idem_key, kind, contract_id, payload, by_reference,"
                "  status, attempts, created_at, updated_at,"
                "  next_attempt_at)"
                " VALUES (?, ?, ?, ?, ?, 'pending', 0, ?, ?, 0)",
                (idem_key, kind, contract_id, _canonical(payload),
                 1 if by_reference else 0, now, now))
            conn.commit()
            return conn.execute(
                "SELECT * FROM witnesr_seal_queue WHERE idem_key = ?",
                (idem_key,)).fetchone()
        finally:
            conn.close()

    def _append(self, kind, payload, contract_id, idem_key):
        """One append attempt with digest-reference fallback for
        payloads Witnesr rejects verbatim. Returns (entry,
        by_reference). Raises on transient/permanent ledger failure."""
        ledger = self._get_ledger()
        try:
            return ledger.append(kind, payload, contract_id,
                                 idempotency_key=idem_key), False
        except (ValueError, TypeError) as exc:
            if "idempotency_key already used" in str(exc):
                raise
            reference = _reference_payload(kind, payload,
                                           "payload_rejected", exc)
            return ledger.append(kind, reference, contract_id,
                                 idempotency_key=idem_key), True

    def _attempt_direct(self, kind, payload, contract_id, idem_key,
                        by_reference):
        try:
            entry, ref = self._append(kind, payload, contract_id, idem_key)
            return {"status": "sealed", "seq": entry.get("seq"),
                    "idempotency_key": idem_key,
                    "by_reference": by_reference or ref}
        except Exception as exc:
            self._last_error = str(exc)[:500]
            self._drop_ledger()
            self._emit("witnesr_seal_failed",
                       {"kind": kind, "idempotency_key": idem_key,
                        "error": str(exc)[:200],
                        "reason": "pending_queue_full"})
            return {"status": "failed", "seq": None,
                    "idempotency_key": idem_key,
                    "by_reference": by_reference}

    def _attempt_row(self, row):
        idem_key = row["idem_key"]
        payload = json.loads(row["payload"])
        by_reference = bool(row["by_reference"])
        try:
            entry, ref = self._append(row["kind"], payload,
                                      row["contract_id"], idem_key)
        except Exception as exc:
            # Transient (locked/corrupt/missing ledger) or permanent
            # (wrong key, idempotency conflict): either way the row
            # stays durable and the caller is told pending/failed.
            self._drop_ledger()
            attempts = row["attempts"] + 1
            permanent = "idempotency_key already used" in str(exc)
            failed = permanent or attempts >= self.max_attempts
            now = self._clock()
            backoff = min(300.0, 5.0 * (2 ** min(attempts, 6)))
            self._update_row(
                idem_key,
                status="failed" if failed else "pending",
                attempts=attempts, last_error=str(exc)[:500],
                next_attempt_at=now + backoff, updated_at=now)
            self._last_error = str(exc)[:500]
            self._emit("witnesr_seal_failed" if failed
                       else "witnesr_seal_pending",
                       {"kind": row["kind"], "idempotency_key": idem_key,
                        "attempts": attempts, "error": str(exc)[:200]})
            return {"status": "failed" if failed else "pending",
                    "seq": None, "idempotency_key": idem_key,
                    "by_reference": by_reference}
        self._update_row(idem_key, status="sealed",
                         attempts=row["attempts"] + 1,
                         last_error=None, witnesr_seq=entry.get("seq"),
                         by_reference=1 if (by_reference or ref) else 0,
                         updated_at=self._clock())
        if row["attempts"] > 0:
            self._emit("witnesr_sealed",
                       {"kind": row["kind"], "idempotency_key": idem_key,
                        "seq": entry.get("seq"),
                        "attempts": row["attempts"] + 1})
        return {"status": "sealed", "seq": entry.get("seq"),
                "idempotency_key": idem_key,
                "by_reference": by_reference or ref}

    def _update_row(self, idem_key, **fields):
        assignments = ", ".join(f"{name} = ?" for name in fields)
        try:
            conn = self._queue_conn()
            try:
                conn.execute(
                    f"UPDATE witnesr_seal_queue SET {assignments}"
                    " WHERE idem_key = ?",
                    (*fields.values(), idem_key))
                conn.commit()
            finally:
                conn.close()
        except sqlite3.Error:
            # Row stays pending; next flush re-attempts and Witnesr
            # idempotency deduplicates if the append actually landed.
            pass

    # -- retry / status --------------------------------------------------

    def flush_pending(self, limit=100, include_failed=False):
        """Retry due pending seals (and optionally failed ones, for
        operator-triggered recovery after fixing the ledger).
        Returns {"attempted": n, "sealed": n, "still_pending": n}."""
        now = self._clock()
        conn = self._queue_conn()
        try:
            if include_failed:
                conn.execute(
                    "UPDATE witnesr_seal_queue SET status = 'pending',"
                    " attempts = 0, next_attempt_at = 0"
                    " WHERE status = 'failed'")
                conn.commit()
            rows = conn.execute(
                "SELECT * FROM witnesr_seal_queue WHERE status = 'pending'"
                " AND next_attempt_at <= ? ORDER BY created_at LIMIT ?",
                (now, int(limit))).fetchall()
            # Prune long-sealed rows (bounded): Witnesr's idempotency
            # index remains the dedupe record after pruning.
            conn.execute(
                "DELETE FROM witnesr_seal_queue WHERE idem_key IN"
                " (SELECT idem_key FROM witnesr_seal_queue"
                "  WHERE status = 'sealed' AND updated_at < ? LIMIT 1000)",
                (now - _SEALED_RETENTION_SECONDS,))
            conn.commit()
        finally:
            conn.close()
        sealed = 0
        for row in rows:
            if self._attempt_row(row)["status"] == "sealed":
                sealed += 1
        return {"attempted": len(rows), "sealed": sealed,
                "still_pending": queue_counts(self.queue_db_path)["pending"]}

    def status(self):
        counts = queue_counts(self.queue_db_path)
        public_key = None
        ledger_ok = True
        try:
            public_key = getattr(self._get_ledger(), "public_key", None)
        except Exception as exc:
            # e.g. ledger file deleted: status must not report ok
            # over a vanished chain.
            ledger_ok = False
            self._last_error = str(exc)[:500]
        return {
            "configured": True,
            "status": ("failed" if counts["failed"] or not ledger_ok
                       else "pending" if counts["pending"] else "ok"),
            "witnesr_db": self.witnesr_db,
            "signing": "ed25519" if self._private_key else "hmac-sha256",
            "public_key": public_key,
            "pending": counts["pending"],
            "sealed": counts["sealed"],
            "failed": counts["failed"],
            "last_error": self._last_error,
        }

    def health_status(self):
        counts = queue_counts(self.queue_db_path, timeout=0.05)
        if counts["failed"]:
            return "failed"
        if counts["pending"]:
            return "pending"
        return "ok"

    # -- background retry --------------------------------------------------

    def start(self):
        if self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._retry_loop, name="witnesr-seal-retry",
            daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def _retry_loop(self):
        # Immediate first pass: seals pending from a previous run
        # (crash/restart while the ledger was down) retry at once,
        # then on the configured interval.
        while not self._stop.is_set():
            try:
                self.flush_pending()
            except Exception:
                pass  # next interval retries; status stays honest
            self._stop.wait(self.retry_interval)
