# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Integration regressions: quickstart hostile env, port TOCTOU,
receipt->Witnesr sealing (oversize / bidi / __proto__)."""
import hashlib
import json
import os
import unittest

from scopr.quickstart import (_ServerStartError, _child_env,
                              _start_server, seal_receipt)


class ChildEnv(unittest.TestCase):
    def test_hostile_env_sanitized(self):
        hostile = {
            "PATH": "/usr/bin",
            "SCOPR_AUDIT_SIGNING_KEY": "short",
            "SCOPR_RATE_LIMIT_CLAIMS_PER_AGENT_PER_MINUTE": "1",
            "SCOPR_RATE_LIMIT_ENABLED": "false",
            "SCOPR_JWT_SECRET": "operator-secret",
            "SCOPR_ADMIN_KEY": "operator-admin",
            "SCOPR_ALLOW_PRIVATE_PROBES": "true",
            "SCOPR_DB_PATH": "/tmp/operator.db",
            "SCOPR_HOST": "0.0.0.0", "SCOPR_PORT": "1",
            "WITNESR_PRIVATE_KEY": "evidence-key",
            "GITHUB_TOKEN": "ghp_operator",
        }
        env = _child_env("/tmp/qs", "throwaway-admin", environ=hostile)
        self.assertEqual(env["PATH"], "/usr/bin")
        self.assertNotIn("SCOPR_AUDIT_SIGNING_KEY", env)
        self.assertFalse(any(k.startswith("SCOPR_RATE_LIMIT")
                             for k in env))
        self.assertNotIn("SCOPR_ALLOW_PRIVATE_PROBES", env)
        self.assertNotIn("WITNESR_PRIVATE_KEY", env)
        self.assertNotIn("GITHUB_TOKEN", env)
        self.assertEqual(env["SCOPR_ADMIN_KEY"], "throwaway-admin")
        self.assertNotEqual(env["SCOPR_JWT_SECRET"], "operator-secret")
        self.assertGreaterEqual(len(env["SCOPR_JWT_SECRET"]), 32)
        self.assertEqual(env["SCOPR_DB_PATH"], "/tmp/qs/scopr.db")


class _FakeServer:
    def __init__(self, polls):
        self._polls = list(polls)

    def poll(self):
        return self._polls.pop(0) if len(self._polls) > 1 \
            else self._polls[0]

    def terminate(self):
        pass

    def wait(self, timeout=None):
        return 0

    def kill(self):
        pass


class _Resp:
    ok = True


class StartServer(unittest.TestCase):
    def _run(self, servers, log_texts, health):
        import tempfile
        tmp = tempfile.mkdtemp()
        log = os.path.join(tmp, "server.log")
        calls = []

        def popen(argv, env=None, stdout=None, stderr=None):
            i = len(calls)
            calls.append(argv)
            if log_texts[i]:
                stdout.write(log_texts[i])
                stdout.flush()
            return servers[i]

        return _start_server(tmp, {}, log, popen=popen,
                             get_health=health), calls

    def test_bind_conflict_retries_on_fresh_port(self):
        dead = _FakeServer([1])
        alive = _FakeServer([None])
        (server, base), calls = self._run(
            [dead, alive],
            ["ERROR: [Errno 98] address already in use", ""],
            lambda url: _Resp())
        self.assertIs(server, alive)
        self.assertEqual(len(calls), 2)
        self.assertNotEqual(calls[0][-1], calls[1][-1])

    def test_impostor_health_but_child_dies_retries(self):
        # Health answers (impostor on the raced port) but our child
        # dies during the settle check: must not accept the impostor.
        dying = _FakeServer([None, 1])
        alive = _FakeServer([None])
        (server, _base), calls = self._run(
            [dying, alive], ["", ""], lambda url: _Resp())
        self.assertIs(server, alive)
        self.assertEqual(len(calls), 2)

    def test_early_exit_is_clean_error_not_retry(self):
        dead = _FakeServer([1])
        with self.assertRaises(_ServerStartError):
            self._run([dead], ["FATAL: bad config"],
                      lambda url: _Resp())


class _FakeLedger:
    """Mimics Witnesr append rejection rules (64 KiB, bidi, proto)."""

    def __init__(self):
        self.entries = []

    def append(self, kind, payload, contract_id=None):
        body = json.dumps(payload, sort_keys=True,
                          separators=(",", ":"), ensure_ascii=False)
        if len(body.encode()) > 64 * 1024:
            raise ValueError("payload too large (max 65536 bytes)")
        if "__proto__" in body or "\u202e" in body:
            raise ValueError("payload key/text not allowed")
        entry = {"kind": kind, "payload": payload,
                 "contract_id": contract_id}
        self.entries.append(entry)
        return entry


class SealReceipt(unittest.TestCase):
    def test_normal_receipt_sealed_verbatim(self):
        ledger = _FakeLedger()
        receipt = {"final_status": "VERIFIED", "signature": "ab" * 32}
        entry, by_ref = seal_receipt(ledger, receipt, "c1")
        self.assertFalse(by_ref)
        self.assertEqual(entry["payload"], receipt)

    def _assert_reference(self, receipt, reason):
        ledger = _FakeLedger()
        entry, by_ref = seal_receipt(ledger, receipt, "c1")
        self.assertTrue(by_ref)
        payload = entry["payload"]
        self.assertTrue(payload["sealed_by_reference"])
        self.assertEqual(payload["reason"], reason)
        raw = json.dumps(receipt, sort_keys=True,
                         separators=(",", ":"),
                         ensure_ascii=False).encode()
        self.assertEqual(payload["receipt_digest_sha256"],
                         hashlib.sha256(raw).hexdigest())
        self.assertEqual(payload["receipt_bytes"], len(raw))

    def test_oversize_receipt_sealed_by_reference(self):
        self._assert_reference(
            {"final_status": "VERIFIED", "blob": "x" * 70000},
            "receipt_too_large")

    def test_bidi_and_proto_receipt_sealed_by_reference(self):
        self._assert_reference({"note": "\u202eevil"}, "receipt_rejected")
        self._assert_reference({"__proto__": {"polluted": True}},
                               "receipt_rejected")


if __name__ == "__main__":
    unittest.main()
