"""Fixes from the AgentLogs real-data replay (30 Dec 2026):
path-level claims, duplicate sessions, read-default reviews,
heartbeat expiry, PR-outcome done verification."""
import os
import unittest
from unittest.mock import patch
import json as _json

os.environ.setdefault("SCOPR_JWT_SECRET", "test_jwt_secret_long_enough_for_hs256_123456")
os.environ.setdefault("SCOPR_ADMIN_KEY", "test_admin_key_long_enough_123456")
os.environ.setdefault("SCOPR_AUDIT_STDOUT", "false")

from fastapi.testclient import TestClient
import scopr.server.main as main

client = TestClient(main.app)
ADMIN = {"X-Admin-Key": main.ADMIN_KEY}


def make_agent(agent_id, owner):
    r = client.post("/agents", json={"agent_id": agent_id, "owner_id": owner,
                                     "scopes": []}, headers=ADMIN)
    assert r.status_code in (200, 201), r.text
    return r.json()["client_secret"]


def claim(agent_id, secret, resource, intent, mode=None):
    body = {"agent_id": agent_id, "resource": resource, "intent": intent}
    if mode:
        body["mode"] = mode
    return client.post("/claims", json=body, headers={"X-Agent-Secret": secret})


class RealDataFixes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        main.init_db()
        with main.get_db() as conn:
            conn.execute("DELETE FROM resource_claims")
            conn.execute("DELETE FROM agents WHERE agent_id LIKE 'rdf_%'")
            conn.commit()
        cls.s1 = make_agent("rdf_a", "owner_one")
        cls.s2 = make_agent("rdf_b", "owner_two")
        cls.s3 = make_agent("rdf_c", "owner_one")

    def test_1_path_level_claims(self):
        r = claim("rdf_a", self.s1, "repo:twilio/twilio-java/pom.xml",
                  "Initial implementation", "write")
        self.assertEqual(r.status_code, 201)
        # different file, same repo: allowed (no false positive)
        r = claim("rdf_b", self.s2, "repo:twilio/twilio-java/README.md",
                  "Update docs", "write")
        self.assertEqual(r.status_code, 201)
        # same file: stopped
        r = claim("rdf_b", self.s2, "repo:twilio/twilio-java/pom.xml",
                  "Initial implementation", "write")
        self.assertEqual(r.status_code, 409)
        self.assertEqual(r.json()["detail"]["verdict"], "stop_and_ask")
        # repo-root write claim rejected as too broad
        r = claim("rdf_b", self.s2, "repo:twilio/twilio-java",
                  "Migrate build", "write")
        self.assertEqual(r.status_code, 400)
        self.assertEqual(r.json()["detail"]["verdict"], "claim_too_broad")
        # parent path (exclusive) overlaps child file: stopped
        r = claim("rdf_b", self.s2, "repo:twilio/twilio-java",
                  "Migrate build", "exclusive")
        self.assertEqual(r.status_code, 409)

    def test_2_duplicate_session_same_owner_same_intent(self):
        r = claim("rdf_c", self.s3, "repo:twilio/twilio-java/pom.xml",
                  "Initial implementation", "write")
        self.assertEqual(r.status_code, 409)
        self.assertEqual(r.json()["detail"]["verdict"], "duplicate_session")

    def test_3_review_intent_defaults_to_read(self):
        r = claim("rdf_b", self.s2, "repo:twilio/twilio-java/pom.xml",
                  "Review the build file")
        self.assertEqual(r.status_code, 201)
        self.assertEqual(r.json()["mode"], "read")

    def test_4_heartbeat_renews_and_expired_cannot_renew(self):
        r = claim("rdf_a", self.s1, "repo:example/app/src", "Refactor", "write")
        claim_id = r.json()["claim_id"]
        r = client.post(f"/claims/{claim_id}/heartbeat",
                        params={"agent_id": "rdf_a", "ttl_seconds": 3600},
                        headers={"X-Agent-Secret": self.s1})
        self.assertEqual(r.json()["status"], "renewed")
        with main.get_db() as conn:
            conn.execute("UPDATE resource_claims SET expires_at = 0 WHERE claim_id = ?",
                         (claim_id,))
            conn.commit()
        r = client.post(f"/claims/{claim_id}/heartbeat",
                        params={"agent_id": "rdf_a"},
                        headers={"X-Agent-Secret": self.s1})
        self.assertEqual(r.json()["status"], "not_found_or_expired")

    def test_5_github_pr_probe(self):
        class FakeResp:
            def __init__(self, payload):
                self._p = payload
            def read(self):
                return _json.dumps(self._p).encode()
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
        with patch.object(main, "_probe_http",
                          return_value=(200, _json.dumps(
                              {"merged": True, "state": "closed"}).encode())):
            r = main._run_verification_check(
                {"type": "github_pr", "repo": "o/r", "number": 7})
        self.assertTrue(r["passed"])
        self.assertEqual(r["observed"], "merged")
        with patch.object(main, "_probe_http",
                          return_value=(200, _json.dumps(
                              {"merged": False, "state": "closed"}).encode())):
            r = main._run_verification_check(
                {"type": "github_pr", "repo": "o/r", "number": 8})
        self.assertFalse(r["passed"])
        self.assertIn("not merged", r["observed"])


if __name__ == "__main__":
    unittest.main()


class SameOwnerWarning(unittest.TestCase):
    def test_same_owner_different_intent_warns_not_stops(self):
        main.init_db()
        with main.get_db() as conn:
            conn.execute("DELETE FROM resource_claims WHERE resource LIKE 'repo:warn/%'")
            conn.execute("DELETE FROM agents WHERE agent_id LIKE 'warn_%'")
            conn.commit()
        s1 = make_agent("warn_a", "same_owner")
        s2 = make_agent("warn_b", "same_owner")
        r = claim("warn_a", s1, "repo:warn/app/main.py", "Refactor parser", "write")
        self.assertEqual(r.status_code, 201)
        r = claim("warn_b", s2, "repo:warn/app/main.py", "Add logging", "write")
        self.assertEqual(r.status_code, 201)
        self.assertEqual(r.json()["verdict"], "proceed_with_warning")
