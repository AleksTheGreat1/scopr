# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Agent Referee step 5: signed verdict receipt, tamper-evident."""
import os
os.environ.setdefault("SCOPR_JWT_SECRET", "super_secret_test_key_999_make_it_long_enough_for_hs256")
os.environ.setdefault("SCOPR_ADMIN_KEY", "super_secure_admin_key_for_testing_purposes")
from fastapi.testclient import TestClient
import scopr.server.main as main

client = TestClient(main.app)
ADMIN = {"X-Admin-Key": main.ADMIN_KEY}


def test_receipt_signed_and_tamper_detected(tmp_path):
    main.init_db()
    with main.get_db() as conn:
        for t in ("verdicts", "task_contracts"):
            conn.execute(f"DELETE FROM {t}")
        conn.execute("DELETE FROM agents WHERE agent_id='receipt_agent'")
        conn.commit()
    target = tmp_path / "out.txt"
    target.write_text("done")
    client.post("/agents", json={"agent_id": "receipt_agent", "owner_id": "o",
                                 "scopes": ["files:write"]}, headers=ADMIN)
    c = client.post("/contracts", json={
        "agent_id": "receipt_agent", "intent": "write out.txt",
        "scopes": ["files:write"],
        "limits": {"verification": [{"type": "file_exists", "path": str(target)}]}},
        headers=ADMIN).json()
    receipt = client.get(f"/contracts/{c['contract_id']}/receipt", headers=ADMIN).json()
    assert receipt["contract"]["intent"] == "write out.txt"
    assert receipt["signature"]
    ok = client.post("/receipts/verify", json=receipt, headers=ADMIN).json()
    assert ok["valid"] is True
    receipt["actions_used"] = 999  # tamper
    bad = client.post("/receipts/verify", json=receipt, headers=ADMIN).json()
    assert bad["valid"] is False
