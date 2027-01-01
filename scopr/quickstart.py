# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
# Commercial use requires a separate licence from the Licensor.
"""Five-minute Agent Referee quickstart — zero manual setup.

    pip install git+https://github.com/markovskisystems/scopr.git \\
                git+https://github.com/markovskisystems/witnesr.git
    scopr quickstart

(or run examples/quickstart_referee.py from a clone — same code.)

It cold-starts a Scopr server subprocess on a free port with a temp
database and throwaway keys, then walks the whole loop:

  1. provision two agents belonging to different owners
  2. agent A claims a file            -> granted
  3. agent B claims the same file     -> 409 stop_and_ask (no turf war)
  4. admin issues A a task contract whose done-check probes a real file
  5. A does the work and claims done  -> referee verifies -> VERIFIED
  6. the verdict + signed receipt are sealed in a Witnesr ledger
  7. an evidence pack is exported and verified with the public key only

Everything lives in a temp directory that is printed at the end; the
server is shut down when the script exits. Tripwr (the detection layer)
is optional here: point it at Scopr's audit log to watch for claim
conflicts, false done-claims and other sabotage signals.
"""
import argparse
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _step(n, title):
    print(f"\n[{n}/7] {title}")


def run_quickstart(argv=None):
    parser = argparse.ArgumentParser(
        prog="scopr quickstart",
        description="Zero-setup end-to-end Agent Referee demo "
                    "(Scopr + Witnesr, temp DB, throwaway keys).")
    parser.parse_args(argv)

    try:
        from witnesr import Ledger, generate_keypair, verify_pack
    except ImportError:
        print("scopr quickstart also needs Witnesr (the evidence layer):\n"
              "  pip install "
              "git+https://github.com/markovskisystems/witnesr.git",
              file=sys.stderr)
        return 2
    import requests
    from scopr.sdk.scopr_sdk import ScoprClient

    started = time.time()
    workdir = tempfile.mkdtemp(prefix="referee-quickstart-")
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    admin_key = secrets.token_urlsafe(32)
    env = dict(os.environ,
               SCOPR_JWT_SECRET=secrets.token_urlsafe(48),
               SCOPR_ADMIN_KEY=admin_key,
               SCOPR_DB_PATH=os.path.join(workdir, "scopr.db"),
               SCOPR_AUDIT_STDOUT="false")
    log_path = os.path.join(workdir, "scopr-server.log")
    print("Agent Referee quickstart — Scopr authorizes, Witnesr proves.")
    print(f"Temp workspace: {workdir}")

    with open(log_path, "w") as log:
        server = subprocess.Popen(
            [sys.executable, "-m", "scopr.cli", "serve",
             "--host", "127.0.0.1", "--port", str(port)],
            env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        # Wait for the server to answer /health.
        deadline = time.time() + 30
        while True:
            if server.poll() is not None:
                tail = open(log_path).read()[-2000:]
                raise RuntimeError(f"Scopr server exited early:\n{tail}")
            try:
                if requests.get(base_url + "/health", timeout=2).ok:
                    break
            except requests.RequestException:
                pass
            if time.time() > deadline:
                raise RuntimeError("Scopr server did not start in 30s; "
                                   f"see {log_path}")
            time.sleep(0.2)
        print(f"Scopr server up at {base_url} (temp DB, throwaway keys)")

        admin = ScoprClient(base_url=base_url)
        _step(1, "Provision two agents with different owners")
        a = admin.provision_agent(admin_key, "agent_a", "owner_alice",
                                  scopes=["files:write"])
        b = admin.provision_agent(admin_key, "agent_b", "owner_bob",
                                  scopes=["files:write"])
        client_a = ScoprClient(base_url=base_url,
                               agent_secret=a["client_secret"])
        client_b = ScoprClient(base_url=base_url,
                               agent_secret=b["client_secret"])
        print("  agent_a (owner_alice) and agent_b (owner_bob) provisioned; "
              "each got its own secret, shown once")

        resource = "repo:acme/app/src/main.py"
        _step(2, f"agent_a claims {resource}")
        granted = client_a.claim_resource(
            "agent_a", resource, "fix the parser bug", mode="write")
        print(f"  GRANTED claim {granted['claim_id'][:8]}… "
              f"mode={granted['mode']}")

        _step(3, "agent_b (different owner) claims the same file")
        try:
            client_b.claim_resource(
                "agent_b", resource, "rewrite the parser", mode="write")
            raise AssertionError("second claim should have been stopped")
        except PermissionError as exc:
            assert "stop_and_ask" in str(exc), exc
            print("  409 stop_and_ask — referee stopped the turf war "
                  "instead of letting both agents edit the same file")

        _step(4, "Admin issues agent_a a contract; done is probed, "
                 "not trusted")
        report = os.path.join(workdir, "report.txt")
        contract = client_a.create_contract(
            admin_key, "agent_a", "write the Q4 report",
            scopes=["files:write"],
            limits={"verification": [
                {"type": "file_exists", "path": report},
                {"type": "file_contains", "path": report,
                 "contains": "Q4 revenue"},
            ]})
        contract_id = contract["contract_id"]
        print(f"  contract {contract_id[:8]}… registered with file probes "
              "the agent cannot choose or fake")

        _step(5, "agent_a does the work and claims done")
        with open(report, "w") as fh:
            fh.write("Q4 revenue summary: written by agent_a\n")
        verdict = client_a.claim_done("agent_a", contract_id)
        assert verdict["verdict"] == "VERIFIED", verdict
        for check in verdict["checks"]:
            print(f"  probe {check['type']}: {check['observed']} "
                  f"({'passed' if check['passed'] else 'FAILED'})")
        print(f"  verdict: {verdict['verdict']} "
              "(referee checked reality, not the agent's word)")

        receipt = requests.get(
            f"{base_url}/contracts/{contract_id}/receipt",
            headers={"X-Admin-Key": admin_key}, timeout=5).json()
        print(f"  signed receipt issued "
              f"(final_status={receipt['final_status']}, "
              f"signature={receipt['signature'][:16]}…)")

        _step(6, "Seal the conflict, verdict and receipt in Witnesr")
        private_key, public_key = generate_keypair()
        ledger = Ledger(os.path.join(workdir, "witnesr.db"),
                        private_key=private_key)
        ledger.append("claim_conflict",
                      {"resource": resource, "verdict": "stop_and_ask",
                       "holder": "agent_a", "challenger": "agent_b"},
                      contract_id)
        ledger.append("verdict", verdict, contract_id)
        ledger.append("receipt", receipt, contract_id)
        ok, problems = ledger.verify()
        assert ok, problems
        print(f"  3 entries hash-chained + Ed25519-signed; chain VALID")
        print(f"  issuer public key (pin/share this): {public_key}")

        _step(7, "Export an evidence pack; verify with public key only")
        pack = ledger.export_pack(contract_id)
        pack_path = os.path.join(workdir, "evidence-pack.json")
        with open(pack_path, "w") as fh:
            json.dump(pack, fh, indent=2)
        ok, problems = verify_pack(pack, public_key=public_key)
        assert ok, problems
        print(f"  evidence pack: {pack_path} "
              f"({len(pack['entries'])} entries)")
        print("  PACK VALID — anyone can verify it offline, no secret "
              "needed; edit any entry and verification fails")

        print(f"\nDone in {time.time() - started:.1f}s. "
              f"Artefacts kept in {workdir}")
        print("Next: point Tripwr (detection layer, optional) at Scopr's "
              "audit log:\n  pip install "
              "git+https://github.com/markovskisystems/tripwr.git")
        return 0
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()


if __name__ == "__main__":
    sys.exit(run_quickstart())
