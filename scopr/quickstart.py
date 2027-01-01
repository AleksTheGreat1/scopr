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
  6. the conflict stop, verdict, and signed receipt were auto-sealed
     in a Witnesr ledger by the server itself (SCOPR_WITNESR_DB +
     SCOPR_WITNESR_PRIVATE_KEY) -- no manual append step
  7. an evidence pack is exported and verified with the public key only

Everything lives in a temp directory that is printed at the end; the
server is shut down when the script exits. Tripwr (the detection layer)
is optional here: point it at Scopr's audit log to watch for claim
conflicts, false done-claims and other sabotage signals.
"""
import argparse
import hashlib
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

# Env vars that must never leak from the operator's shell into the
# throwaway quickstart server: a short SCOPR_AUDIT_SIGNING_KEY or
# SCOPR_RATE_LIMIT_*=1 in the environment used to crash / 429 the demo,
# and a real SCOPR_ALLOW_PRIVATE_PROBES / GITHUB_TOKEN has no business
# in a demo child process. Everything SCOPR_*/WITNESR_* is dropped and
# only the throwaway values below are set.
_DROP_ENV_PREFIXES = ("SCOPR_", "WITNESR_")
_DROP_ENV_NAMES = frozenset({"GITHUB_TOKEN", "GH_TOKEN"})


def _child_env(workdir, admin_key, environ=None,
               witnesr_db=None, witnesr_private_key=None):
    """Sanitized environment for the quickstart server subprocess."""
    env = {k: v for k, v in (os.environ if environ is None
                             else environ).items()
           if not k.startswith(_DROP_ENV_PREFIXES)
           and k not in _DROP_ENV_NAMES}
    env.update(
        SCOPR_JWT_SECRET=secrets.token_urlsafe(48),
        SCOPR_ADMIN_KEY=admin_key,
        SCOPR_DB_PATH=os.path.join(workdir, "scopr.db"),
        SCOPR_AUDIT_STDOUT="false")
    if witnesr_db and witnesr_private_key:
        # Auto-sealing on: the server seals the conflict stop,
        # verdict, and receipt itself; quickstart only reads back.
        env.update(SCOPR_WITNESR_DB=witnesr_db,
                   SCOPR_WITNESR_PRIVATE_KEY=witnesr_private_key)
    return env


def seal_receipt(ledger, receipt, contract_id=None):
    """Seal a Scopr receipt in Witnesr; return (entry, by_reference).

    A receipt can exceed Witnesr's 64 KiB payload cap or contain text
    Witnesr rejects (bidi/format characters, a "__proto__" key). Rather
    than crash the loop or silently drop the evidence, fall back to
    sealing a digest reference: SHA-256 of the canonical receipt JSON,
    its byte length, and why it was not sealed verbatim. Anyone holding
    the original receipt can recompute the digest and match it against
    the sealed entry; the receipt itself must be retained alongside.
    """
    try:
        return ledger.append("receipt", receipt, contract_id), False
    except (ValueError, TypeError) as exc:
        body = json.dumps(receipt, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False)
        raw = body.encode("utf-8", "surrogatepass")
        reference = {
            "sealed_by_reference": True,
            "receipt_digest_sha256": hashlib.sha256(raw).hexdigest(),
            "receipt_bytes": len(raw),
            "reason": ("receipt_too_large" if len(raw) > 64 * 1024
                       else "receipt_rejected"),
            "detail": str(exc)[:200],
        }
        return ledger.append("receipt", reference, contract_id), True


class _ServerStartError(RuntimeError):
    """Quickstart server failed to start (message is user-facing)."""


def _start_server(workdir, env, log_path, attempts=5, popen=None,
                  get_health=None, timeout=30):
    """Start the server on a free port, retrying port races.

    _free_port() is inherently TOCTOU: another process can grab the
    port before the child binds, and that impostor might even answer
    /health. So a healthy response only counts while our child is
    still alive (checked again after a short settle), and a child
    that dies with a bind conflict is retried on a fresh port.
    Returns (server, base_url); raises _ServerStartError cleanly.
    """
    if popen is None:
        popen = subprocess.Popen
    if get_health is None:
        import requests
        get_health = lambda url: requests.get(url, timeout=2)  # noqa: E731
    last_tail = ""
    for attempt in range(attempts):
        port = _free_port()
        base_url = f"http://127.0.0.1:{port}"
        with open(log_path, "a") as log:
            server = popen(
                [sys.executable, "-m", "scopr.cli", "serve",
                 "--host", "127.0.0.1", "--port", str(port)],
                env=env, stdout=log, stderr=subprocess.STDOUT)
        deadline = time.time() + timeout
        bind_conflict = False
        while True:
            if server.poll() is not None:
                try:
                    last_tail = open(log_path).read()[-2000:]
                except OSError:
                    last_tail = ""
                low = last_tail.lower()
                bind_conflict = any(s in low for s in (
                    "address already in use", "errno 98", "eaddrinuse"))
                break
            try:
                if get_health(base_url + "/health").ok:
                    time.sleep(0.25)  # settle: impostor answering while
                    if server.poll() is None:  # our child dies binding
                        return server, base_url
                    bind_conflict = True
                    break
            except Exception:
                pass  # not up yet (connection refused etc.)
            if time.time() > deadline:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except Exception:
                    server.kill()
                raise _ServerStartError(
                    f"Scopr server did not start in {timeout}s; "
                    f"see {log_path}")
            time.sleep(0.2)
        if not bind_conflict:
            raise _ServerStartError(
                "Scopr server exited early; see "
                f"{log_path}" + (":\n" + last_tail if last_tail else ""))
        # else: lost the port race — retry on a fresh port.
    raise _ServerStartError(
        f"could not find a free port after {attempts} attempts; "
        f"see {log_path}")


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
    admin_key = secrets.token_urlsafe(32)
    private_key, public_key = generate_keypair()
    witnesr_db = os.path.join(workdir, "witnesr.db")
    env = _child_env(workdir, admin_key, witnesr_db=witnesr_db,
                     witnesr_private_key=private_key)
    log_path = os.path.join(workdir, "scopr-server.log")
    print("Agent Referee quickstart — Scopr authorizes, Witnesr proves.")
    print(f"Temp workspace: {workdir}")
    try:
        server, base_url = _start_server(workdir, env, log_path)
    except _ServerStartError as exc:
        print(f"scopr quickstart: {exc}", file=sys.stderr)
        return 1
    try:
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
        seal = verdict.get("witnesr_seal") or {}
        assert seal.get("status") == "sealed", verdict
        print(f"  verdict auto-sealed in Witnesr (seq {seal.get('seq')}) "
              "-- the server sealed it, no manual append")

        receipt_response = requests.get(
            f"{base_url}/contracts/{contract_id}/receipt",
            headers={"X-Admin-Key": admin_key}, timeout=5)
        receipt = receipt_response.json()
        assert receipt_response.headers.get("X-Witnesr-Seal") == "sealed", \
            receipt_response.headers
        print(f"  signed receipt issued and auto-sealed "
              f"(final_status={receipt['final_status']}, "
              f"signature={receipt['signature'][:16]}…)")

        _step(6, "Read back what the server auto-sealed in Witnesr")
        ledger = Ledger(witnesr_db, private_key=private_key)
        ok, problems = ledger.verify()
        assert ok, problems
        pack = ledger.export_pack()
        kinds = [entry["kind"] for entry in pack["entries"]]
        assert kinds == ["claim_conflict", "verdict", "receipt"], kinds
        print("  3 entries auto-sealed by the server "
              "(claim_conflict, verdict, receipt), "
              "hash-chained + Ed25519-signed; chain VALID")
        print(f"  issuer public key (pin/share this): {public_key}")

        _step(7, "Export an evidence pack; verify with public key only")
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
    except Exception as exc:  # clean error, no traceback for demo users
        print(f"scopr quickstart failed: {exc}", file=sys.stderr)
        return 1
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()


if __name__ == "__main__":
    sys.exit(run_quickstart())
