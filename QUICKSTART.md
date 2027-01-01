# Quickstart — the whole Agent Referee in 5 minutes

Install Scopr + Witnesr straight from GitHub (not on PyPI yet — that
needs a PyPI account and a release step, planned as a future step):

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install git+https://github.com/markovskisystems/scopr.git \
            git+https://github.com/markovskisystems/witnesr.git
scopr quickstart
```

No keys, no config, no manual steps. `scopr quickstart` cold-starts a
Scopr server on a free port with a temp database and throwaway keys,
then walks the full loop and prints each step:

1. Provision two agents belonging to different owners
2. Agent A claims `repo:acme/app/src/main.py` → **granted**
3. Agent B claims the same file → **409 stop_and_ask** (turf war stopped)
4. Admin issues A a task contract whose done-check probes a real file
5. A does the work, claims done → referee verifies → **VERIFIED**,
   signed receipt issued
6. Conflict stop + verdict + receipt **auto-sealed** in a Witnesr
   hash-chained, Ed25519-signed ledger — the server seals them itself
   (`SCOPR_WITNESR_DB` + `SCOPR_WITNESR_PRIVATE_KEY`), no manual append
7. Evidence pack exported and verified with the **public key only**

Same thing as a script (from a clone, or downloaded standalone):
`examples/quickstart_referee.py`. Tripwr, the detection layer, is
optional: `pip install git+https://github.com/markovskisystems/tripwr.git`
and point it at Scopr's audit log.

## Run the server for real

```bash
export SCOPR_JWT_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
export SCOPR_ADMIN_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
scopr --host 127.0.0.1 --port 8000 --db ./scopr.db
curl http://127.0.0.1:8000/health
```

`SCOPR_JWT_SECRET` and `SCOPR_ADMIN_KEY` are required — the server
refuses to start without them. `--db` / `SCOPR_DB_PATH` sets the SQLite
path (created automatically). Interactive API docs at `/docs`.
Docker also works: `docker compose up --build` with the same two
environment variables set.

## Turn on Witnesr auto-sealing for real

Install Witnesr alongside Scopr, generate a keypair once, and point
the server at a ledger. Every verdict, issued receipt, and claim
conflict stop then seals itself — no manual append step:

```bash
pip install git+https://github.com/markovskisystems/witnesr.git
witnesr keygen   # prints WITNESR_PRIVATE_KEY + the public key to pin
export SCOPR_WITNESR_DB=./witnesr.db
export SCOPR_WITNESR_PRIVATE_KEY='<from witnesr keygen>'
scopr --host 127.0.0.1 --port 8000 --db ./scopr.db
curl -H "X-Admin-Key: $SCOPR_ADMIN_KEY" \
  http://127.0.0.1:8000/admin/witnesr-seal/status
```

Off unless `SCOPR_WITNESR_DB` is set; configured-but-broken (package
missing, bad key, unopenable ledger) refuses startup. If the ledger
fails at runtime, verdicts still issue — seals queue in Scopr's
database, retry with backoff, and report `pending`/`failed` honestly
(`witnesr_seal` field, `X-Witnesr-Seal` receipt header, `/health`,
status endpoint above; `POST /admin/witnesr-seal/flush` retries now).

Commercial use requires a licence — see LICENSE.
