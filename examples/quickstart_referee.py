# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
# Commercial use requires a separate licence from the Licensor.
"""Five-minute Agent Referee quickstart (Scopr + Witnesr).

    pip install git+https://github.com/markovskisystems/scopr.git \
                git+https://github.com/markovskisystems/witnesr.git
    python quickstart_referee.py        # or simply: scopr quickstart

Cold-starts a Scopr server on a free port with a temp DB, provisions two
agents with different owners, shows a granted claim and a 409
stop_and_ask turf-war stop, verifies a done-claim against a real file
probe, seals the verdict/receipt in a Witnesr ledger, and verifies the
exported evidence pack with the public key only. No manual steps.
"""
import sys

from scopr.quickstart import run_quickstart

if __name__ == "__main__":
    sys.exit(run_quickstart())
