"""Recheck the complete original W6 delivery and its W0–W5 source chain."""
import subprocess
import sys

from w6.common import ROOT, need, parse
from w6.evidence import publish
from w6.provenance import trust
from .runner import HERE

SEAL = "27a6749c3f2f483166879db06fbd3aa07665e12e7c7f6e556ad21490ceb3cf8b"


def main():
    run = subprocess.run([sys.executable, "-B", "-m", "w6.delivery", "verify", "--expected-sha256", SEAL],
                         cwd=ROOT, capture_output=True, check=True)
    outcome = parse(run.stdout)
    need(outcome["status"] == "Accepted" and outcome["files"] == 888, "HistoricalDelivery", outcome)
    publish(HERE/"results/baseline.json", {"status": "Accepted", "w6": outcome, "w0ToW5": trust()})
    print("Verified all 888 W6 files and W0–W5 provenance")


if __name__ == "__main__":
    main()
