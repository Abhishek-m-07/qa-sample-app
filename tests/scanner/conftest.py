"""Scanner tests are the ONLY tests allowed to import the SUT (app.checks / app.aws_collector).

API and E2E suites stay black-box (HTTP / browser / SQLite file only).
"""

import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2] / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))
