"""Turn a results JSON into a client-ready HTML report.

    python scripts/make_report.py                      # newest file in reports/
    python scripts/make_report.py reports/attacks_llm_20261223.json
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from bastion.report import write  # noqa: E402

path = sys.argv[1] if len(sys.argv) > 1 else max(Path("reports").glob("attacks_*.json"), key=lambda p: p.stat().st_mtime)
print(f"Report written to {write(path)}")
