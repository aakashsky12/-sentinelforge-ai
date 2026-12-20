"""CI-friendly scan of tracked files at HEAD. Never installs or executes them."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace

from app.scanners.engine import MAX_BYTES, analyze_snapshot
from app.services.risk import evaluate_gate, posture


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=".")
    parser.add_argument("--output", default="sentinelforge-report.json")
    parser.add_argument("--threshold", choices=("LOW","MEDIUM","HIGH","CRITICAL"), default="HIGH")
    parser.add_argument("--enforce", action="store_true", help="Exit 2 on a blocking gate; otherwise report only")
    args = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "snapshot.tar.gz"
            subprocess.run(["git", "-C", args.repo, "archive", "--format=tar.gz", "--prefix=repo/", "-o", str(archive), "HEAD"], check=True, timeout=60)
            if archive.stat().st_size > MAX_BYTES:
                raise ValueError("Archive too large")
            findings, summary = analyze_snapshot(archive.read_bytes())
        items = [SimpleNamespace(**f, id=f["fingerprint"], status="OPEN") for f in findings]
        scan = SimpleNamespace(status="COMPLETED", summary=summary)
        gate = evaluate_gate(scan, items, {"min_severity": args.threshold, "require_complete_intelligence":True})
        report = {"coverage":summary, "posture":posture(items), "gate":gate, "findings":findings}
        Path(args.output).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"Gate: {gate['decision']}; findings: {len(findings)}; report: {args.output}")
        return 2 if args.enforce and gate["decision"] == "BLOCK" else 0
    except (OSError, ValueError, subprocess.SubprocessError):
        print("Scan failed; inspect tracked snapshot and limits.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
