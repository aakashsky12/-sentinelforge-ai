"""Database-backed polling worker; run separately from the API."""
import time
from datetime import datetime, timezone
from app.database import SessionLocal
from app.models.scan import Scan, Finding
from app.models.project import Branch
from app.scanners.engine import download_snapshot, analyze_snapshot


def run_scan(db, scan_id):
    now = datetime.now(timezone.utc)
    claimed = db.query(Scan).filter_by(id=scan_id,status='PENDING').update({'status':'RUNNING','started_at':now}, synchronize_session=False)
    db.commit()
    if not claimed:
        return False
    try:
        scan = db.get(Scan,scan_id)
        branch = db.get(Branch,scan.branch_id)
        sha, data = download_snapshot(branch.repository.url,branch.name)
        findings, summary = analyze_snapshot(data)
        for finding in findings:
            db.add(Finding(scan_id=scan_id, **finding))
        scan.commit_sha = sha
        scan.summary = summary
        scan.status = 'COMPLETED'
        scan.finished_at = datetime.now(timezone.utc)
        branch.last_scanned_at = scan.finished_at
        db.commit()
    except Exception:
        db.rollback()
        scan = db.get(Scan,scan_id)
        scan.status = 'FAILED'
        scan.error_message = 'Repository download or analysis failed; check public access and scan limits.'
        scan.finished_at = datetime.now(timezone.utc)
        db.commit()
    return True


def main():
    while True:
        with SessionLocal() as db:
            scan = db.query(Scan).filter_by(status='PENDING').order_by(Scan.created_at).first()
            if scan is not None:
                run_scan(db,scan.id)
                continue
        time.sleep(2)

if __name__ == '__main__':
    main()
