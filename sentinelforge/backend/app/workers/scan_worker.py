"""Database-backed polling worker; run separately from the API."""
import time
from datetime import datetime, timezone, timedelta
from app.database import SessionLocal
from app.models.scan import Scan, Finding
from app.models.project import Branch
from app.models.audit import Notification
from app.audit.service import record_audit_event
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
        db.add(Notification(user_id=scan.triggered_by, message=f"Scan completed: {len(findings)} findings. Review coverage and policy gate."))
        record_audit_event(db, user_id=scan.triggered_by, action="scan.complete", entity_type="scan", entity_id=scan.id,
                           metadata={"findings":len(findings)})
        db.commit()
    except Exception:
        db.rollback()
        scan = db.get(Scan,scan_id)
        scan.status = 'FAILED'
        scan.error_message = 'Repository download or analysis failed; check public access and scan limits.'
        scan.finished_at = datetime.now(timezone.utc)
        db.add(Notification(user_id=scan.triggered_by, message="Scan failed. Check public repository access or scanner limits."))
        db.commit()
    return True


def recover_stale_scans(db, *, now=None):
    """Fail interrupted jobs after a bounded interval, allowing a new scan."""
    now=now or datetime.now(timezone.utc)
    rows=db.query(Scan).filter(Scan.status=="RUNNING", Scan.started_at < now-timedelta(minutes=20)).all()
    for scan in rows:
        scan.status="FAILED"
        scan.error_message="Worker interrupted; submit a new scan."
        scan.finished_at=now
        db.add(Notification(user_id=scan.triggered_by,message="An interrupted scan was marked failed. You can run it again."))
        record_audit_event(db,user_id=scan.triggered_by,action="scan.recovered",entity_type="scan",entity_id=scan.id)
    db.commit()
    return len(rows)

def main():
    while True:
        with SessionLocal() as db:
            # Single-worker deployment; don't replay stale scans.
            recover_stale_scans(db)
            scan = db.query(Scan).filter_by(status='PENDING').order_by(Scan.created_at).first()
            if scan is not None:
                run_scan(db,scan.id)
                continue
        time.sleep(2)

if __name__ == '__main__':
    main()
