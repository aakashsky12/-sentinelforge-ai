import uuid
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.core.config import settings
from app.database import get_db
from app.models.project import Project, Repository, Branch
from app.models.scan import Scan, Finding
from app.models.user import User
from app.audit.service import record_audit_event
from .projects import CAN_MANAGE_PROJECTS

router = APIRouter(tags=["demo"])


@router.post("/demo", status_code=201)
def seed_demo(db: Session = Depends(get_db), user: User = Depends(CAN_MANAGE_PROJECTS)):
    if settings.ENVIRONMENT != "development":
        raise HTTPException(404, "Demo not available")
    existing = db.query(Project).filter_by(owner_id=user.id, name="SentinelForge demo").first()
    if existing:
        return {"project_id": str(existing.id)}
    project = Project(name="SentinelForge demo", owner_id=user.id)
    db.add(project); db.flush()
    repo = Repository(project_id=project.id, provider="demo", url="Synthetic sample repository", default_branch="main")
    db.add(repo); db.flush()
    branch = Branch(repository_id=repo.id, name="main")
    db.add(branch); db.flush()
    now = datetime.now(timezone.utc)
    samples = [
        ("DEPENDENCY","CRITICAL","Example library: vulnerable declared version","requirements.txt",4,"OSV001",
         {"source":"Synthetic fixture (not a real OSV record)","id":"DEMO-001","package":"example-library","version":"1.0","fixed_versions":["1.1"],"cvss_score":9.8}),
        ("SECRET","HIGH","Potential hardcoded credential","src/config.py",12,"SECRET001",None),
        ("CODE","HIGH","Dynamic code execution","src/parser.py",31,"PY001",None),
        ("IAC","HIGH","Privileged workload","deploy/workload.yaml",9,"IAC001",None),
        ("API","MEDIUM","OpenAPI advertises an HTTP server","openapi.json",None,"API002",None),
        ("CONTAINER","MEDIUM","Explicit root container user","Dockerfile",8,"DOCKER002",None),
        ("DEPENDENCY","LOW","Dependency not exactly pinned","requirements.txt",7,"DEP001",None),
    ]
    scan = Scan(branch_id=branch.id, triggered_by=user.id, status="COMPLETED", started_at=now, finished_at=now,
                summary={"demo":True, "findings":len(samples),"vulnerability_intelligence":{"status":"COMPLETE","source":"Synthetic demo fixture"},
                         "package_inventory":[{"name":"example-library","version":"1.0","ecosystem":"PyPI","conditional":False}]})
    db.add(scan); db.flush()
    for typ, severity, title, path, line, rule, advisory in samples:
        db.add(Finding(scan_id=scan.id,type=typ,severity=severity,title=title,file_path=path,line_number=line,
                       rule_id=rule,advisory=advisory,description="Synthetic example for demonstrating triage. Not a real security assertion."))
    branch.last_scanned_at=now
    record_audit_event(db,user_id=user.id,action="demo.create",entity_type="project",entity_id=project.id)
    db.commit()
    return {"project_id":str(project.id),"scan_id":str(scan.id)}
