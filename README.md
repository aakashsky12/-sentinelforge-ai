# SentinelForge AI

A modular DevSecOps platform designed to automate repository security scanning, vulnerability detection and AI-assisted security analysis.

## Current Status

Phase 3 completed | Active development

## Implemented Features

- JWT authentication and authorization
- Role-based access control (RBAC)
- Argon2 password hashing
- Account lockout and audit logging
- GitHub repository and branch integration
- Automated background security scanning
- Potential hardcoded credential detection
- Python security pattern detection
- Unpinned dependency detection
- Docker configuration checks
- Security findings API
- Project-level access control

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, FastAPI |
| Database | PostgreSQL, SQLite |
| ORM | SQLAlchemy |
| Migrations | Alembic |
| Authentication | JWT, Argon2 |
| Integration | GitHub REST API |
| Testing | Pytest |
| Infrastructure | Docker Compose |

## Architecture

    GitHub Repository
           |
       FastAPI
           |
      Scan Queue
           |
    Background Worker
           |
     Security Scanner
           |
    Database and Findings API

## Version History

| Version | Description |
|---|---|
| v1.0 | Core backend and authentication |
| v2.0 | GitHub repository integration |
| v2.1 | Security hardening |
| v3.0 | Automated security scanning |

## Testing

- Phase 1: 18 tests passed
- Phase 2.1: 40 tests passed
- Phase 3: 44 tests passed
- Live public GitHub repository scan completed

## Local Installation

Requires Python 3.11 and Git.

    git clone https://github.com/aakashsky12/-sentinelforge-ai.git
    cd -sentinelforge-ai/sentinelforge/backend
    py -3.11 -m venv venv
    .\venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    Copy-Item .env.example .env

Configure a unique JWT secret in .env before starting.

    python -m alembic upgrade head
    python -m uvicorn app.main:app

Start the scanner in a separate terminal with the virtual environment activated:

    python -m app.workers.scan_worker

API documentation: http://localhost:8000/docs

## Roadmap

- [x] Phase 1 - Backend foundation
- [x] Phase 2 - Repository integration
- [x] Phase 2.1 - Security hardening
- [x] Phase 3 - Automated security scanner
- [ ] Phase 4 - CVE and vulnerability intelligence
- [ ] AI-powered risk analysis
- [ ] AI-assisted remediation
- [ ] Interactive security dashboard
- [ ] CI/CD integration
- [ ] Production deployment

## Limitations

This project is under active development.
Scanner findings are heuristic and may contain false positives.
Docker and PostgreSQL deployment remain unverified.
Historical versions contain known security weaknesses.
Not currently recommended for production use.

## Developer

Akash Kumar Prasad

Computer Engineering Student | Aspiring Software Developer
