"""Bounded, read-only analysis of public GitHub snapshots. Never executes source."""
import ast
import hashlib
import io
import re
import tarfile
import time
from urllib.parse import quote

import httpx
from app.integrations.github import parse_github_url

MAX_BYTES = 20 * 1024 * 1024
MAX_FILES = 5000
MAX_FILE = 512 * 1024


def download_snapshot(url, branch):
    owner, repo = parse_github_url(url)
    if not all(re.fullmatch(r'[A-Za-z0-9_.-]+', x) and x not in {'.', '..'} for x in (owner, repo)):
        raise ValueError('Invalid repository')
    deadline = time.monotonic() + 90
    with httpx.Client(timeout=15, follow_redirects=False, trust_env=False) as client:
        response = client.get(f'https://api.github.com/repos/{owner}/{repo}/commits/{quote(branch, safe="")}')
        response.raise_for_status()
        sha = response.json()['sha']
        if not re.fullmatch(r'[a-f0-9]{40}', sha):
            raise ValueError('Invalid commit')
        data = bytearray()
        with client.stream('GET', f'https://codeload.github.com/{owner}/{repo}/tar.gz/{sha}') as response:
            response.raise_for_status()
            for chunk in response.iter_bytes(chunk_size=65536):
                if time.monotonic() > deadline or len(data) + len(chunk) > MAX_BYTES:
                    raise ValueError('Snapshot exceeds limits')
                data.extend(chunk)
    return sha, bytes(data)


def analyze_snapshot(data):
    if len(data) > MAX_BYTES:
        raise ValueError('Archive too large')
    findings = []
    total = 0
    skipped = 0
    dependencies = 0
    def emit(kind, rule, title, severity, path, line, advice):
        if len(findings) >= 1000:
            raise ValueError('Finding limit exceeded')
        fingerprint = hashlib.sha256(f'{rule}:{path}:{line}'.encode()).hexdigest()
        findings.append(dict(type=kind, rule_id=rule, title=title, severity=severity, file_path=path[:1000], line_number=line, description=advice, fingerprint=fingerprint))
    with tarfile.open(fileobj=io.BytesIO(data), mode='r|gz') as archive:
        for count, member in enumerate(archive, 1):
            if count > MAX_FILES:
                raise ValueError('Archive member limit exceeded')
            total += member.size
            if total > 4 * MAX_BYTES:
                raise ValueError('Expanded archive too large')
            parts = member.name.split('/')
            if member.name.startswith('/') or '..' in parts or '\\' in member.name:
                raise ValueError('Unsafe archive path')
            if not member.isfile():
                continue
            path = '/'.join(parts[1:])
            if member.size > MAX_FILE:
                skipped += 1
                continue
            raw = archive.extractfile(member).read(MAX_FILE + 1)
            if b'\x00' in raw:
                skipped += 1
                continue
            try:
                text = raw.decode('utf-8')
            except UnicodeDecodeError:
                skipped += 1
                continue
            for n, line in enumerate(text.splitlines(), 1):
                if re.search(r'(?i)\b(?:password|api[_-]?key|secret|token)\s*[:=]\s*[\"\'][^\"\'\s]{8,}[\"\']', line):
                    emit('SECRET','SECRET001','Potential hardcoded credential','HIGH',path,n,'Remove the credential, rotate it if real, and use a secret store. Value withheld.')
                if path.endswith('requirements.txt') and line.strip() and not line.lstrip().startswith(('#','-')):
                    dependencies += 1
                    if not re.fullmatch(r'[\w.\-]+==[\w.\-]+(?:\s*#.*)?',line.strip()):
                        emit('DEPENDENCY','DEP001','Dependency not exactly pinned','LOW',path,n,'Review and pin a tested dependency version. This is not a CVE check.')
                if path.split('/')[-1].lower() == 'dockerfile' and re.match(r'(?i)^\s*FROM\s+\S+:latest\b',line):
                    emit('CONTAINER','DOCKER001','Mutable latest image tag','MEDIUM',path,n,'Pin a reviewed image digest.')
            if path.endswith('.py'):
                try:
                    tree = ast.parse(text)
                except (SyntaxError, ValueError, RecursionError):
                    skipped += 1
                    continue
                for node in ast.walk(tree):
                    if isinstance(node, ast.Call):
                        if isinstance(node.func, ast.Name) and node.func.id in {'eval','exec'}:
                            emit('CODE','PY001','Dynamic code execution','HIGH',path,node.lineno,'Avoid executing untrusted input; use a safe parser or explicit dispatch.')
                        if any(k.arg == 'shell' and isinstance(k.value,ast.Constant) and k.value.value is True for k in node.keywords):
                            emit('CODE','PY002','Shell execution enabled','MEDIUM',path,node.lineno,'Review command construction; prefer argument lists and shell=False.')
    return findings, {'findings':len(findings),'skipped_files_or_parse_errors':skipped,'requirements_entries':dependencies}
