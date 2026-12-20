"""Bounded, read-only analysis of public GitHub snapshots. Never executes source."""
import ast
from collections import defaultdict
import hashlib
import io
import re
import tarfile
import time
from urllib.parse import quote

import httpx
from app.integrations.github import parse_github_url
from app.core.config import settings
from app.scanners.osv import check_dependencies, parse_pin
from app.scanners.extended import inspect_text

MAX_BYTES = 20 * 1024 * 1024
MAX_FILES = 5000
MAX_FILE = 512 * 1024

MAX_FINDINGS = 1000
STATIC_BUDGET_SECONDS = 60
# Match assignment names, not arbitrary text containing "password". Never
# capture a raw credential in descriptions, fingerprint input or logs.
_SECRET_ASSIGN = re.compile(r"""(?i)(?<![\w-])["']?(?P<name>[A-Za-z_][\w-]*)["']?\s*[:=]\s*(?P<quote>["'])(?P<value>[^"'\s]{8,})(?P=quote)""")
_ENV_ASSIGN = re.compile(r"^\s*(?:export\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<value>[^\s#'\"$]{8,})\s*(?:#.*)?$")
_SECRET_SUFFIXES = ("password", "passwd", "api_key", "apikey", "secret", "secret_key", "secret_access_key", "token", "access_token", "client_secret", "private_key")

def secret_name(name):
    name = name.lower().replace("-", "_")
    # Require lexical suffix boundary; don't match e.g. "passwordless".
    return any(name == suffix or name.endswith("_" + suffix) for suffix in _SECRET_SUFFIXES)

def docker_base(line, aliases):
    match=re.match(r"(?i)^\s*FROM\s+(?:--[^\s]+\s+)*(\S+)(?:\s+AS\s+(\S+))?",line)
    if not match: return None
    image,alias=match.groups()
    previous_stage = image.lower() in aliases
    if alias: aliases.add(alias.lower())
    if image.lower()=="scratch" or "$" in image or previous_stage or "@" in image: return None
    last=image.rsplit("/",1)[-1]
    if ":" not in last or last.lower().endswith(":latest"):
        return image
    return None

def call_name(node, aliases):
    if isinstance(node,ast.Name): return aliases.get(node.id,node.id)
    if isinstance(node,ast.Attribute):
        base=call_name(node.value,aliases)
        return base+"."+node.attr if base else ""
    return ""



def download_snapshot(url, branch):
    owner, repo = parse_github_url(url)
    if not all(re.fullmatch(r'[A-Za-z0-9_.-]+', x) and x not in {'.', '..'} for x in (owner, repo)):
        raise ValueError('Invalid repository')
    deadline = time.monotonic() + 90
    with httpx.Client(timeout=15, follow_redirects=False, trust_env=False, proxy=settings.GITHUB_HTTPS_PROXY or None, verify=settings.GITHUB_CA_BUNDLE or True) as client:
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


def analyze_snapshot(data, *, osv_client=None):
    if len(data) > MAX_BYTES:
        raise ValueError('Archive too large')
    findings = []
    total = 0
    skipped = 0
    dependencies = 0
    skipped_requirements = 0
    pinned = []
    occurrence = defaultdict(int)
    archive_truncated = False
    findings_truncated = False
    deadline = time.monotonic() + STATIC_BUDGET_SECONDS
    def emit(kind, rule, title, severity, path, line, advice, *, advisory=None, identity=""):
        nonlocal findings_truncated
        if len(findings) >= MAX_FINDINGS:
            findings_truncated = True
            return False
        if advisory:
            identity = advisory["id"] + ":" + advisory.get("package", "") + ":" + advisory.get("version", "")
        key = (rule, path, identity)
        occurrence[key] += 1
        # Stable when only preceding line numbers change, distinct same-line
        # occurrences, and no credential text in the fingerprint input.
        fingerprint = hashlib.sha256(repr((*key, occurrence[key])).encode()).hexdigest()
        findings.append(dict(type=kind, rule_id=rule, title=title, severity=severity, file_path=path[:1000], line_number=line, description=advice, fingerprint=fingerprint, advisory=advisory))
        return True
    with tarfile.open(fileobj=io.BytesIO(data), mode='r|gz') as archive:
        for count, member in enumerate(archive, 1):
            if count > MAX_FILES or time.monotonic() > deadline:
                archive_truncated = True
                break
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
            if inspect_text(path, text, emit) is False:
                skipped += 1
            basename = path.rsplit("/",1)[-1].lower()
            is_env = basename == ".env" or basename.startswith(".env.")
            is_docker = basename == "dockerfile" or basename.startswith("dockerfile.")
            aliases = set()
            for n, line in enumerate(text.splitlines(), 1):
                if not line.lstrip().startswith(("#", "//")):
                    matches = list(_SECRET_ASSIGN.finditer(line))
                    if is_env:
                        unquoted = _ENV_ASSIGN.match(line)
                        if unquoted: matches.append(unquoted)
                    for match in matches:
                        name = match.group("name")
                        if secret_name(name):
                            emit("SECRET","SECRET001","Potential hardcoded credential","HIGH",path,n,
                                 "Remove the credential, rotate it if real, and use a secret store. Value withheld.",identity=name.lower().replace("-","_"))
                if path.rsplit('/', 1)[-1].lower() == 'requirements.txt':
                    stripped = line.strip()
                    if stripped and not stripped.startswith('#'):
                        if stripped.startswith('-'):
                            skipped_requirements += 1
                        else:
                            dependencies += 1
                            pin = parse_pin(line)
                            if pin is None:
                                emit('DEPENDENCY','DEP001','Dependency not exactly pinned or unsupported','LOW',path,n,'Review and pin a tested package version. No OSV lookup was performed for this entry.')
                            else:
                                pinned.append((pin, path, n))
                if is_docker and docker_base(line, aliases):
                    emit("CONTAINER","DOCKER001","Mutable or implicit latest image tag","MEDIUM",path,n,"Pin a reviewed image version or digest.")
            if path.endswith('.py'):
                try:
                    tree = ast.parse(text)
                except (SyntaxError, ValueError, RecursionError):
                    skipped += 1
                    continue
                import_aliases={}
                for node in ast.walk(tree):
                    if isinstance(node,ast.Import):
                        for item in node.names:
                            import_aliases[item.asname or item.name.split(".")[0]]=item.name
                    elif isinstance(node,ast.ImportFrom) and node.module and node.level==0:
                        for item in node.names:
                            import_aliases[item.asname or item.name]=node.module+"."+item.name
                for node in ast.walk(tree):
                    if isinstance(node, ast.Call):
                        name=call_name(node.func,import_aliases)
                        if name in {"eval","exec","builtins.eval","builtins.exec"}:
                            emit("CODE","PY001","Dynamic code execution","HIGH",path,node.lineno,"Avoid executing untrusted input; use a safe parser or explicit dispatch.",identity=name)
                        if name in {"pickle.load","pickle.loads","_pickle.load","_pickle.loads"}:
                            emit("CODE","PY004","Unsafe deserialization candidate","HIGH",path,node.lineno,"Do not deserialize untrusted pickle data; use a safe, validated data format.",identity=name)
                        if name in {"os.system","os.popen"}:
                            emit("CODE","PY005","Shell command execution candidate","HIGH",path,node.lineno,"Review command construction; use fixed executables, argument lists and validated inputs.",identity=name)
                        if any(k.arg == "verify" and isinstance(k.value,ast.Constant) and k.value.value is False for k in node.keywords):
                            emit("CODE","PY003","TLS verification disabled","HIGH",path,node.lineno,"Verify TLS certificates; use a trusted CA bundle instead of disabling verification.",identity=name)
                        if any(k.arg == "shell" and isinstance(k.value,ast.Constant) and k.value.value is True for k in node.keywords):
                            emit("CODE","PY002","Shell execution enabled","MEDIUM",path,node.lineno,"Review command construction; prefer argument lists and shell=False.",identity=name)
    intelligence = check_dependencies(pinned, emit, client=osv_client)
    intelligence['unresolved_entries'] = dependencies - len(pinned)
    intelligence['ignored_option_lines'] = skipped_requirements
    inventory = {}
    for pin, _, _ in pinned:
        key = (pin.name, pin.version, pin.conditional)
        if key not in inventory and len(inventory) < 500:
            inventory[key] = {"name": pin.name, "version": pin.version, "ecosystem": "PyPI", "conditional": pin.conditional}
    return findings, {'findings':len(findings),'skipped_files_or_parse_errors':skipped,'requirements_entries':dependencies,'vulnerability_intelligence':intelligence,
                      'archive_truncated':archive_truncated,'findings_truncated':findings_truncated,
                      'package_inventory':list(inventory.values()), 'inventory_truncated':len({(p.name,p.version,p.conditional) for p,_,_ in pinned}) > len(inventory)}
