"""Bounded OSV intelligence for declared, exactly pinned PyPI dependencies.

Only normalized package names and versions leave the worker. No source code,
credentials, repository URL, or raw dependency lines are sent to OSV.
"""
from dataclasses import dataclass
import json
import re
import time

import httpx
from cvss import CVSS2, CVSS3, CVSS4
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from app.core.config import settings

OSV_URL = "https://api.osv.dev/v1/query"
MAX_QUERIES = 50
MAX_PAGES = 3
MAX_RESPONSE = 2 * 1024 * 1024
SCAN_BUDGET_SECONDS = 45
ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")


@dataclass(frozen=True)
class Pin:
    name: str
    version: str
    conditional: bool


def parse_pin(line: str) -> Pin | None:
    """Accept PEP 508 exact pins, including extras and markers, without resolving."""
    # pip's inline comments require preceding whitespace.
    line = re.split(r"\s+#", line.strip(), maxsplit=1)[0].strip()
    try:
        requirement = Requirement(line)
        specs = list(requirement.specifier)
        if requirement.url or len(specs) != 1 or specs[0].operator != "==":
            return None
        version = str(Version(specs[0].version))
        name = canonicalize_name(requirement.name)
        if len(name) > 200 or len(version) > 100:
            return None
        return Pin(name, version, requirement.marker is not None)
    except (InvalidRequirement, InvalidVersion):
        return None


def _matching_affected(record, name):
    entries = record.get("affected")
    if not isinstance(entries, list):
        return []
    result = []
    for item in entries:
        if not isinstance(item, dict):
            continue
        package = item.get("package")
        if isinstance(package, dict) and package.get("ecosystem") == "PyPI":
            value = package.get("name")
            if isinstance(value, str) and canonicalize_name(value) == name:
                result.append(item)
    return result


def _fixed_versions(affected, version):
    """Return fixed boundaries only for intervals containing the scanned version."""
    fixes = set()
    target = Version(version)
    for item in affected:
        ranges = item.get("ranges")
        if not isinstance(ranges, list):
            continue
        for range_ in ranges:
            if not isinstance(range_, dict) or range_.get("type") not in {"ECOSYSTEM", "SEMVER"}:
                continue
            events = range_.get("events")
            if not isinstance(events, list):
                continue
            start = None
            opened = False
            candidate_fixes = set()
            try:
                for event in events:
                    if not isinstance(event, dict) or len(event) != 1:
                        raise ValueError("invalid range")
                    key, value = next(iter(event.items()))
                    if not isinstance(value, str):
                        raise ValueError("invalid version")
                    if key == "introduced":
                        if opened:
                            raise ValueError("overlapping intervals")
                        start = None if value == "0" else Version(value)
                        opened = True
                    elif key in {"fixed", "last_affected", "limit"}:
                        if not opened:
                            raise ValueError("missing introduced")
                        end = Version(value)
                        if start is not None and end <= start:
                            raise ValueError("invalid interval")
                        if key == "fixed" and (start is None or target >= start) and target < end:
                            candidate_fixes.add(str(end))
                        opened = False
                    else:
                        raise ValueError("unknown event")
            except (InvalidVersion, ValueError):
                continue
            fixes.update(candidate_fixes)
    return sorted(fixes, key=Version)[:20]


def _severity(record, affected):
    """Use the highest published, valid CVSS base score; otherwise a reported label."""
    candidates = []
    labels = []
    for item in [record, *affected]:
        severities = item.get("severity")
        if isinstance(severities, list):
            for entry in severities:
                if not isinstance(entry, dict):
                    continue
                kind, vector = entry.get("type"), entry.get("score")
                if not isinstance(vector, str) or len(vector) > 300:
                    continue
                parser = {"CVSS_V2": CVSS2, "CVSS_V3": CVSS3, "CVSS_V4": CVSS4}.get(kind) if isinstance(kind, str) else None
                if parser is None:
                    continue
                try:
                    score = float(parser(vector).scores()[0])
                    if 0 <= score <= 10:
                        candidates.append((score, kind, vector))
                except Exception:
                    # CVSS libraries reject unsupported or malformed vectors.
                    continue
        metadata = item.get("database_specific")
        if isinstance(metadata, dict):
            label = metadata.get("severity")
            if isinstance(label, str) and label.upper() in {"LOW", "MEDIUM", "MODERATE", "HIGH", "CRITICAL"}:
                labels.append("MEDIUM" if label.upper() == "MODERATE" else label.upper())
    if candidates:
        score, kind, vector = max(candidates)
        # CVSS v2 has no CRITICAL qualitative band.
        label = ("NONE" if score == 0 else "LOW" if score < 4 else
                 "MEDIUM" if score < 7 else "HIGH" if score < 9 or kind == "CVSS_V2" else "CRITICAL")
        return label, score, kind, vector
    label = max(labels, key=("LOW", "MEDIUM", "HIGH", "CRITICAL").index) if labels else "UNKNOWN"
    return label, None, None, None


def normalize_advisory(record, pin):
    """Convert a trusted OSV result into bounded, structured finding metadata."""
    if not isinstance(record, dict):
        raise ValueError("bad advisory")
    advisory_id = record.get("id")
    if not isinstance(advisory_id, str) or not ID_PATTERN.fullmatch(advisory_id):
        raise ValueError("bad advisory ID")
    if record.get("withdrawn"):
        return None
    affected = _matching_affected(record, pin.name)
    label, score, kind, vector = _severity(record, affected)
    aliases = record.get("aliases", [])
    if not isinstance(aliases, list):
        aliases = []
    aliases = sorted({x for x in aliases if isinstance(x, str) and ID_PATTERN.fullmatch(x)})[:50]
    cves = sorted({x for x in [advisory_id, *aliases] if re.fullmatch(r"CVE-\d{4}-\d{4,}", x)})
    summary = record.get("summary")
    if not isinstance(summary, str):
        summary = ""
    return {
        "source": "OSV",
        "id": advisory_id,
        "aliases": aliases,
        "cve_ids": cves,
        "package": pin.name,
        "ecosystem": "PyPI",
        "version": pin.version,
        "conditional": pin.conditional,
        "severity": label,
        "cvss_score": score,
        "cvss_type": kind,
        "cvss_vector": vector,
        "fixed_versions": _fixed_versions(affected, pin.version),
        "url": f"https://osv.dev/vulnerability/{advisory_id}",
        "summary": summary[:1000],
    }


class OSVClient:
    """Per scan, use bounded pagination, network time and response size."""

    def __init__(self, client, *, budget_seconds=SCAN_BUDGET_SECONDS):
        self.client = client
        self.deadline = time.monotonic() + budget_seconds

    def query(self, pin):
        """Return (normalized advisories, complete). Retain earlier pages on failure."""
        found = {}
        payload = {"package": {"ecosystem": "PyPI", "name": pin.name}, "version": pin.version}
        seen_tokens = set()
        for _ in range(MAX_PAGES):
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                return list(found.values()), False
            try:
                with self.client.stream("POST", OSV_URL, json=payload, timeout=min(8, remaining)) as response:
                    response.raise_for_status()
                    data = bytearray()
                    for chunk in response.iter_bytes(chunk_size=65536):
                        if len(data) + len(chunk) > MAX_RESPONSE or time.monotonic() >= self.deadline:
                            raise ValueError("OSV response limit")
                        data.extend(chunk)
                    page = json.loads(data)
                if not isinstance(page, dict) or "error" in page or set(page) - {"vulns", "next_page_token"}:
                    raise ValueError("bad OSV page")
                records = page.get("vulns", [])
                if not isinstance(records, list):
                    raise ValueError("bad OSV records")
                for record in records:
                    advisory = normalize_advisory(record, pin)
                    if advisory is not None:
                        found[advisory["id"]] = advisory
                token = page.get("next_page_token")
                if token is None or token == "":
                    return list(found.values()), True
                if not isinstance(token, str) or len(token) > 8192 or token in seen_tokens:
                    raise ValueError("invalid page token")
                seen_tokens.add(token)
                payload["page_token"] = token
            except (httpx.HTTPError, ValueError, TypeError, RecursionError):
                return list(found.values()), False
        return list(found.values()), False


def check_dependencies(locations, emit, *, client=None):
    """Check distinct declared pins once; return explicit coverage counters."""
    stats = {
        "source": "OSV", "status": "NOT_APPLICABLE", "pinned_entries": len(locations),
        "unique_pins": len({(pin.name, pin.version) for pin, _, _ in locations}),
        "checked": 0, "incomplete": 0, "not_checked": 0, "advisory_findings": 0,
    }
    if not locations:
        return stats
    if client is None:
        # Proxy and CA are operator configuration, never read from the repository.
        try:
            http = httpx.Client(
                follow_redirects=False, trust_env=False,
                proxy=settings.OSV_HTTPS_PROXY or None,
                verify=settings.OSV_CA_BUNDLE or True,
            )
        except (OSError, ValueError, ImportError, httpx.HTTPError):
            stats["not_checked"] = stats["unique_pins"]
            stats["status"] = "UNAVAILABLE"
            return stats
        with http:
            return check_dependencies(locations, emit, client=http)
    osv = OSVClient(client)
    cache = {}
    for pin, path, line in locations:
        key = (pin.name, pin.version)
        if key not in cache:
            if len(cache) >= MAX_QUERIES or time.monotonic() >= osv.deadline:
                continue
            cache[key] = osv.query(pin)
        advisories, _ = cache[key]
        for advisory in advisories:
            # Conditional flags belong to the actual declaration, not the cache entry.
            metadata = {**advisory, "conditional": pin.conditional}
            emitted = emit("DEPENDENCY", "OSV001",
                 f"{pin.name} {pin.version}: {metadata['id']}", metadata["severity"],
                 path, line, "Known advisory for the declared package version. "
                 "Review the advisory, test an appropriate update, and rescan.",
                 advisory=metadata)
            if emitted is not False:
                stats["advisory_findings"] += 1
    stats["checked"] = sum(complete for _, complete in cache.values())
    stats["incomplete"] = len(cache) - stats["checked"]
    stats["not_checked"] = stats["unique_pins"] - len(cache)
    stats["status"] = ("COMPLETE" if stats["checked"] == stats["unique_pins"] else
                       "PARTIAL" if stats["checked"] or stats["advisory_findings"] else "UNAVAILABLE")
    return stats
