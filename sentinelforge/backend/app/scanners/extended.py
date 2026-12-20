"""Conservative additional static rules; no network probing or code execution."""
import json
import re


def inspect_text(path, text, emit):
    basename = path.rsplit("/", 1)[-1].lower()
    lines = text.splitlines()
    is_docker = basename == "dockerfile" or basename.startswith("dockerfile.")
    is_iac = path.lower().endswith((".tf", ".yaml", ".yml"))
    for line_no, line in enumerate(lines, 1):
        if re.search(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----", line):
            emit("SECRET", "SECRET002", "Potential private key material", "CRITICAL", path, line_no,
                 "Remove key material, rotate if real, and use a secret store. Value withheld.")
        if is_iac and not line.lstrip().startswith("#"):
            if re.search(r"(?i)\bprivileged\s*:\s*true\b", line):
                emit("IAC", "IAC001", "Privileged workload", "HIGH", path, line_no,
                     "Review whether the workload requires elevated privileges; restrict capabilities.")
            if path.lower().endswith(".tf") and re.search(r'(?i)\bcidr_blocks\s*=\s*\[[^\]]*"(?:0\.0\.0\.0/0|::/0)"', line):
                emit("IAC", "IAC002", "Unrestricted Terraform IPv4/IPv6 ingress candidate", "HIGH", path, line_no,
                     "Confirm the rule direction and intended access; restrict allowed networks where possible.")
        if is_docker and re.match(r"(?i)^\s*USER\s+(?:root|0)(?:\s|:|$)", line):
            emit("CONTAINER", "DOCKER002", "Explicit root container user", "MEDIUM", path, line_no,
                 "Use a dedicated non-root runtime user where feasible.")
    if basename in {"openapi.json", "swagger.json"}:
        try:
            doc = json.loads(text)
            if not isinstance(doc, dict) or not ("openapi" in doc or "swagger" in doc):
                return
            operations = doc.get("paths", {})
            if not isinstance(operations, dict):
                return
            unsecured_write = False
            for route in operations.values():
                if not isinstance(route, dict):
                    continue
                for method, operation in route.items():
                    if method in {"post", "put", "patch", "delete"} and isinstance(operation, dict) and operation.get("security", doc.get("security")) == []:
                        unsecured_write = True
            if unsecured_write:
                emit("API", "API001", "Write operation explicitly declares no authentication", "HIGH", path, None,
                     "Review whether write operations are intentionally public. Enforce authorization and test negative access.")
            for server in doc.get("servers", []) if isinstance(doc.get("servers"), list) else []:
                if isinstance(server, dict) and isinstance(server.get("url"), str) and server["url"].startswith("http://"):
                    emit("API", "API002", "OpenAPI advertises an HTTP server", "MEDIUM", path, None,
                         "Use HTTPS for non-local service endpoints.")
                    break
        except (ValueError, TypeError, RecursionError):
            return False
    return True
