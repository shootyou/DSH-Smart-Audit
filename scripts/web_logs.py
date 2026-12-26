#!/usr/bin/env python3
"""Read-only Web access/application log analysis for DSH Smart Audit.

The node keeps raw log lines local and prints only aggregated evidence:
pattern counts, source IPs, sanitized paths and time bounds. Bounded reads
cover recent Apache/Nginx/Tomcat access logs and common application logs.
"""
import glob
import gzip
import ipaddress
import json
import os
import re
import sys
import time
from collections import Counter, defaultdict
from collections import deque
from datetime import datetime, timezone
from urllib.parse import unquote

WINDOW_DAYS = 7
MAX_FILES = 36
MAX_BYTES_PER_FILE = 2_000_000
MAX_LINES_TOTAL = 80_000
MAX_LINES_PER_FILE = 25_000
MAX_EVIDENCE_PATHS = 4

FILE_PATTERNS = (
    "/var/log/apache2/*access*.log*",
    "/var/log/apache2/other_vhosts_access.log*",
    "/var/log/apache2/error.log*",
    "/var/log/httpd/*access_log*",
    "/var/log/httpd/error_log*",
    "/var/log/nginx/*access*.log*",
    "/var/log/nginx/error.log*",
    "/opt/tomcat*/logs/*.log*",
    "/opt/tomcat*/logs/*.txt*",
    "/usr/local/tomcat*/logs/*.log*",
    "/var/lib/tomcat*/logs/*.log*",
    "/var/log/tomcat*/*.log*",
    "/opt/*/logs/*.log*",
    "/srv/*/logs/*.log*",
)

# High-confidence exploit signatures. They run on URL-decoded paths/requests
# and raw lines (application logs often echo payloads verbatim).
PATTERNS = (
    ("log4j_jndi", re.compile(
        r"\$\{[^\n]{0,90}?jndi\s*:\s*(?:ldap|rmi|dns|iiop|http|https|ldaps|nis|corba)", re.I)),
    ("spring_spel_rce", re.compile(
        r"(?:class\.module\.classloader|class\.classloader|T\(java\.lang\.(?:Runtime|ProcessBuilder)\)|"
        r"spring\.cloud\.function\.(?:routing-expression|definition)|"
        r"org\.springframework\.expression\.)", re.I)),
    ("struts_ognl_rce", re.compile(
        r"(?:%7b%23_memberaccess|%\{[^\n]{0,160}(?:#_memberaccess|#context\[|#application\[|ognl\.|"
        r"processbuilder|runtime\)|java\.lang\.)|[\(%]\{?[#%23]*_memberaccess\s*=|"
        r"ognl\.ognlcontext@default_member_access|#context\[['\"]com\.opensymphony)", re.I)),
    ("fastjson_deser", re.compile(
        r"@type[\"']?\s*:\s*[\"']?(?:com\.sun\.|org\.apache\.|java\.|javax\.|com\.alibaba\.|"
        r"org\.springframework\.|com\.zaxxer\.|org\.apache\.ibatis|oracle\.jdbc)", re.I)),
    ("java_deser_payload", re.compile(
        r"(?:rO0AB[A-Za-z0-9+/=%]{16,}|aced0005[0-9a-fA-F]{8,}|"
        r"(?:CommonsCollections|InvokerTransformer|TemplatesImpl|JdbcRowSetImpl))", re.I)),
    ("shiro_rememberme", re.compile(r"rememberme=[A-Za-z0-9+/=_-]{36,}", re.I)),
    ("weblogic_rce", re.compile(
        r"(?:/wls-wsat/|_async/AsyncResponseService|/bea_wls_internal/|/uddiexplorer/|"
        r"/console/images/(?:%25)?(?:\.\.|%2e)|weblogic\.utils\.xml\.xmlencoder)", re.I)),
    ("confluence_ognl", re.compile(
        r"(?:/pages/doenterpagevariables\.action|/template/aui/text-inline\.vm|"
        r"/pages/createpage-entervariables\.action|#parameters(?:\[|\b))", re.I)),
    ("java_el_rce", re.compile(
        r"(?:@java\.lang\.(?:Runtime|ProcessBuilder)@|@org\.apache\.commons\.io\.IOUtils@|"
        r"\(@java\.lang\.|new\s+java\.(?:lang\.)?ProcessBuilder\s*\(|java\.lang\.ProcessBuilder\s*\()", re.I)),
    ("sensitive_java_endpoint", re.compile(
        r"(?:/actuator/(?:env|heapdump|gateway|beans|configprops|mappings|jolokia|threaddump)\b|"
        r"/jolokia(?:/|$)|/druid/(?:indexer|weburi|websession)\b|/nacos/v1/auth\b|"
        r"/h2-console\b|/solr/admin\b|/manager/(?:html|text|status|jmxproxy)\b|"
        r"/host-manager/|/jmx-console\b|/web-console/Invoker|/invoker/readonly)", re.I)),
    ("text4shell", re.compile(
        r"\$\{(?:script:javascript|dns:[a-z0-9._-]+|url:https?://)[^}]{0,200}\}", re.I)),
    ("sqli_probe", re.compile(
        r"(?:union(?:\s+/\*[^*]*\*/)?\s+(?:all\s+)?select\b|"
        r"['\"]\s*or\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|'\s*or\s+1\s*=\s*1|or\s+1=1--|"
        r"\b(?:sleep|benchmark)\s*\(\s*\d+\s*\)|\bpg_sleep\s*\(|waitfor\s+delay\b|"
        r"\binformation_schema\b|\b(?:extractvalue|updatexml)\s*\(|\bload_file\s*\()", re.I)),
    ("path_traversal_probe", re.compile(
        r"(?:\.\./\.\./|%2e%2e(?:%2f|/)|/etc/passwd\b|/proc/self/environ\b|win\.ini\b|boot\.ini\b)", re.I)),
)

AUTH_SEGMENT_RE = re.compile(
    r"^(?:login|signin|sign-in|sign_in|logon|authenticate|authentication|sessions?|wp-login)(?:[._/-]|$)",
    re.I,
)
AUTH_SUFFIX_RE = re.compile(r"[._-](?:login|signin|sign-in|sign_in|logon)(?:[._-][^/]*)?$", re.I)
AUTH_OAUTH_RE = re.compile(r"/oauth2?/(?:token|authorize|callback)(?:/|$)", re.I)
ACCESS_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"(?P<req>[^"]*)"\s+(?P<status>\d{3})(?:\s|$)'
)
ACC_TS_RE = re.compile(r"\[?(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s*([+-]\d{4}))?\]?")
ISO_TS_RE = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d{1,6})?(?:\s*(Z|[+-]\d{2}:?\d{2}))?"
)
CRED_RE = re.compile(
    r"(?i)((?:password|passwd|pwd|secret|token|access[_-]?token|api[_-]?key|authorization|bearer)\s*[:=]\s*['\"]?)[^\s&;,'\"}\]]+"
)
MONTHS = {"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
          "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12}


def iso(ts):
    if ts is None:
        return None
    try:
        return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return None


def valid_ip(value):
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        return None


def is_auth_path(path):
    value = (path or "").split("?", 1)[0]
    if AUTH_OAUTH_RE.search(value):
        return True
    for segment in value.split("/"):
        if segment and (AUTH_SEGMENT_RE.match(segment) or AUTH_SUFFIX_RE.search(segment)):
            return True
    return False


def parse_ts(text):
    match = ACC_TS_RE.search(text)
    if match:
        day, month_name, year, hour, minute, second, zone = match.groups()
        month = MONTHS.get(month_name.lower())
        if not month:
            return None
        try:
            dt = datetime(int(year), month, int(day), int(hour), int(minute), int(second), tzinfo=timezone.utc)
            if zone:
                sign = 1 if zone[0] == "+" else -1
                offset = sign * (int(zone[1:3]) * 60 + int(zone[3:5]))
                from datetime import timedelta
                dt = dt - timedelta(minutes=offset)
            return dt.timestamp()
        except (ValueError, OverflowError):
            return None
    match = ISO_TS_RE.search(text)
    if match:
        try:
            year, month, day, hour, minute, second, zone = match.groups()
            dt = datetime(int(year), int(month), int(day), int(hour), int(minute), int(second), tzinfo=timezone.utc)
            if zone and zone.upper() != "Z":
                sign = 1 if zone[0] == "+" else -1
                digits = zone[1:].replace(":", "")
                offset = sign * (int(digits[:2]) * 60 + int(digits[2:4]))
                from datetime import timedelta
                dt = dt - timedelta(minutes=offset)
            return dt.timestamp()
        except (ValueError, OverflowError):
            return None
    return None


def discover_files(now_ts):
    cutoff_mtime = now_ts - (WINDOW_DAYS + 7) * 86400
    candidates = {}
    for pattern in FILE_PATTERNS:
        for path in glob.glob(pattern):
            if not os.path.isfile(path):
                continue
            try:
                real = os.path.realpath(path)
                st = os.stat(real)
            except OSError:
                continue
            if st.st_mtime < cutoff_mtime or st.st_size == 0:
                continue
            if not re.search(r"\.(?:log|txt)(?:\.\d+)?(?:\.gz)?(?:\.\d+)?$", os.path.basename(path)):
                # access_log.1 etc. are covered; allow files ending with log + digits/gz
                if not re.search(r"(?:access_log|error_log|access\.log|error\.log)", os.path.basename(path)):
                    continue
            previous = candidates.get(real)
            if not previous or st.st_mtime > previous[0]:
                candidates[real] = (st.st_mtime, path)
    ordered = [item[1] for item in sorted(candidates.values(), key=lambda x: x[0], reverse=True)]
    return ordered[:MAX_FILES]


def iter_lines(path, max_bytes=MAX_BYTES_PER_FILE, max_lines=MAX_LINES_PER_FILE):
    """Yield the NEWEST up to max_lines from the tail of a file (plain or .gz)."""
    max_decompressed = max_bytes * 16
    max_line_chars = 4096
    if path.endswith(".gz"):
        try:
            with gzip.open(path, "rb") as handle:
                tail = deque(maxlen=max_lines)
                used = 0
                pending = b""
                while True:
                    chunk = handle.read(65536)
                    if not chunk:
                        break
                    used += len(chunk)
                    if used > max_decompressed:
                        break
                    parts = (pending + chunk).split(b"\n")
                    pending = parts.pop()
                    if len(pending) > max_line_chars:
                        pending = pending[:max_line_chars]
                    for part in parts:
                        text = part.decode("utf-8", errors="replace")[:max_line_chars].rstrip("\r")
                        tail.append(text)
                if pending:
                    tail.append(pending.decode("utf-8", errors="replace")[:max_line_chars].rstrip("\r"))
                for line in tail:
                    yield line
        except (OSError, EOFError, gzip.BadGzipFile):
            return
        return
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as handle:
            if size > max_bytes:
                handle.seek(size - max_bytes)
                handle.readline()
            tail = deque(maxlen=max_lines)
            for raw in handle:
                line = raw.decode("utf-8", errors="replace")[:max_line_chars].rstrip("\r\n")
                tail.append(line)
            for line in tail:
                yield line
    except OSError:
        return


def decode_target(target):
    value = target or ""
    for _ in range(2):
        try:
            decoded = unquote(value, errors="replace")
        except Exception:
            break
        if decoded == value:
            break
        value = decoded
    return value


def sanitize_path(path):
    value = CRED_RE.sub(r"\1***", str(path or ""))
    # Keep only the URL path; query strings are dropped entirely.
    value = value.split("?", 1)[0]
    if len(value) > 110:
        value = value[:107] + "…"
    return value


def parse_request(req):
    text = (req or "").strip()
    if not text:
        return "", "", ""
    parts = text.split()
    method = parts[0] if parts and re.match(r"^[A-Z]+$", parts[0]) else ""
    target = ""
    if method and len(parts) >= 2:
        target = parts[1]
        if len(parts) > 2 and parts[-1].startswith("HTTP/"):
            target = " ".join(parts[1:-1]) or target
    else:
        target = text.split(" HTTP/", 1)[0] if " HTTP/" in text else text
    return method, target, text


def new_pattern_state():
    return {"count": 0, "ips": Counter(), "paths": Counter(), "first": None, "last": None}


def touch_time(state, ts):
    if ts is None:
        return
    if state["first"] is None or ts < state["first"]:
        state["first"] = ts
    if state["last"] is None or ts > state["last"]:
        state["last"] = ts


def scan_file(path, now_ts, cutoff, state, auth):
    try:
        mtime = os.stat(path).st_mtime
    except OSError:
        return 0
    parsed = 0
    for line in iter_lines(path):
        if not line:
            continue
        access = ACCESS_RE.match(line)
        ip = None
        method = ""
        target = ""
        status = None
        ts = None
        is_access = False
        if access:
            ip = valid_ip(access.group("ip"))
            ts = parse_ts("[" + access.group("ts") + "]") if access.group("ts") else None
            method, target, req = parse_request(access.group("req"))
            status = int(access.group("status"))
            is_access = True
        if ts is None:
            # Application logs often have no parseable/standard timestamp. Use
            # the file's modification time so only recent files enter the window.
            ts = mtime
            if ts < cutoff or ts > now_ts + 300:
                continue
        elif ts < cutoff or ts > now_ts + 300:
            continue
        if state["lines"] >= MAX_LINES_TOTAL:
            break
        state["lines"] += 1
        parsed += 1
        if is_access:
            state["matched_access"] += 1
        decoded = decode_target(target) if target else ""
        haystack = decoded + "\n" + line
        fallback_path = re.search(r"(/[A-Za-z0-9._~%/+-]{1,140})", line)
        path_sample = sanitize_path(decoded or (fallback_path.group(1) if fallback_path else ""))
        for pattern_id, regex in PATTERNS:
            if regex.search(haystack):
                bucket = state["patterns"].setdefault(pattern_id, new_pattern_state())
                bucket["count"] += 1
                touch_time(bucket, ts)
                if ip:
                    bucket["ips"][ip] += 1
                if path_sample:
                    bucket["paths"][path_sample] += 1
                # One request gets one primary signature so overlapping
                # generic expressions do not inflate multiple findings.
                break
        if not is_access or not ip:
            continue
        clean_path = sanitize_path(decoded or target)
        auth_path = is_auth_path(clean_path)
        if auth_path and status is not None:
            row = auth.get(ip)
            if status in (401, 403):
                if row is None:
                    row = auth[ip] = {
                        "ip": ip, "fail": 0, "success": 0, "firstFail": None, "lastFail": None,
                        "firstSuccess": None, "lastSuccess": None, "paths": Counter(),
                        "successPaths": Counter(),
                    }
                row["fail"] += 1
                if row["firstFail"] is None or ts < row["firstFail"]:
                    row["firstFail"] = ts
                if row["lastFail"] is None or ts > row["lastFail"]:
                    row["lastFail"] = ts
                row["paths"][clean_path] += 1
            elif method in ("POST", "PUT", "PATCH") and 200 <= status < 300:
                if row is None:
                    row = auth[ip] = {
                        "ip": ip, "fail": 0, "success": 0, "firstFail": None, "lastFail": None,
                        "firstSuccess": None, "lastSuccess": None, "paths": Counter(),
                        "successPaths": Counter(),
                    }
                row["success"] += 1
                if row["firstSuccess"] is None or ts < row["firstSuccess"]:
                    row["firstSuccess"] = ts
                if row["lastSuccess"] is None or ts > row["lastSuccess"]:
                    row["lastSuccess"] = ts
                row["successPaths"][clean_path] += 1
    return parsed


def build_report(paths, now_ts):
    cutoff = now_ts - WINDOW_DAYS * 86400
    state = {"lines": 0, "matched_access": 0, "patterns": {}}
    auth = {}
    sources = []
    for path in paths:
        before = state["lines"]
        scan_file(path, now_ts, cutoff, state, auth)
        if state["lines"] > before:
            # Keep only the directory/name hint, never absolute home paths.
            parent = os.path.basename(os.path.dirname(path))
            sources.append(f"{parent}/{os.path.basename(path)}" if parent else os.path.basename(path))
    patterns = {}
    for pattern_id, bucket in state["patterns"].items():
        first = iso(bucket["first"])
        last = iso(bucket["last"])
        patterns[pattern_id] = {
            "count": bucket["count"],
            "topIps": [{"ip": ip, "count": count} for ip, count in bucket["ips"].most_common(8)],
            "paths": [sample for sample, _ in bucket["paths"].most_common(MAX_EVIDENCE_PATHS)],
            "firstAt": first,
            "lastAt": last,
        }
    auth_rows = []
    for row in sorted(auth.values(), key=lambda r: (-r["fail"], -r["success"], r["ip"])):
        if row["fail"] < 10:
            continue
        auth_rows.append({
            "ip": row["ip"], "failCount": row["fail"], "successCount": row["success"],
            "firstFailAt": iso(row["firstFail"]), "lastFailAt": iso(row["lastFail"]),
            "firstSuccessAt": iso(row["firstSuccess"]), "lastSuccessAt": iso(row["lastSuccess"]),
            "paths": [sample for sample, _ in row["paths"].most_common(3)],
            "successPaths": [sample for sample, _ in row["successPaths"].most_common(3)],
        })
    has_logs = bool(sources)
    report = {
        "schemaVersion": 1,
        "generatedAt": iso(now_ts),
        "windowDays": WINDOW_DAYS,
        "windowStart": iso(cutoff),
        "windowEnd": iso(now_ts),
        "source": "web-logs" if has_logs else "none",
        "sources": sources[:12],
        "scannedFiles": len(sources),
        "parsedLines": state["lines"],
        "matchedEvents": sum(bucket["count"] for bucket in state["patterns"].values()),
        "patterns": patterns,
        "authFailures": {
            "total": sum(row["fail"] for row in auth.values()),
            "byIp": auth_rows[:12],
        },
    }
    json.dump(report, sys.stdout, ensure_ascii=False, separators=(",", ":"))
    sys.stdout.write("\n")


def main():
    now_ts = time.time()
    paths = discover_files(now_ts)
    build_report(paths, now_ts)


if __name__ == "__main__":
    main()
