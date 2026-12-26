#!/usr/bin/env python3
"""Read recent SSH authentication records without modifying the node.

Produces aggregated JSON (never the raw log lines) for the control plane's
login anomaly checks. Prefers local auth.log rotations and falls back to
journalctl when rsyslog is not present.
"""
import glob
import gzip
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

WINDOW_DAYS = 7
MAX_AUTH_BYTES = 2_000_000
MAX_AUTH_LINES = 120_000
MAX_JOURNAL_LINES = 80_000
MAX_FAILED_IPS = 300
MAX_ACCEPTED_IPS = 100
MAX_USERS_PER_IP = 12

ISO_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[+-]\d{2}:?\d{2})?)")
SYSLOG_RE = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\b")
ACCEPTED_RE = re.compile(
    r"sshd(?:-session)?\[\d+\]: Accepted (\S+) for (\S+) from ([0-9A-Fa-f:.]+)(?: port \d+)?"
)
FAILED_RE = re.compile(
    r"sshd(?:-session)?\[\d+\]: Failed (\S+) for (?:invalid user )?(\S+) from ([0-9A-Fa-f:.]+)(?: port \d+)?"
)
INVALID_RE = re.compile(
    r"sshd(?:-session)?\[\d+\]: Invalid user (\S+) from ([0-9A-Fa-f:.]+)(?: port \d+)?"
)
MONTHS = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
          "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}


def parse_timestamp(line, now_ts):
    m = ISO_RE.match(line)
    if m:
        text = m.group(1)
        try:
            cleaned = text.replace("Z", "+00:00")
            if hasattr(datetime, "fromisoformat"):
                dt = datetime.fromisoformat(cleaned)
            else:
                # Python 3.6 (RHEL 8 Tier 2): parse ISO-8601 timestamps manually.
                zone = re.search(r"([+-]\d{2}:?\d{2})$", cleaned)
                base = cleaned[:zone.start()] if zone else cleaned
                base = base.replace("T", " ")
                try:
                    dt = datetime.strptime(base[:19], "%Y-%m-%d %H:%M:%S")
                except ValueError:
                    dt = datetime.strptime(base[:26], "%Y-%m-%d %H:%M:%S.%f")
                if zone:
                    offset = zone.group(1).replace(":", "")
                    sign = 1 if offset[0] == "+" else -1
                    delta = timedelta(hours=int(offset[1:3]), minutes=int(offset[3:5]))
                    dt = dt.replace(tzinfo=timezone(sign * delta))
            if dt.tzinfo is None:
                dt = dt.astimezone()
            return dt.timestamp()
        except ValueError:
            return None
    m = SYSLOG_RE.match(line)
    if m:
        month = MONTHS.get(m.group(1))
        if month is None:
            return None
        try:
            now_year = time.localtime(now_ts).tm_year
            dt = datetime(now_year, month, int(m.group(2)),
                          int(m.group(3)), int(m.group(4)), int(m.group(5)))
            ts = dt.timestamp()
            if ts > now_ts + 86400:
                ts = dt.replace(year=now_year - 1).timestamp()
            return ts
        except (ValueError, OverflowError):
            return None
    return None


def iso(ts):
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def iter_auth_lines(used):
    files = []
    for pattern in ("/var/log/auth.log*", "/var/log/secure*", "/var/log/messages*"):
        for path in sorted(glob.glob(pattern)):
            if not os.path.isfile(path):
                continue
            if path.endswith((".xz", ".bz2", ".zst")):
                continue
            files.append(path)
    lines = 0
    for path in files:
        used.append(path)
        try:
            if path.endswith(".gz"):
                with gzip.open(path, "rt", encoding="utf-8", errors="replace") as handle:
                    for line in handle:
                        lines += 1
                        if lines > MAX_AUTH_LINES:
                            return
                        yield line.rstrip("\n")
            else:
                size = os.path.getsize(path)
                with open(path, "rb") as handle:
                    if size > MAX_AUTH_BYTES:
                        handle.seek(size - MAX_AUTH_BYTES)
                        handle.readline()
                    for raw in handle:
                        lines += 1
                        if lines > MAX_AUTH_LINES:
                            return
                        yield raw.decode("utf-8", errors="replace").rstrip("\n")
        except OSError:
            continue


def journal_lines():
    for unit in ("ssh", "sshd"):
        try:
            proc = subprocess.run(
                ["journalctl", "-u", unit, "--since", f"{WINDOW_DAYS} days ago",
                 "--no-pager", "-o", "short-iso", "-n", str(MAX_JOURNAL_LINES)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, errors="replace", timeout=25,
                stdin=subprocess.DEVNULL,
            )
        except Exception:
            continue
        if proc.returncode == 0 and proc.stdout:
            return proc.stdout.splitlines()
    return []


def aggregate(lines, now_ts, cutoff):
    failed = {}
    accepted = {}
    invalid_users = defaultdict(set)
    parsed_lines = 0
    matched = 0

    def ensure_failed(ip, ts):
        row = failed.get(ip)
        if row is None:
            row = {"ip": ip, "count": 0, "users": Counter(), "invalidUsers": set(),
                   "first": ts, "last": ts}
            failed[ip] = row
        else:
            row["first"] = min(row["first"], ts)
            row["last"] = max(row["last"], ts)
        return row

    for line in lines:
        ts = parse_timestamp(line, now_ts)
        if ts is None:
            continue
        parsed_lines += 1
        if ts < cutoff or ts > now_ts + 300:
            continue
        match = ACCEPTED_RE.search(line)
        if match:
            matched += 1
            method, user, ip = match.group(1), match.group(2), match.group(3)
            row = accepted.get(ip)
            if row is None:
                row = {"ip": ip, "count": 0, "users": Counter(), "methods": Counter(),
                       "first": ts, "last": ts}
                accepted[ip] = row
            row["count"] += 1
            row["users"][user] += 1
            row["methods"][method] += 1
            row["first"] = min(row["first"], ts)
            row["last"] = max(row["last"], ts)
            continue
        match = FAILED_RE.search(line)
        if match:
            matched += 1
            method, user, ip = match.group(1), match.group(2), match.group(3)
            row = ensure_failed(ip, ts)
            row["count"] += 1
            row["users"][user] += 1
            if "invalid user" in line.lower():
                row["invalidUsers"].add(user)
                invalid_users[ip].add(user)
            continue
        match = INVALID_RE.search(line)
        if match:
            matched += 1
            user, ip = match.group(1), match.group(2)
            invalid_users[ip].add(user)
            # Invalid-user lines often precede a Failed line for the same
            # attempt; remember the username without double-counting failures.
            if ip in failed:
                failed[ip]["invalidUsers"].add(user)

    for ip, users in invalid_users.items():
        if ip not in failed and users:
            row = {"ip": ip, "count": 0, "users": Counter(), "invalidUsers": set(),
                   "first": None, "last": None}
            failed[ip] = row
        if ip in failed:
            failed[ip]["invalidUsers"].update(users)

    failed_rows = sorted(failed.values(), key=lambda r: (-r["count"], -len(r["invalidUsers"]), r["ip"]))
    accepted_rows = sorted(accepted.values(), key=lambda r: (-r["count"], r["ip"]))

    def top(counter):
        return [name for name, _ in counter.most_common(MAX_USERS_PER_IP)]

    def failed_view(row):
        return {
            "ip": row["ip"], "count": row["count"],
            "users": top(row["users"]),
            "invalidUsers": sorted(row["invalidUsers"])[:MAX_USERS_PER_IP],
            "firstAt": iso(row["first"]), "lastAt": iso(row["last"]),
        }

    def accepted_view(row):
        return {
            "ip": row["ip"], "count": row["count"],
            "users": top(row["users"]),
            "methods": [name for name, _ in row["methods"].most_common(6)],
            "firstAt": iso(row["first"]), "lastAt": iso(row["last"]),
        }

    return {
        "parsedLines": parsed_lines,
        "matchedEvents": matched,
        "totalFailed": sum(r["count"] for r in failed_rows),
        "totalAccepted": sum(r["count"] for r in accepted_rows),
        "failedByIp": [failed_view(r) for r in failed_rows[:MAX_FAILED_IPS]],
        "acceptedByIp": [accepted_view(r) for r in accepted_rows[:MAX_ACCEPTED_IPS]],
        "failedIpCount": len(failed_rows),
        "acceptedIpCount": len(accepted_rows),
    }


def main():
    now_ts = time.time()
    cutoff = now_ts - WINDOW_DAYS * 86400
    used_auth = []
    auth_lines = []
    for line in iter_auth_lines(used_auth):
        auth_lines.append(line)
    auth_activity = aggregate(auth_lines, now_ts, cutoff)
    source = "auth.log" if used_auth else "none"
    sources = [os.path.basename(p) for p in used_auth]
    activity = auth_activity
    if auth_activity["matchedEvents"] == 0:
        journal = journal_lines()
        if journal:
            journal_activity = aggregate(journal, now_ts, cutoff)
            if journal_activity["matchedEvents"] > 0:
                activity = journal_activity
                source = "journal"
                sources = ["journalctl -u ssh"]
    activity.update({
        "schemaVersion": 1,
        "generatedAt": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "windowDays": WINDOW_DAYS,
        "windowStart": iso(cutoff),
        "windowEnd": iso(now_ts),
        "source": source,
        "sources": sources,
    })
    json.dump(activity, sys.stdout, ensure_ascii=False, separators=(",", ":"))
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
