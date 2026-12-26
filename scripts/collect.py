#!/usr/bin/env python3
"""Read-only host inventory for DSH Smart Audit.

Only reads local metadata and runs short-lived read commands. It never changes
system state and prints a single JSON document on stdout.
"""
import glob
import hashlib
import io
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
import zipfile


def command(argv, timeout=6):
    try:
        proc = subprocess.run(
            argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, errors="replace",
            timeout=timeout, stdin=subprocess.DEVNULL,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except Exception as exc:  # missing command, timeout, permission
        return 127, "", str(exc)


def read_text(path, limit=1_000_000):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read(limit)
    except OSError:
        return ""


def parse_os_release():
    data = {}
    for path in ("/etc/os-release", "/usr/lib/os-release"):
        text = read_text(path, 100_000)
        if not text:
            continue
        for line in text.splitlines():
            if "=" not in line or line.lstrip().startswith("#"):
                continue
            key, value = line.split("=", 1)
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            data[key.strip()] = value
        break
    return {
        "id": data.get("ID", "unknown").lower(),
        "like": data.get("ID_LIKE", ""),
        "versionId": data.get("VERSION_ID", ""),
        "codename": data.get("VERSION_CODENAME", data.get("UBUNTU_CODENAME", "")),
        "prettyName": data.get("PRETTY_NAME", "Unknown Linux"),
        "name": data.get("NAME", ""),
    }


def cpu_info():
    model = ""
    text = read_text("/proc/cpuinfo", 2_000_000)
    for line in text.splitlines():
        if line.lower().startswith(("model name", "hardware", "processor")) and ":" in line:
            key, value = line.split(":", 1)
            if key.strip().lower() in ("model name", "hardware"):
                model = value.strip()
                break
    try:
        count = os.cpu_count() or 0
    except Exception:
        count = 0
    return {"count": count, "model": model}


def memory_info():
    values = {}
    for line in read_text("/proc/meminfo", 200_000).splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        parts = value.strip().split()
        if parts and parts[0].isdigit():
            values[key] = int(parts[0])
    kb = 1024.0
    return {
        "totalMb": round(values.get("MemTotal", 0) / kb),
        "availableMb": round(values.get("MemAvailable", values.get("MemFree", 0)) / kb),
        "swapTotalMb": round(values.get("SwapTotal", 0) / kb),
        "swapFreeMb": round(values.get("SwapFree", 0) / kb),
    }


def disk_info():
    out = []
    seen = set()
    for mount in ("/", "/var", "/opt"):
        if mount != "/" and not os.path.isdir(mount):
            continue
        try:
            usage = shutil.disk_usage(mount)
            device = None
            for line in read_text("/proc/mounts", 300_000).splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[1] == mount:
                    device = parts[0]
                    break
            if mount != "/" and device in seen:
                continue
            seen.add(device)
            total = usage.total / (1024 ** 3)
            free = usage.free / (1024 ** 3)
            out.append({
                "mount": mount,
                "totalGb": round(total, 1),
                "availableGb": round(free, 1),
                "usePercent": int(round(usage.used * 100 / usage.total)) if usage.total else 0,
            })
        except Exception:
            continue
    return out[:4]


APK_PKG_RE = re.compile(r"^(.+)-(\d[0-9A-Za-z.+_~-]*-r\d+)$")


def parse_apk_pkg(token):
    match = APK_PKG_RE.match(str(token or "").strip())
    if not match:
        return None, None
    return match.group(1), match.group(2)


def parse_apk_version(out):
    """Parse `apk version -l '<'` output (format varies across apk releases)."""
    found = {}
    for raw in str(out or "").splitlines():
        line = raw.strip()
        if not line or line.startswith(("Installed:", "Available:", "WARNING:")):
            continue
        if "<" in line:
            left, right = line.split("<", 1)
        else:
            parts = line.split()
            if len(parts) < 2:
                continue
            left, right = parts[0], parts[-1]
        name, installed = parse_apk_pkg(left.strip())
        if not name:
            continue
        candidate = right.strip().split()[0] if right.strip() else ""
        cand_name, cand_ver = parse_apk_pkg(candidate)
        if cand_ver and name and (cand_name == name or candidate.startswith(name + "-")):
            candidate = cand_ver
        if not candidate or not re.match(r"^[0-9A-Za-z][0-9A-Za-z.+_~-]*-r\d+$", candidate):
            continue
        found[name] = {"name": name, "candidateVersion": candidate, "security": False, "arch": ""}
        if len(found) >= 1200:
            break
    return [found[key] for key in sorted(found)]


def package_info():
    """Installed packages from dpkg (Debian/Ubuntu) or rpm (RHEL family)."""
    dpkg = shutil.which("dpkg-query")
    if dpkg:
        fmt = "${Package}\\t${Version}\\t${Architecture}\\t${source:Package}\\t${source:Version}\\t${Status}\\n"
        code, out, _ = command([dpkg, "-W", "-f=" + fmt], timeout=12)
        if code not in (0, 1):
            return [], [{"manager": "dpkg", "error": "dpkg-query failed"}]
        packages = []
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) != 6 or "install ok installed" not in parts[5]:
                continue
            name, version, arch, source, source_version, _ = parts
            packages.append({
                "name": name,
                "version": version,
                "arch": arch,
                "source": source or name,
                "sourceVersion": source_version or version,
            })
        packages.sort(key=lambda p: p["name"])
        return packages, []
    rpm = shutil.which("rpm")
    if rpm:
        fmt = "%{NAME}\\t%{EPOCHNUM}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t%{SOURCERPM}\\n"
        code, out, err = command([rpm, "-qa", "--qf", fmt], timeout=18)
        if code != 0:
            return [], [{"manager": "rpm", "error": (err or "rpm -qa failed")[:200]}]
        packages = []
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) != 6:
                continue
            name, epoch_s, version, release, arch, sourcerpm = parts
            if not name or name == "gpg-pubkey":
                continue
            try:
                epoch = int(epoch_s)
            except Exception:
                epoch = 0
            evr = f"{epoch}:{version}-{release}" if epoch > 0 else f"{version}-{release}"
            src_name = name
            if sourcerpm and sourcerpm != "(none)":
                suffix = f"-{version}-{release}.src.rpm"
                if sourcerpm.endswith(suffix) and len(sourcerpm) > len(suffix):
                    src_name = sourcerpm[:-len(suffix)]
                elif sourcerpm.endswith(".src.rpm"):
                    src_name = sourcerpm[:-8]
                else:
                    src_name = sourcerpm
            packages.append({
                "name": name,
                "version": evr,
                "epoch": epoch,
                "versionOnly": version,
                "release": release,
                "arch": arch,
                "source": src_name,
                "sourceVersion": evr,
            })
        packages.sort(key=lambda p: p["name"])
        return packages, []
    apk = shutil.which("apk")
    if apk:
        code, out, err = command([apk, "info", "-v"], timeout=18)
        if code != 0:
            return [], [{"manager": "apk", "error": (err or "apk info failed")[:200]}]
        packages = []
        for line in out.splitlines():
            token = line.strip().split()[0] if line.strip() else ""
            name, version = parse_apk_pkg(token)
            if not name or not version:
                continue
            packages.append({
                "name": name, "version": version, "arch": "",
                "source": name, "sourceVersion": version,
            })
        packages.sort(key=lambda p: p["name"])
        return packages, []
    return [], [{"manager": "unknown", "error": "no dpkg, rpm or apk available"}]


def listening_ports():
    if not shutil.which("ss"):
        return []
    code, out, _ = command(["ss", "-lntupH"], timeout=8)
    if code != 0:
        code, out, _ = command(["ss", "-lntuH"], timeout=8)
    if code != 0:
        return []
    rows = []
    seen = set()
    for line in out.splitlines():
        parts = line.split(None, 6)
        if len(parts) < 6:
            continue
        protocol, _state, _recv, _send, local, _peer = parts[:6]
        extra = parts[6] if len(parts) > 6 else ""
        if ":" not in local:
            continue
        address, port_text = local.rsplit(":", 1)
        if not port_text.isdigit():
            continue
        port = int(port_text)
        if port < 1 or port > 65535:
            continue
        proc = ""
        match = re.search(r'"([^"]+)"', extra)
        if match:
            proc = match.group(1)
        key = (protocol, address, port, proc)
        if key in seen:
            continue
        seen.add(key)
        rows.append({
            "protocol": protocol,
            "address": address,
            "port": port,
            "process": proc,
        })
        if len(rows) >= 240:
            break
    rows.sort(key=lambda r: (r["port"], r["protocol"], r["address"]))
    return rows


def service_list(args, limit=160):
    if not shutil.which("systemctl"):
        # OpenRC (Alpine) fallback: return services that are currently started.
        if shutil.which("rc-status") and "--state=running" in args:
            code, out, _ = command(["rc-status", "-a"], timeout=8)
            if code != 0:
                return []
            names = []
            for line in out.splitlines():
                match = re.match(r"^\s*(\S+)\s+\[\s*(started)\s*\]", line)
                if match:
                    names.append(match.group(1) + ".service")
            return sorted(set(names))[:limit]
        return []
    code, out, _ = command(["systemctl", *args], timeout=8)
    if code != 0:
        return []
    names = []
    for line in out.splitlines():
        token = line.strip().split(None, 1)
        if token and token[0].endswith(".service"):
            names.append(token[0])
    return sorted(set(names))[:limit]


def sshd_effective():
    binary = shutil.which("sshd") or "/usr/sbin/sshd"
    if not os.path.exists(binary):
        return {"effective": {}, "error": "未找到 sshd"}
    code, out, err = command([binary, "-T"], timeout=8)
    if code != 0:
        return {"effective": {}, "error": (err or out).strip()[:220] or "sshd -T 不可用"}
    wanted = {
        "permitrootlogin", "passwordauthentication", "pubkeyauthentication",
        "permitemptypasswords", "maxauthtries", "kbdinteractiveauthentication",
        "allowtcpforwarding", "x11forwarding", "allowagentforwarding",
        "permituserenvironment", "usepam", "logingracetime", "clientaliveinterval",
    }
    effective = {}
    for line in out.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() in wanted:
            effective[parts[0].lower()] = parts[1]
    return {"effective": effective, "error": None}


def accounts_summary():
    uid0 = 0
    privileged = 0
    empty_password = []
    nonroot_uid0 = []
    for line in read_text("/etc/passwd", 300_000).splitlines():
        fields = line.split(":")
        if len(fields) < 7:
            continue
        name, password_field, uid_text, gid_text = fields[0], fields[1], fields[2], fields[3]
        if password_field == "" and name:
            empty_password.append(name)
        if uid_text.isdigit():
            uid = int(uid_text)
            if uid == 0:
                uid0 += 1
                if name != "root":
                    nonroot_uid0.append(name)
            if uid == 0 or (gid_text.isdigit() and int(gid_text) == 0):
                privileged += 1
    sudoers = 0
    for path in ("/etc/group",):
        for line in read_text(path, 300_000).splitlines():
            fields = line.split(":")
            if len(fields) >= 4 and fields[0] in ("sudo", "admin", "wheel"):
                sudoers += len([x for x in fields[3].split(",") if x])
    keys = 0
    candidates = ["/root/.ssh/authorized_keys"]
    candidates += glob.glob("/home/*/.ssh/authorized_keys")
    for path in candidates:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    if line.strip() and not line.lstrip().startswith("#"):
                        keys += 1
        except OSError:
            pass
    return {
        "uidZeroAccounts": uid0,
        "privilegedAccounts": privileged,
        "sudoGroupMembers": sudoers,
        "authorizedKeys": keys,
        "emptyPasswordAccounts": empty_password[:20],
        "uidZeroNonRootAccounts": nonroot_uid0[:20],
    }


def service_state(name):
    if not shutil.which("systemctl"):
        return "unknown"
    code, out, _ = command(["systemctl", "is-active", name], timeout=3)
    text = out.strip()
    if text in ("active", "inactive", "failed", "activating"):
        return text
    return "not-installed" if code == 4 else "unknown"


def firewall_status():
    ufw = "not-installed"
    if shutil.which("ufw"):
        code, out, _ = command(["ufw", "status"], timeout=5)
        if code == 0:
            low = out.lower()
            ufw = "active" if "status: active" in low else "inactive"
        else:
            ufw = "unknown"
    return {
        "ufw": ufw,
        "firewalld": service_state("firewalld"),
        "fail2ban": service_state("fail2ban"),
    }


def package_version(name):
    dpkg = shutil.which("dpkg-query")
    if dpkg:
        code, out, _ = command([dpkg, "-W", "-f=${Status}|${Version}", name], timeout=4)
        if code != 0 or "install ok installed" not in out:
            return None
        return out.split("|", 1)[1].strip() if "|" in out else None
    rpm = shutil.which("rpm")
    if rpm:
        code, out, _ = command([rpm, "-q", "--qf", "%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n", name], timeout=4)
        if code != 0 or not out.strip():
            return None
        value = out.splitlines()[0].strip()
        if value.startswith("0:"):
            value = value[2:]
        return value
    apk = shutil.which("apk")
    if apk:
        code, out, _ = command([apk, "info", "-v", name], timeout=4)
        if code == 0:
            for line in out.splitlines():
                token = line.strip().split()[0] if line.strip() else ""
                pkg_name, version = parse_apk_pkg(token)
                if pkg_name == name and version:
                    return version
        return None
    return None


def tools_info():
    return {
        "python3": {"installed": bool(shutil.which("python3") or sys.version_info >= (3, 6)), "version": platform.python_version()},
        "lynis": {"installed": bool(shutil.which("lynis")), "version": package_version("lynis")},
        "yara": {"installed": bool(shutil.which("yara")), "version": package_version("yara")},
        "rkhunter": {"installed": bool(shutil.which("rkhunter")), "version": package_version("rkhunter")},
        "debsecan": {"installed": bool(shutil.which("debsecan")), "version": package_version("debsecan")},
    }

SYSCTL_KEYS = (
    "kernel.randomize_va_space",
    "kernel.kptr_restrict",
    "kernel.dmesg_restrict",
    "net.ipv4.tcp_syncookies",
    "net.ipv4.conf.all.send_redirects",
    "fs.protected_hardlinks",
    "fs.protected_symlinks",
)


def security_sysctl():
    out = {}
    for key in SYSCTL_KEYS:
        path = "/proc/sys/" + key.replace(".", "/")
        try:
            with open(path, "r", encoding="ascii", errors="replace") as handle:
                value = handle.read(64).strip()
        except OSError:
            value = None
        if value is not None:
            out[key] = value
    return out


RPM_ARCHES = ("x86_64", "noarch", "aarch64", "i386", "i486", "i586", "i686", "ppc64le", "ppc64", "s390x", "armv7hl", "armhfp", "riscv64", "loongarch64")


def parse_dnf_check_update(out):
    found = {}
    skip_section = False
    for raw in out.splitlines():
        line = raw.strip()
        if not line:
            skip_section = False
            continue
        if line.startswith("Obsoleting"):
            skip_section = True
            continue
        if skip_section:
            continue
        if line.startswith(("Security:", "Transaction", "Last ")):
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        nevra, version, repo = parts[0], parts[1], parts[2]
        name = nevra
        arch = ""
        for candidate in RPM_ARCHES:
            if nevra.endswith("." + candidate):
                name = nevra[:-(len(candidate) + 1)]
                arch = candidate
                break
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9+._-]*$", name) or not re.match(r"^[0-9A-Za-z][0-9A-Za-z.:~_+^-]*$", version):
            continue
        found[name] = {
            "name": name,
            "candidateVersion": version,
            "security": "security" in repo.lower(),
            "arch": arch,
            "repo": repo,
        }
        if len(found) >= 1200:
            break
    return [found[name] for name in sorted(found)]


def upgradable_packages():
    apt = shutil.which("apt")
    if apt:
        code, out, _ = command([apt, "list", "--upgradable"], timeout=12)
        if code != 0:
            return []
        found = {}
        for line in out.splitlines():
            if "/" not in line:
                continue
            parts = line.strip().split()
            if len(parts) < 3:
                continue
            token = parts[0]
            if "/" not in token:
                continue
            name, suites = token.split("/", 1)
            version = parts[1]
            if name and re.match(r"^[a-z0-9][a-z0-9+.-]*$", name) and re.match(r"^[0-9A-Za-z][0-9A-Za-z.+:~_-]*$", version):
                found[name] = {
                    "name": name,
                    "candidateVersion": version,
                    "security": "security" in suites.lower(),
                    "arch": parts[2] if len(parts) > 2 else "",
                }
            if len(found) >= 1200:
                break
        return [found[name] for name in sorted(found)]
    dnf = shutil.which("dnf")
    if dnf:
        code, out, _ = command([dnf, "-q", "check-update", "--setopt=install_weak_deps=False"], timeout=28)
        if code not in (0, 100):
            return []
        return parse_dnf_check_update(out)
    apk = shutil.which("apk")
    if apk:
        code, out, _ = command([apk, "version", "-l", "<"], timeout=20)
        if code != 0:
            return []
        return parse_apk_version(out)
    return []


def first_version(text, pattern):
    match = re.search(pattern, text or "")
    return match.group(1) if match else None


# ---- Java archive inventory (Maven coordinates for OSV) -------------------
JAVA_JAR_NAME_RE = re.compile(
    r"^([A-Za-z][A-Za-z0-9_.+-]{0,90}?)-(\d[0-9A-Za-z.+_-]{0,56}?)(?:-(?:sources|javadoc|tests|test-sources))?\.(?:jar|war)$"
)
KNOWN_JAVA_ARTIFACTS = {
    # Logging / Spring
    "log4j-core": "org.apache.logging.log4j", "log4j-api": "org.apache.logging.log4j",
    "log4j-1.2-api": "org.apache.logging.log4j", "log4j": "log4j",
    "spring-core": "org.springframework", "spring-beans": "org.springframework",
    "spring-context": "org.springframework", "spring-web": "org.springframework",
    "spring-webmvc": "org.springframework", "spring-expression": "org.springframework",
    "spring-aop": "org.springframework", "spring-jdbc": "org.springframework",
    "spring-tx": "org.springframework", "spring-messaging": "org.springframework",
    "spring-websocket": "org.springframework", "spring-oxm": "org.springframework",
    "spring-security-core": "org.springframework.security", "spring-security-web": "org.springframework.security",
    "spring-security-config": "org.springframework.security", "spring-security-oauth2-core": "org.springframework.security",
    "spring-boot": "org.springframework.boot", "spring-boot-autoconfigure": "org.springframework.boot",
    "spring-cloud-function-core": "org.springframework.cloud",
    "spring-cloud-function-context": "org.springframework.cloud",
    "spring-cloud-gateway-server": "org.springframework.cloud",
    "spring-cloud-gateway-mvc": "org.springframework.cloud",
    # Struts / OGNL / Fastjson / Shiro
    "struts2-core": "org.apache.struts", "struts2-spring-plugin": "org.apache.struts",
    "ognl": "ognl", "fastjson": "com.alibaba", "fastjson2": "com.alibaba.fastjson2",
    "shiro-core": "org.apache.shiro", "shiro-web": "org.apache.shiro",
    "shiro-spring": "org.apache.shiro", "shiro-spring-boot-web-starter": "org.apache.shiro",
    # Tomcat
    "tomcat-catalina": "org.apache.tomcat", "tomcat-coyote": "org.apache.tomcat",
    "tomcat-util": "org.apache.tomcat", "tomcat-util-scan": "org.apache.tomcat",
    "tomcat-jasper": "org.apache.tomcat", "tomcat-jasper-el": "org.apache.tomcat",
    "tomcat-el-api": "org.apache.tomcat", "tomcat-servlet-api": "org.apache.tomcat",
    "tomcat-api": "org.apache.tomcat", "tomcat-jdbc": "org.apache.tomcat",
    "tomcat-juli": "org.apache.tomcat", "tomcat-embed-core": "org.apache.tomcat.embed",
    "tomcat-embed-el": "org.apache.tomcat.embed", "tomcat-embed-jasper": "org.apache.tomcat.embed",
    "tomcat-embed-websocket": "org.apache.tomcat.embed",
    # Serialization / parsers / common gadgets
    "jackson-databind": "com.fasterxml.jackson.core", "jackson-core": "com.fasterxml.jackson.core",
    "jackson-annotations": "com.fasterxml.jackson.core", "xstream": "com.thoughtworks.xstream",
    "snakeyaml": "org.yaml", "groovy-all": "org.codehaus.groovy", "groovy": "org.codehaus.groovy",
    "commons-beanutils": "commons-beanutils", "commons-collections": "commons-collections",
    "commons-collections4": "org.apache.commons", "commons-io": "commons-io",
    "commons-fileupload": "commons-fileupload", "commons-text": "org.apache.commons",
    "commons-lang3": "org.apache.commons", "commons-codec": "commons-codec",
    "commons-compress": "org.apache.commons", "guava": "com.google.guava",
    "netty-all": "io.netty", "netty-handler": "io.netty", "netty-codec-http": "io.netty",
    "netty-transport": "io.netty", "httpclient": "org.apache.httpcomponents",
    "httpcore": "org.apache.httpcomponents", "httpclient5": "org.apache.httpcomponents.client5",
    "hessian": "com.caucho", "velocity-engine-core": "org.apache.velocity",
    "freemarker": "org.freemarker", "sofa-rpc-all": "com.alipay.sofa",
    "sofa-rpc": "com.alipay.sofa", "sofa-rpc-core": "com.alipay.sofa",
}
JAVA_TOKEN_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.+-]{0,120}$")
JAVA_VERSION_RE = re.compile(r"^[0-9][0-9A-Za-z.+_-]{0,63}$")
JAVA_SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "__pycache__", "cache", ".cache"}
JAVA_MAX_ARCHIVES = 500
JAVA_MAX_NESTED = 1000
JAVA_MAX_SECONDS = 20.0
JAVA_MAX_COMPONENTS = 300
JAVA_MAX_ENTRIES = 20_000
COMPONENT_MAX_SECONDS = 25.0
COMPONENT_MAX_DIRS = 4000


def _valid_java_coord(group, artifact, version):
    return bool(
        isinstance(group, str) and isinstance(artifact, str) and isinstance(version, str)
        and JAVA_TOKEN_RE.match(group) and JAVA_TOKEN_RE.match(artifact) and JAVA_VERSION_RE.match(version)
        and len(group) <= 160 and len(artifact) <= 120
        and not group.startswith("${") and not artifact.startswith("${")
    )


def parse_pom_properties(text):
    values = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key in ("groupId", "artifactId", "version"):
            values[key] = value.strip()
    return values


def java_coords_for_archive(zf, filename):
    coords = []
    try:
        names = zf.namelist()
    except Exception:
        return coords
    if len(names) > JAVA_MAX_ENTRIES:
        names = names[:JAVA_MAX_ENTRIES]
    for name in names:
        if not re.match(r"^META-INF/maven/[^/]+/[^/]+/pom\.properties$", name):
            continue
        try:
            info = zf.getinfo(name)
            if info.file_size > 16384:
                continue
            text = zf.read(name).decode("utf-8", errors="replace")
        except Exception:
            continue
        values = parse_pom_properties(text)
        group, artifact, version = values.get("groupId"), values.get("artifactId"), values.get("version")
        if _valid_java_coord(group, artifact, version):
            coords.append((group, artifact, version, "jar pom.properties"))
            if len(coords) >= 3:
                return coords
    if coords:
        return coords
    basename = os.path.basename(filename)
    # Longest known artifact prefix first: log4j-1.2-api-2.17.1.jar must not
    # be split at the first hyphen followed by a digit.
    for artifact in sorted(KNOWN_JAVA_ARTIFACTS, key=len, reverse=True):
        prefix = artifact + "-"
        if basename.startswith(prefix):
            version = basename[len(prefix):].rsplit(".", 1)[0]
            version = re.sub(r"-(?:sources|javadoc|tests|test-sources)$", "", version)
            group = KNOWN_JAVA_ARTIFACTS[artifact]
            if JAVA_VERSION_RE.match(version) and _valid_java_coord(group, artifact, version):
                coords.append((group, artifact, version, "jar filename"))
                return coords
    match = JAVA_JAR_NAME_RE.match(basename)
    if match:
        artifact, version = match.group(1), match.group(2)
        group = KNOWN_JAVA_ARTIFACTS.get(artifact)
        if group and _valid_java_coord(group, artifact, version):
            coords.append((group, artifact, version, "jar filename"))
    return coords


def collect_java_components(add, remaining, roots=None, prev_hash=None):
    """Discover Java archives, fingerprint them, and skip ZIP scanning when unchanged.

    The fingerprint covers candidate archive absolute path, size and mtime. The
    host stores the previous fingerprint and previous Maven components; when the
    fingerprints match no archive is opened (large saving on Java-heavy hosts).
    """
    started = time.monotonic()
    if roots is None:
        roots = ["/opt", "/srv", "/var/www"]
        for pattern in ("/usr/local/tomcat*", "/var/lib/tomcat*", "/usr/share/tomcat*/webapps"):
            roots.extend(glob.glob(pattern))
    deduped = []
    for root in roots:
        if not os.path.isdir(root):
            continue
        root = root.rstrip("/")
        if any(root == existing or root.startswith(existing + "/") for existing in deduped):
            continue
        deduped.append(root)

    # Pass 1: cheap path/size/mtime candidates with the same bounds as before.
    candidates = []
    seen_archives = set()
    dirs = 0
    truncated = False
    for root in deduped:
        if truncated or len(candidates) >= JAVA_MAX_ARCHIVES or time.monotonic() - started > JAVA_MAX_SECONDS:
            truncated = True
            break
        root_depth = root.count("/")
        for dirpath, subdirs, files in os.walk(root, followlinks=False):
            if len(candidates) >= JAVA_MAX_ARCHIVES or dirs >= 3000 or time.monotonic() - started > JAVA_MAX_SECONDS:
                truncated = True
                break
            dirs += 1
            depth = dirpath.rstrip("/").count("/") - root_depth
            subdirs[:] = sorted(d for d in subdirs if d not in JAVA_SKIP_DIRS and not d.startswith("."))[:30]
            if depth >= 5:
                subdirs[:] = []
            for filename in sorted(files):
                lower = filename.lower()
                if not (lower.endswith(".jar") or lower.endswith(".war")):
                    continue
                if lower.endswith(("-sources.jar", "-javadoc.jar", "-tests.jar")):
                    continue
                if len(candidates) >= JAVA_MAX_ARCHIVES or time.monotonic() - started > JAVA_MAX_SECONDS:
                    truncated = True
                    break
                path = os.path.join(dirpath, filename)
                try:
                    real = os.path.realpath(path)
                    st = os.stat(real)
                except OSError:
                    continue
                if real in seen_archives or st.st_size <= 0 or st.st_size > 250_000_000:
                    continue
                seen_archives.add(real)
                candidates.append((real, path, filename, st.st_size, st.st_mtime_ns, lower.endswith(".war")))
            if truncated:
                break
        if truncated:
            break

    fingerprint = hashlib.sha256()
    for real, _path, _name, size, mtime_ns, _is_war in candidates:
        fingerprint.update(f"{real}|{size}|{mtime_ns}\n".encode("utf-8", "replace"))
    digest = None if truncated else fingerprint.hexdigest()
    if digest and prev_hash and digest == prev_hash:
        return {"hash": digest, "skipped": True, "candidates": len(candidates)}
    if remaining <= 0 or not candidates:
        return {"hash": None, "skipped": False, "candidates": len(candidates), "scanned": 0}

    found_keys = set()
    stats = {"archives": 0, "nested": 0, "nestedBytes": 0}
    budget = {"remaining": remaining}

    def add_coord(group, artifact, version, path, source, kind):
        if budget["remaining"] <= 0:
            return
        key = f"Maven|{group}:{artifact}|{version}|{kind}"
        if key in found_keys:
            return
        add({
            "name": f"{group}:{artifact}", "version": version, "kind": kind,
            "ecosystem": "Maven", "source": source, "path": path[:320],
        })
        found_keys.add(key)
        budget["remaining"] = max(0, budget["remaining"] - 1)

    def inspect_nested(data, entry_name, outer_path, outer_kind):
        if stats["nested"] >= JAVA_MAX_NESTED or stats["nestedBytes"] + len(data) > 80_000_000:
            return
        stats["nested"] += 1
        stats["nestedBytes"] += len(data)
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as nz:
                for group, artifact, version, source in java_coords_for_archive(nz, entry_name):
                    add_coord(group, artifact, version, f"{outer_path}!{entry_name}", source, "java-library")
        except Exception:
            return

    # Pass 2: open archives and read Maven metadata / nested libraries.
    scan_complete = True
    for real, path, filename, _size, _mtime_ns, is_war in candidates:
        if stats["archives"] >= JAVA_MAX_ARCHIVES or budget["remaining"] <= 0 or time.monotonic() - started > JAVA_MAX_SECONDS:
            scan_complete = False
            break
        stats["archives"] += 1
        try:
            with zipfile.ZipFile(real) as zf:
                for group, artifact, version, source in java_coords_for_archive(zf, filename):
                    add_coord(group, artifact, version, path, source, "java-war" if is_war else "java-jar")
                prefixes = ("WEB-INF/lib/",) if is_war else ("BOOT-INF/lib/", "BOOT-INF/lib-provided/")
                try:
                    names = zf.namelist()
                except Exception:
                    names = []
                if len(names) > JAVA_MAX_ENTRIES:
                    names = names[:JAVA_MAX_ENTRIES]
                for entry in names:
                    if not entry.startswith(prefixes) or not entry.endswith(".jar"):
                        continue
                    if (stats["nested"] >= JAVA_MAX_NESTED or budget["remaining"] <= 0
                            or time.monotonic() - started > JAVA_MAX_SECONDS):
                        scan_complete = False
                        break
                    try:
                        info = zf.getinfo(entry)
                        if info.file_size <= 0 or info.file_size > 12_000_000:
                            continue
                        if stats["nestedBytes"] + info.file_size > 80_000_000:
                            break
                        data = zf.read(entry)
                    except Exception:
                        continue
                    inspect_nested(data, entry, path, "war" if is_war else "archive")
        except Exception:
            continue
    return {
        "hash": digest if scan_complete else None,
        "skipped": False,
        "candidates": len(candidates),
        "scanned": stats["archives"],
        "complete": scan_complete,
    }

def collect_components(prev_java_hash=None):
    found = {}
    found_keys = set()
    comp_started = time.monotonic()
    comp_dirs = 0
    manifests_seen = 0
    max_manifest_files = 300
    max_lock_components = 2500

    def add(component):
        key = "|".join(str(component.get(k, "")) for k in ("ecosystem", "name", "version", "kind"))
        if not component.get("name") or not component.get("version") or key in found:
            return
        found[key] = component

    def safe_json(path, max_bytes=400_000):
        try:
            if os.path.getsize(path) > max_bytes:
                return None
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                return json.load(handle)
        except Exception:
            return None

    skip_dirs = {"node_modules", ".git", ".venv", "venv", "__pycache__", "dist", "build", "cache", ".cache"}
    simple_manifests = ("package.json", "package-lock.json", "requirements.txt", "composer.lock", "go.mod", "Gemfile.lock")

    def add_manifest_component(name, version, kind, ecosystem, source, path):
        if not isinstance(name, str) or not isinstance(version, str):
            return
        if not name or len(name) > 180 or not version or len(version) > 80:
            return
        if not re.match(r"^[0-9A-Za-z][0-9A-Za-z.+_~-]*$", version):
            return
        if len(found) >= max_lock_components:
            return
        add({"name": name, "version": version, "kind": kind, "ecosystem": ecosystem, "source": source, "path": path})

    def parse_go_mod(path):
        in_require = False
        for raw in read_text(path, 400_000).splitlines():
            if len(found) >= max_lock_components:
                return
            line = raw.split("//", 1)[0].strip()
            if not line:
                continue
            if line.startswith("require ("):
                in_require = True
                continue
            if in_require and line == ")":
                in_require = False
                continue
            module = version = None
            if in_require:
                parts = line.split()
                if len(parts) >= 2:
                    module, version = parts[0], parts[1]
            elif line.startswith("require "):
                parts = line[len("require "):].strip().split()
                if len(parts) >= 2:
                    module, version = parts[0], parts[1]
            if module and version and re.match(r"^[A-Za-z0-9_~./-]+$", module) and "/" in module:
                add_manifest_component(module, version, "go-module", "Go", "go.mod", path)

    def parse_gemfile_lock(path):
        in_gem = False
        for raw in read_text(path, 500_000).splitlines():
            if len(found) >= max_lock_components:
                return
            stripped = raw.strip()
            if stripped == "GEM":
                in_gem = True
                continue
            if not raw.startswith(" ") and stripped:
                in_gem = False
            if not in_gem:
                continue
            match = re.match(r"^    ([A-Za-z0-9_.-]+) \(([^)]+)\)$", raw)
            if match:
                version = match.group(2).split("-", 1)[0] if not re.match(r"^[0-9]+(\.[0-9]+)+$", match.group(2)) else match.group(2)
                add_manifest_component(match.group(1), version, "ruby-gem", "RubyGems", "Gemfile.lock", path)

    def parse_dotnet_deps(path, filename):
        data = safe_json(path, 3_000_000)
        if not isinstance(data, dict):
            return
        libraries = data.get("libraries")
        if not isinstance(libraries, dict):
            return
        for key in sorted(libraries.keys()):
            if len(found) >= max_lock_components:
                return
            if not isinstance(key, str) or "/" not in key:
                continue
            name, version = key.rsplit("/", 1)
            if name and version:
                add_manifest_component(name, version, "dotnet-package", "NuGet", filename, path)

    component_roots = [x for x in (os.environ.get("SMART_AUDIT_COMPONENT_ROOTS")
                                   or os.environ.get("SERVER_CTRL_COMPONENT_ROOTS")
                                   or "/opt:/srv:/var/www").split(":") if x]
    for root in component_roots:
        if not os.path.isdir(root):
            continue
        root_depth = root.rstrip("/").count("/")
        for dirpath, dirs, files in os.walk(root):
            comp_dirs += 1
            if comp_dirs >= COMPONENT_MAX_DIRS or time.monotonic() - comp_started > COMPONENT_MAX_SECONDS:
                break
            depth = dirpath.rstrip("/").count("/") - root_depth
            dirs[:] = sorted(d for d in dirs if d not in skip_dirs and not d.startswith("."))[:60]
            if depth >= 5:
                dirs[:] = []
                continue
            for filename in files:
                if manifests_seen >= max_manifest_files or time.monotonic() - comp_started > COMPONENT_MAX_SECONDS:
                    break
                if filename not in simple_manifests and not filename.endswith(".deps.json"):
                    continue
                manifests_seen += 1
                path = os.path.join(dirpath, filename)
                try:
                    if filename == "package.json":
                        data = safe_json(path)
                        if not isinstance(data, dict):
                            continue
                        name, version = data.get("name"), data.get("version")
                        if isinstance(name, str) and isinstance(version, str) and re.match(r"^[0-9A-Za-z][0-9A-Za-z.+_~-]*$", version) and " " not in version:
                            add({"name": name, "version": version, "kind": "npm-package", "ecosystem": "npm", "source": "package.json", "path": path})
                    elif filename == "package-lock.json":
                        data = safe_json(path, 1_500_000)
                        if not isinstance(data, dict):
                            continue
                        locked = data.get("packages")
                        if isinstance(locked, dict):
                            count = 0
                            for key, value in locked.items():
                                if count >= max_lock_components or len(found) >= max_lock_components:
                                    break
                                if not key or not isinstance(value, dict) or value.get("link") is True:
                                    continue
                                version = value.get("version")
                                if not isinstance(version, str) or not re.match(r"^[0-9A-Za-z][0-9A-Za-z.+_~-]*$", version):
                                    continue
                                marker = "node_modules/"
                                name = key.rsplit(marker, 1)[1] if marker in key else key
                                if not name or len(name) > 160:
                                    continue
                                add({"name": name, "version": version, "kind": "npm-package", "ecosystem": "npm", "source": "package-lock.json", "path": path})
                                count += 1
                    elif filename == "requirements.txt":
                        if os.path.getsize(path) > 400_000:
                            continue
                        for line in read_text(path, 400_000).splitlines():
                            line = line.split("#", 1)[0].strip()
                            match = re.match(r"^([A-Za-z0-9][A-Za-z0-9_.-]{0,120})==([^\s;]+)$", line)
                            if match:
                                add({"name": match.group(1), "version": match.group(2), "kind": "python-package", "ecosystem": "PyPI", "source": "requirements.txt", "path": path})
                    elif filename == "composer.lock":
                        data = safe_json(path, 2_500_000)
                        if not isinstance(data, dict):
                            continue
                        for section in ("packages", "packages-dev"):
                            entries = data.get(section)
                            if not isinstance(entries, list):
                                continue
                            for pkg in entries:
                                if len(found) >= max_lock_components:
                                    break
                                if not isinstance(pkg, dict):
                                    continue
                                name = pkg.get("name")
                                version = pkg.get("version")
                                if not isinstance(name, str) or "/" not in name or len(name) > 160 or not isinstance(version, str):
                                    continue
                                if version.startswith("v") and len(version) > 1 and version[1].isdigit():
                                    version = version[1:]
                                add_manifest_component(name, version, "php-package", "Packagist", "composer.lock", path)
                    elif filename == "go.mod":
                        parse_go_mod(path)
                    elif filename == "Gemfile.lock":
                        parse_gemfile_lock(path)
                    elif filename.endswith(".deps.json"):
                        parse_dotnet_deps(path, filename)
                except Exception:
                    continue
        if manifests_seen >= max_manifest_files:
            break

    xui = "/usr/local/x-ui/x-ui"
    if os.path.isfile(xui) and os.access(xui, os.X_OK):
        code, out, err = command([xui, "-v"], timeout=5)
        version = first_version(out + "\n" + err, r"\b(\d+\.\d+\.\d+)\b")
        if version:
            add({"name": "x-ui", "version": version, "kind": "application", "ecosystem": None, "source": "installed binary", "path": xui})

    for binary in sorted(glob.glob("/usr/local/x-ui/bin/xray*")):
        if os.path.isdir(binary) or not os.access(binary, os.X_OK):
            continue
        code, out, err = command([binary, "version"], timeout=5)
        version = first_version(out + "\n" + err, r"Xray\s+([0-9][0-9A-Za-z.+_-]*)")
        if version:
            add({"name": "Xray", "version": version, "kind": "application", "ecosystem": None, "source": "installed binary", "path": binary})
            break

    relay = "/opt/dsh-relay/dsh-relay"
    if os.path.isfile(relay) and os.access(relay, os.X_OK):
        code, out, err = command([relay, "--version"], timeout=5)
        version = first_version(out + "\n" + err, r"dsh-relay\s+([0-9][0-9A-Za-z.+_-]*)")
        if version:
            add({"name": "dsh-relay", "version": version, "kind": "application", "ecosystem": None, "source": "installed binary", "path": relay})

    for label, names in (("Google Chrome", ("google-chrome", "google-chrome-stable")), ("Chromium", ("chromium", "chromium-browser"))):
        for name in names:
            binary = shutil.which(name)
            if not binary:
                continue
            code, out, err = command([binary, "--version"], timeout=5)
            version = first_version(out + "\n" + err, r"\b(\d+\.\d+\.\d+\.\d+)\b")
            if version:
                add({"name": label, "version": version, "kind": "application", "ecosystem": None, "source": "installed binary", "path": binary})
                break

    java_inventory = collect_java_components(add, JAVA_MAX_COMPONENTS, prev_hash=prev_java_hash)
    return sorted(found.values(), key=lambda x: (str(x.get("ecosystem") or "zz"), x["name"], x["version"])), java_inventory


# ---- Web / Java runtime inventory -----------------------------------------
def package_owner(path):
    try:
        real = os.path.realpath(path)
    except OSError:
        return None
    code, out, _ = command(["dpkg-query", "-S", real], timeout=4)
    if code == 0 and ":" in out:
        package = out.split(":", 1)[0].split(",")[0].strip()
        code2, out2, _ = command(["dpkg-query", "-W", "-f=${Status}|${Version}", package], timeout=4)
        if code2 == 0 and out2.startswith("install ok installed|"):
            return {"kind": "dpkg", "package": package, "version": out2.split("|", 1)[1].strip()}
    code, out, _ = command(["rpm", "-qf", "--qf", "%{NAME}|%{VERSION}-%{RELEASE}", real], timeout=4)
    if code == 0 and "|" in out:
        package, version = out.split("|", 1)
        return {"kind": "rpm", "package": package.strip(), "version": version.strip()}
    apk = shutil.which("apk")
    if apk:
        code, out, _ = command([apk, "info", "--who-owns", real], timeout=4)
        if code == 0 and out.strip():
            match = re.search(r"([A-Za-z0-9][A-Za-z0-9+._-]*?)-(\d[0-9A-Za-z.+_~-]*-r\d+)", out)
            if match:
                return {"kind": "apk", "package": match.group(1), "version": match.group(2)}
    return None


def collect_runtimes():
    runtimes = []
    for binary_name, product_id, display, version_regex in (
        ("apache2", "apache-http-server", "Apache HTTP Server", r"Apache/([0-9][0-9A-Za-z.\-]*)"),
        ("httpd", "apache-http-server", "Apache HTTP Server", r"Apache/([0-9][0-9A-Za-z.\-]*)"),
        ("nginx", "nginx", "Nginx", r"nginx/([0-9][0-9A-Za-z.\-]*)"),
    ):
        binary = shutil.which(binary_name)
        if not binary:
            continue
        if any(item["productId"] == product_id for item in runtimes):
            continue
        code, out, err = command([binary, "-v"], timeout=5)
        version = first_version(out + "\n" + err, version_regex)
        if version:
            runtimes.append({
                "productId": product_id, "name": display, "version": version,
                "binary": binary, "managedBy": package_owner(binary),
            })
    java = shutil.which("java")
    if java:
        code, out, err = command([java, "-version"], timeout=5)
        text = out + "\n" + err
        version = first_version(text, r'version\s+"([0-9][^"]+)"')
        if version:
            first_line = next((line.strip() for line in text.splitlines() if line.strip()), "")
            major = first_version(version, r"^(?:1\.)?(\d+)")
            runtimes.append({
                "productId": None, "name": "Java Runtime", "version": version,
                "vendor": first_line.split(" version", 1)[0].strip() or None,
                "major": int(major) if major else None,
                "binary": java, "managedBy": package_owner(java),
            })
    return runtimes


def collect_discovery(runtimes, components, ports):
    """Small, read-only hints for adaptive module selection."""
    auth_paths = []
    for pattern in ("/var/log/auth.log*", "/var/log/secure*", "/var/log/messages*"):
        auth_paths.extend(sorted(glob.glob(pattern)))
    auth_logs = [os.path.basename(p) for p in auth_paths if os.path.isfile(p)][:8]
    journalctl = False
    if shutil.which("journalctl"):
        for unit in ("ssh", "sshd"):
            code, out, _ = command(["journalctl", "-u", unit, "-n", "1", "--no-pager", "-o", "cat"], timeout=3)
            if code == 0 and out.strip():
                journalctl = True
                break
    web_roots = (
        "/var/log/apache2", "/var/log/httpd", "/var/log/nginx",
        "/opt/tomcat", "/usr/local/tomcat", "/var/lib/tomcat", "/var/log/tomcat",
    )
    web_logs = []
    for root in web_roots:
        for match in glob.glob(root + "*"):
            if os.path.isdir(match):
                web_logs.append(os.path.basename(match))
    for pattern in ("/opt/*/logs", "/srv/*/logs"):
        for match in glob.glob(pattern):
            if os.path.isdir(match) and os.path.basename(os.path.dirname(match)) not in ("",):
                web_logs.append(os.path.basename(os.path.dirname(match)) + "/logs")
    web_ports = sorted({p.get("port") for p in ports
                        if p.get("protocol") == "tcp" and p.get("port") in (80, 443, 8080, 8443, 8009, 8000, 8888, 9000)})
    ecosystems = sorted({c.get("ecosystem") for c in components if c.get("ecosystem")})
    manifest_sources = sorted({c.get("source") for c in components if c.get("source") and c.get("source") not in ("installed binary",)})[:24]
    return {
        "authLogs": auth_logs,
        "journalctl": journalctl,
        "webLogDirs": sorted(set(web_logs))[:16],
        "webPorts": web_ports,
        "runtimes": sorted({r.get("productId") for r in runtimes if r.get("productId")}),
        "javaRuntime": any(r.get("major") for r in runtimes),
        "ecosystems": ecosystems,
        "manifestSources": manifest_sources,
    }


def main():
    collected_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as handle:
            uptime = float(handle.read().split()[0])
    except Exception:
        uptime = None
    try:
        load = os.getloadavg()
    except Exception:
        load = [0, 0, 0]
    packages, package_errors = package_info()
    upgradable = upgradable_packages()
    prev_java_hash = None
    for arg in sys.argv[1:]:
        if arg.startswith("--prev-java-hash="):
            prev_java_hash = arg.split("=", 1)[1].strip() or None
    components, java_inventory = collect_components(prev_java_hash)
    runtimes = collect_runtimes()
    ports = listening_ports()
    result = {
        "schemaVersion": 1,
        "collectedAt": collected_at,
        "hostname": socket.gethostname(),
        "os": parse_os_release(),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "cpu": cpu_info(),
        "memory": memory_info(),
        "load": [round(load[0], 2), round(load[1], 2), round(load[2], 2)],
        "uptimeSeconds": int(uptime) if uptime is not None else None,
        "disk": disk_info(),
        "ports": ports,
        "servicesRunning": service_list(["list-units", "--type=service", "--state=running", "--no-pager", "--no-legend", "--plain"]),
        "servicesEnabled": service_list(["list-unit-files", "--type=service", "--state=enabled", "--no-pager", "--no-legend"]),
        "sshd": sshd_effective(),
        "accounts": accounts_summary(),
        "firewall": firewall_status(),
        "packages": packages,
        "packageCount": len(packages),
        "components": components,
        "javaInventory": java_inventory,
        "runtimes": runtimes,
        "discovery": collect_discovery(runtimes, components, ports),
        "tools": tools_info(),
        "sysctl": security_sysctl(),
        "upgradable": upgradable,
        "upgradablePackages": [entry["name"] for entry in upgradable],
    }
    if package_errors:
        result["packageErrors"] = package_errors
    json.dump(result, sys.stdout, ensure_ascii=False, separators=(",", ":"))
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
