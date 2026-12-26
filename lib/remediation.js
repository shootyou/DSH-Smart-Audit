import { runRemoteScript, explainSshFailure, shellQuote } from './ssh.js'
import { SYSCTL_CONTROLS } from './config.js'

const PACKAGE_RE = /^[A-Za-z0-9][A-Za-z0-9+._-]{1,120}$/
const VERSION_RE = /^[A-Za-z0-9.+:~_-]+$/
const PLAN_ID_RE = /^pl_[a-f0-9]{12}$/

export function validatePackageNames(names) {
  if (!Array.isArray(names) || names.length === 0 || names.length > 80) throw new Error('待修复的软件包列表无效')
  const clean = [...new Set(names.map((x) => String(x)))]
  for (const name of clean) if (!PACKAGE_RE.test(name)) throw new Error(`软件包名称格式无效：${name}`)
  return clean
}

export function validatePins(pins) {
  if (!Array.isArray(pins) || pins.length === 0 || pins.length > 80) throw new Error('升级目标列表无效')
  for (const pin of pins) {
    const value = String(pin)
    const eq = value.indexOf('=')
    if (eq <= 0) throw new Error('升级目标缺少版本')
    const name = value.slice(0, eq)
    const version = value.slice(eq + 1)
    if (!PACKAGE_RE.test(name) || !VERSION_RE.test(version)) throw new Error('升级目标版本格式无效')
  }
  return pins.map(String)
}

export function validatePlanId(id) {
  if (!PLAN_ID_RE.test(String(id))) throw new Error('修复方案 ID 无效')
  return String(id)
}

export function parseAptSimulation(text) {
  const installs = []
  const removals = []
  const errors = []
  for (const line of String(text || '').split(/\r?\n/)) {
    const inst = line.match(/^Inst\s+(\S+)(?:\s+\[([^\]]+)\])?\s+\((\S+)/)
    if (inst) {
      installs.push({ name: inst[1], from: inst[2] || null, to: inst[3].replace(/,+$/, '') })
      continue
    }
    const remv = line.match(/^Remv\s+(\S+)/)
    if (remv) { removals.push(remv[1]); continue }
    if (/^(E:|W:)/.test(line) || /Unable to (locate|correct)/.test(line)) errors.push(line.trim())
  }
  return { installs, removals, errors }
}

const SIMULATE_SCRIPT = `set -u
if ! command -v apt-get >/dev/null 2>&1; then
  echo "SMART_AUDIT_UNSUPPORTED_PACKAGE_MANAGER" >&2
  exit 90
fi
export LC_ALL=C LANG=C DEBIAN_FRONTEND=noninteractive
timeout 50 apt-get -s -o Debug::NoLocking=true install --only-upgrade --no-install-recommends "$@"
`

export async function simulateUpgrade(alias, packageNames, options = {}) {
  const names = validatePackageNames(packageNames)
  const result = await runRemoteScript(alias, SIMULATE_SCRIPT, names, {
    elevate: 'none', timeoutMs: 65_000, maxOutputBytes: 300_000, signal: options.signal,
  })
  if (result.code === 90) return { ok: false, unsupported: true, error: '首版修复仅支持使用 apt 的 Debian/Ubuntu 节点' }
  if (result.code !== 0) {
    const output = `${result.stdout}\n${result.stderr}`.trim()
    return { ok: false, error: `无法计算 apt 升级方案：${explainSshFailure(result)}${output ? `（${output.split('\n').slice(-2).join(' · ').slice(0, 200)}）` : ''}` }
  }
  const simulation = parseAptSimulation(result.stdout)
  if (simulation.errors.length) return { ok: false, error: `apt 模拟失败：${simulation.errors[0].slice(0, 220)}` }
  return { ok: true, simulation, raw: result.stdout }
}

/**
 * Installed binary packages that were built from the same source package(s) as
 * the finding target. apt may legitimately upgrade these siblings together
 * (e.g. krb5-locales old while libkrb5-3 is newer); they are not "unrelated
 * dependencies" and must be allowed in the upgrade plan.
 */
export function sameSourceBinaryPackages(factsPackages, sourcePackages) {
  const sources = new Set((Array.isArray(sourcePackages) ? sourcePackages : []).filter(Boolean))
  if (!sources.size) return []
  return [...new Set((Array.isArray(factsPackages) ? factsPackages : [])
    .filter((pkg) => pkg && typeof pkg.name === 'string' && pkg.name && sources.has(pkg.source))
    .map((pkg) => pkg.name))]
}

function packageFamilyRoot(name) {
  const tokens = String(name || '').toLowerCase().split('-').filter(Boolean)
  if (!tokens.length) return ''
  return tokens.slice(0, Math.min(2, tokens.length)).join('-')
}

function versionStems(value) {
  const text = String(value || '')
  return (text.match(/\d+(?:\.\d+){2,}(?:-\d+)?/g) || []).filter((stem) => stem.length >= 6)
}

/**
 * Package-manager dependency installs are legitimate when they are required
 * to complete an approved upgrade (e.g. upgrading linux-image-generic pulls a
 * new ABI linux-image-6.8.0-163-generic and its modules/headers). Allow only
 * new installs that belong to the same package family as an installed/upgraded
 * package or carry the target version stem; unrelated new packages, removals
 * and oversized transactions remain blocked for explicit human review.
 */
function classifyNewInstalls(newInstalls, upgrades, installedPackages) {
  const installedNames = (Array.isArray(installedPackages) ? installedPackages : [])
    .map((pkg) => (typeof pkg === 'string' ? pkg : pkg?.name)).filter(Boolean)
  const referenceNames = [...new Set([...installedNames, ...upgrades.map((item) => item.name)])]
  const referenceRoots = new Set(referenceNames.map(packageFamilyRoot).filter(Boolean))
  const stems = [...new Set(upgrades.flatMap((item) => versionStems(item.to)))]
  const related = []
  const unrelated = []
  for (const item of newInstalls) {
    const root = packageFamilyRoot(item.name)
    const byFamily = root.length >= 3 && referenceRoots.has(root)
    const byVersion = stems.some((stem) => String(item.name).includes(stem))
    if (byFamily || byVersion) related.push(item)
    else unrelated.push(item)
  }
  return { related, unrelated }
}

export function analyzeUpgradeSimulation(simulation, targetPackages, options = {}) {
  const targets = new Set(targetPackages)
  const reasons = []
  if (!simulation.installs.length) reasons.push('当前软件包索引中没有可安装的升级候选；可能需要先刷新软件源或启用安全更新仓库')
  if (simulation.removals.length) reasons.push(`模拟会卸载软件包：${simulation.removals.slice(0, 8).join('、')}`)
  const newInstalls = simulation.installs.filter((x) => !x.from)
  // In-place upgrades required by versioned dependencies (already installed, no
  // new installs, no removals) are allowed and listed explicitly in the plan, so
  // upgrades like python3.12 pulling libexpat1 are not rejected as "unsupported".
  const upgrades = simulation.installs
    .filter((x) => x.from)
    .map((x) => ({ name: x.name, from: x.from, to: x.to, ...(x.arch ? { arch: x.arch } : {}) }))
  const { related: relatedNewInstalls, unrelated: unrelatedNewInstalls } = classifyNewInstalls(newInstalls, upgrades, options.installedPackages)
  if (unrelatedNewInstalls.length) {
    reasons.push(`模拟会新增安装与本次升级关联不明确的软件包：${unrelatedNewInstalls.map((x) => x.name).slice(0, 8).join('、')}（未自动执行，请人工确认依赖来源）`)
  }
  if (relatedNewInstalls.length > 20) {
    reasons.push(`模拟会新增安装 ${relatedNewInstalls.length} 个升级依赖包（超过自动方案上限 20 个）`)
  }
  if (!upgrades.some((x) => targets.has(x.name))) reasons.push('没有可升级的目标软件包')
  const dependencies = upgrades.filter((x) => !targets.has(x.name)).map((x) => ({ name: x.name, from: x.from, to: x.to }))
  return {
    supported: reasons.length === 0,
    reasons,
    changes: upgrades,
    dependencies,
    removals: simulation.removals,
    newInstalls: relatedNewInstalls.map((x) => ({ name: x.name, to: x.to, ...(x.arch ? { arch: x.arch } : {}) })),
  }
}

export function upgradeImpact(packages) {
  const critical = packages.some((p) => /^(libc6|libssl\d*|openssl|libsystemd\d*|systemd|systemd-sysv|openssh-server|linux-|linux-image|linux-generic|linux-headers|linux-libc-dev|kernel(?:-|$)|glibc|openssl-libs|openssh(?:-|$)|systemd-|libgcrypt)/.test(p))
  return {
    restartHint: critical,
    text: critical
      ? '升级包含系统库、OpenSSH 或内核相关包。修复通常需要重启相关服务，部分场景需要重启主机才能生效。本版本不会自动重启服务或主机。'
      : '升级后可能需要重启使用这些库的服务才能让修复生效。本版本不会自动重启服务或主机。',
  }
}

const APPLY_SCRIPT = `set -u
plan_id="$1"
shift
if [ "$#" -eq 0 ]; then
  echo "SMART_AUDIT_NO_TARGETS" >&2
  exit 2
fi
d="/var/backups/smart-audit/$plan_id"
umask 077
mkdir -p "$d"
cp -p /var/lib/dpkg/status "$d/dpkg-status.before"
export LC_ALL=C LANG=C DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
timeout 200 apt-get install -y --only-upgrade --no-install-recommends -o DPkg::Lock::Timeout=45 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@" > "$d/apt-output.log" 2>&1
rc=$?
if [ $rc -ne 0 ]; then
  echo "__SMART_AUDIT_APPLY_RC=$rc"
  echo "__SMART_AUDIT_APPLY_FAILED__"
  tail -c 4000 "$d/apt-output.log"
  exit $rc
fi
cp -p /var/lib/dpkg/status "$d/dpkg-status.after"
echo "__SMART_AUDIT_APPLY_RC=0"
tail -c 2500 "$d/apt-output.log"
`

export const RESTART_CHECK_SCRIPT = `set -u
reboot=0
reboot_pkgs=""
svcs=""
nr=0
if [ -f /var/run/reboot-required ]; then
  reboot=1
  if [ -r /var/run/reboot-required.pkgs ]; then
    reboot_pkgs=$(sort -u /var/run/reboot-required.pkgs 2>/dev/null | tr '\\n' '|')
  fi
fi
if [ -f /run/reboot-needed ] || [ -f /var/run/reboot-needed ]; then
  reboot=1
fi
if command -v needrestart >/dev/null 2>&1; then
  nr=1
  out=$(timeout 30 needrestart -b -r l 2>/dev/null || true)
  svcs=$(printf '%s\\n' "$out" | sed -n 's/^NEEDRESTART-SVC: *//p' | sort -u | tr '\\n' '|')
elif command -v needs-restarting >/dev/null 2>&1; then
  nr=1
  timeout 30 needs-restarting -r >/dev/null 2>&1
  rc=$?
  if [ "$rc" -eq 1 ]; then reboot=1; fi
elif command -v dnf >/dev/null 2>&1; then
  timeout 40 dnf -q needs-restarting -r >/dev/null 2>&1
  rc=$?
  if [ "$rc" -eq 1 ]; then reboot=1; fi
fi
printf 'REBOOT_REQUIRED=%s\\nREBOOT_PACKAGES=%s\\nSERVICES=%s\\nNEEDRESTART=%s\\n' "$reboot" "$reboot_pkgs" "$svcs" "$nr"
`

function splitPipe(value) {
  return String(value || '').split('|').map((x) => x.trim()).filter(Boolean)
}

export async function detectRestartNeeds(alias, options = {}) {
  const result = await runRemoteScript(alias, RESTART_CHECK_SCRIPT, [], {
    elevate: 'prefer',
    timeoutMs: 45_000,
    maxOutputBytes: 300_000,
    signal: options.signal,
  })
  if (result.code !== 0) return null
  const values = {}
  for (const line of result.stdout.split(/\r?\n/)) {
    const eq = line.indexOf('=')
    if (eq > 0) values[line.slice(0, eq)] = line.slice(eq + 1)
  }
  const services = splitPipe(values.SERVICES)
  return {
    rebootRequired: values.REBOOT_REQUIRED === '1',
    rebootPackages: splitPipe(values.REBOOT_PACKAGES),
    services,
    needrestartAvailable: values.NEEDRESTART === '1',
    checkedAt: new Date().toISOString(),
  }
}

const SYSCTL_READ_SCRIPT = `set -u
for k in "$@"; do
  v=$(sysctl -n "$k" 2>/dev/null || echo MISSING)
  echo "$k=$v"
done
`

export async function readSysctlValues(alias, keys, options = {}) {
  if (!Array.isArray(keys) || keys.length === 0) return {}
  const result = await runRemoteScript(alias, SYSCTL_READ_SCRIPT, keys, {
    elevate: 'prefer', timeoutMs: 30_000, maxOutputBytes: 100_000, signal: options.signal,
  })
  if (result.code !== 0) return null
  const values = {}
  for (const line of result.stdout.split(/\r?\n/)) {
    const eq = line.indexOf('=')
    if (eq > 0) values[line.slice(0, eq)] = line.slice(eq + 1)
  }
  return values
}

export async function applyAptUpgrade(alias, plan) {
  const planId = validatePlanId(plan.id)
  const pins = validatePins((plan.changes || []).map((change) => `${change.name}=${change.to}`))
  const result = await runRemoteScript(alias, APPLY_SCRIPT, [planId, ...pins], {
    elevate: 'required',
    timeoutMs: 230_000,
    maxOutputBytes: 1_500_000,
  })
  const ok = result.code === 0 && /__SMART_AUDIT_APPLY_RC=0/.test(result.stdout || '')
  const outputTail = `${result.stdout || ''}\n${result.stderr || ''}`.replace(/__SMART_AUDIT_APPLY_RC=\d+\n?/g, '').replace(/__SMART_AUDIT_APPLY_FAILED__\n?/g, '').trim().slice(-3500)
  let restart = null
  if (ok) {
    try { restart = await detectRestartNeeds(alias) } catch { restart = null }
  }
  return {
    ok,
    error: ok ? null : explainSshFailure(result),
    outputTail,
    backupPath: `/var/backups/smart-audit/${planId}`,
    restart,
    code: result.code,
  }
}

export const PREPARE_SCRIPT = `set -u
export LC_ALL=C LANG=C DEBIAN_FRONTEND=noninteractive
if ! command -v apt-get >/dev/null 2>&1; then
  echo "首版依赖准备仅支持 Debian/Ubuntu 的 apt 节点" >&2
  exit 90
fi
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
if ! timeout 120 apt-get update -qq -o DPkg::Lock::Timeout=30 > "$d/out" 2>&1; then
  tail -c 2000 "$d/out" >&2
  exit 1
fi
pkgs="python3 lynis yara rkhunter needrestart"
if [ -r /etc/os-release ]; then
  . /etc/os-release
  if [ "\${ID:-}" = "debian" ]; then pkgs="$pkgs debsecan"; fi
fi
# shellcheck disable=SC2086
if ! timeout 170 apt-get install -y -qq --no-install-recommends -o DPkg::Lock::Timeout=45 $pkgs >> "$d/out" 2>&1; then
  tail -c 2500 "$d/out" >&2
  exit 2
fi
for p in $pkgs; do
  v=$(dpkg-query -W -f='\${Version}' "$p" 2>/dev/null || true)
  if [ -n "$v" ]; then echo "$p=$v"; else echo "$p=missing"; fi
done
`

export async function prepareNodeDependencies(alias, options = {}) {
  if (options.manager === 'dnf') return prepareDnfNodeDependencies(alias, options)
  if (options.manager === 'apk') return prepareApkNodeDependencies(alias, options)
  const result = await runRemoteScript(alias, PREPARE_SCRIPT, [], {
    elevate: 'required',
    timeoutMs: 310_000,
    maxOutputBytes: 500_000,
  })
  if (result.code !== 0) {
    return { ok: false, error: explainSshFailure(result), outputTail: `${result.stderr || ''}`.trim().slice(-2000) }
  }
  const installed = {}
  for (const line of result.stdout.split(/\r?\n/)) {
    const match = line.match(/^([a-z0-9+.-]+)=(.+)$/)
    if (match) installed[match[1]] = match[2]
  }
  return { ok: true, installed, outputTail: result.stdout.trim().slice(-1500) }
}

export function packageLabel(pin) {
  const text = String(pin || '')
  const eq = text.indexOf('=')
  return eq >= 0 ? `${text.slice(0, eq)} ${text.slice(eq + 1)}` : text
}

export function commandPreview(pins) {
  return `apt-get install -y --only-upgrade ${pins.map(shellQuote).join(' ')}`
}


// ---- dnf / rpm remediation backend (0.4.0, WP4) ----------------------------
const DNF_ARCH_RE = /^(?:noarch|x86_64|aarch64|i[3-6]86|ppc64le|ppc64|s390x|armv7hl|armhfp|riscv64|loongarch64)$/
const RPM_EVR_RE = /^[A-Za-z0-9.+:~_^-]+$/
const DNF_SPEC_RE = /^[A-Za-z0-9][A-Za-z0-9+._-]*-[A-Za-z0-9.+:~_^-]+\.[A-Za-z0-9_]+$/

function rpmEvrFromParts(epoch, version, release) {
  const e = Number.parseInt(String(epoch ?? '0').replace(/[^0-9]/g, ''), 10) || 0
  const evr = release ? `${version}-${release}` : String(version || '')
  return e > 0 ? `${e}:${evr}` : evr
}

/**
 * Parse `dnf upgrade --assumeno` transaction output (dnf4 and dnf5 table
 * layouts). The old version is not printed by dnf, so it is filled from the
 * installed-map captured before the simulation on the node.
 * @returns {{installs: Array, removals: string[], errors: string[]}}
 */
export function parseDnfTransaction(text, installed = new Map()) {
  const installs = []
  const removals = []
  const errors = []
  const seen = new Set()
  const sectionMap = new Map([
    ['upgrading', 'upgrade'], ['upgraded', 'upgrade'], ['upgrading dependencies', 'upgrade'],
    ['installing', 'install'], ['installing dependencies', 'install'], ['installing weak dependencies', 'install'],
    ['installing for dependencies', 'install'], ['installing group packages', 'install'],
    ['removing', 'remove'], ['removing dependent packages', 'remove'], ['removing unused dependencies', 'remove'],
    ['obsoleting', 'remove'], ['downgrading', 'downgrade'],
  ])
  let section = null
  for (const rawLine of String(text || '').split(/\r?\n/)) {
    const line = rawLine.replace(/\x1b\[[0-9;]*m/g, '')
    const trimmed = line.trim()
    if (!trimmed) continue
    if (/^(?:Error|Problem|错误)[:：]/i.test(trimmed) || /(?:command not found|No match for argument|Unable to find|has to be run with superuser privileges)/i.test(trimmed)) {
      errors.push(trimmed)
      continue
    }
    if (trimmed === 'Transaction Summary' || /^=+$/.test(trimmed)) continue
    if (/^(?:Package|Architecture|Repository|Version|Size|Repositories|Name)\b/.test(trimmed) && /\s{2,}/.test(trimmed)) continue
    if (/^(?:Install|Upgrade|Remove|Downgrade|Reinstall|Skipped)\s+\d+\s+Package/i.test(trimmed)) continue
    if (/^Total (?:download )?size|^Downloading Packages|^Running transaction|^Is this ok|^Operation aborted|^Nothing to do|^Dependencies resolved|^No packages marked for upgrade|^Complete!/i.test(trimmed)) continue
    const header = trimmed.match(/^([A-Za-z][A-Za-z ]*):$/)
    if (header && sectionMap.has(header[1].toLowerCase())) { section = sectionMap.get(header[1].toLowerCase()); continue }
    if (header) { section = null; continue }
    if (!section) continue
    if (section === 'upgrade' || section === 'install') {
      const parts = trimmed.split(/\s+/)
      const archIdx = parts.findIndex((p, i) => i > 0 && DNF_ARCH_RE.test(p))
      if (archIdx < 1) continue
      let name = parts[0]
      const arch = parts[archIdx]
      let version
      if (archIdx === 1) version = parts[2]
      else version = parts[1]
      if (name.endsWith(`.${arch}`)) name = name.slice(0, -(arch.length + 1))
      if (!/^[A-Za-z0-9_+.-]+$/.test(name) || !version || !RPM_EVR_RE.test(version)) continue
      const key = `${section}|${name}|${arch}|${version}`
      if (seen.has(key)) continue
      seen.add(key)
      const from = section === 'upgrade' ? (installed.get(name)?.evr || null) : null
      installs.push({ name, arch, from, to: version, action: section === 'upgrade' ? 'upgrade' : 'install' })
    } else if (section === 'remove') {
      const first = trimmed.split(/\s+/)[0]
      if (first && /^[A-Za-z0-9_+.-]+$/.test(first) && !DNF_ARCH_RE.test(first)) removals.push(first)
    }
  }
  return { installs, removals, errors }
}

export const DNF_SIMULATE_SCRIPT = `set -u
if ! command -v dnf >/dev/null 2>&1; then
  echo "SMART_AUDIT_UNSUPPORTED_PACKAGE_MANAGER" >&2
  exit 90
fi
export LC_ALL=C LANG=C
echo "__SC_RPM_INSTALLED_BEGIN__"
rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\n' 2>/dev/null || true
echo "__SC_RPM_INSTALLED_END__"
timeout 85 dnf -q --assumeno --setopt=install_weak_deps=False upgrade "$@" 2>&1 || true
`

function parseInstalledRpmBlock(text) {
  const map = new Map()
  const start = text.indexOf('__SC_RPM_INSTALLED_BEGIN__')
  const end = text.indexOf('__SC_RPM_INSTALLED_END__')
  if (start < 0 || end < 0 || end <= start) return { map, rest: text }
  const block = text.slice(start + '__SC_RPM_INSTALLED_BEGIN__'.length, end)
  for (const line of block.split(/\r?\n/)) {
    const parts = line.split('\t')
    if (parts.length < 5) continue
    const [name, epoch, version, release, arch] = parts
    if (!name || !version) continue
    map.set(name, { evr: rpmEvrFromParts(epoch, version, release), arch: arch || 'noarch' })
  }
  return { map, rest: text.slice(0, start) + text.slice(end + '__SC_RPM_INSTALLED_END__'.length) }
}

export async function simulateDnfUpgrade(alias, packageNames, options = {}) {
  const names = validatePackageNames(packageNames)
  const result = await runRemoteScript(alias, DNF_SIMULATE_SCRIPT, names, {
    elevate: 'prefer', timeoutMs: 110_000, maxOutputBytes: 1_200_000, signal: options.signal,
  })
  if (result.code === 90) return { ok: false, unsupported: true, error: '该节点未安装 dnf，无法模拟 rpm 升级方案' }
  if (result.code !== 0) {
    const output = `${result.stdout}\n${result.stderr}`.trim()
    return { ok: false, error: `无法计算 dnf 升级方案：${explainSshFailure(result)}${output ? `（${output.split('\n').slice(-2).join(' · ').slice(0, 200)}）` : ''}` }
  }
  const combined = `${result.stdout || ''}\n${result.stderr || ''}`
  const { map: installed, rest } = parseInstalledRpmBlock(combined)
  const simulation = parseDnfTransaction(rest, installed)
  if (simulation.errors.length && simulation.installs.length === 0) {
    return { ok: false, error: `dnf 模拟失败：${simulation.errors[0].slice(0, 220)}` }
  }
  return { ok: true, simulation: { ...simulation, installed }, raw: rest }
}

/** Build the exact NEVRA-style spec passed to `dnf upgrade` for an approved change. */
export function dnfSpecForChange(change) {
  const name = String(change?.name || '')
  const version = String(change?.to || '')
  const arch = String(change?.arch || '')
  if (!/^[A-Za-z0-9][A-Za-z0-9+._-]*$/.test(name) || !RPM_EVR_RE.test(version) || !DNF_ARCH_RE.test(arch)) {
    throw new Error('dnf 升级目标格式无效')
  }
  const spec = `${name}-${version}.${arch}`
  if (!DNF_SPEC_RE.test(spec)) throw new Error(`dnf 升级目标格式无效：${spec}`)
  return spec
}

const DNF_APPLY_SCRIPT = `set -u
plan_id="$1"
shift
if [ "$#" -eq 0 ]; then
  echo "SMART_AUDIT_NO_TARGETS" >&2
  exit 2
fi
if ! command -v dnf >/dev/null 2>&1; then
  echo "SMART_AUDIT_UNSUPPORTED_PACKAGE_MANAGER" >&2
  exit 90
fi
d="/var/backups/smart-audit/$plan_id"
umask 077
mkdir -p "$d"
rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t%{SOURCERPM}\\n' > "$d/rpm-state.before"
export LC_ALL=C LANG=C
timeout 240 dnf -y --setopt=install_weak_deps=False upgrade "$@" > "$d/dnf-output.log" 2>&1
rc=$?
if [ $rc -ne 0 ]; then
  echo "__SMART_AUDIT_APPLY_RC=$rc"
  echo "__SMART_AUDIT_APPLY_FAILED__"
  tail -c 4000 "$d/dnf-output.log"
  exit $rc
fi
rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t%{SOURCERPM}\\n' > "$d/rpm-state.after"
echo "__SMART_AUDIT_APPLY_RC=0"
tail -c 2500 "$d/dnf-output.log"
`

export async function applyDnfUpgrade(alias, plan) {
  const planId = validatePlanId(plan.id)
  if (!Array.isArray(plan.changes) || plan.changes.length === 0 || plan.changes.length > 80) throw new Error('升级目标列表无效')
  const specs = plan.changes.map((change) => dnfSpecForChange(change))
  const result = await runRemoteScript(alias, DNF_APPLY_SCRIPT, [planId, ...specs], {
    elevate: 'required', timeoutMs: 270_000, maxOutputBytes: 1_500_000,
  })
  const ok = result.code === 0 && /__SMART_AUDIT_APPLY_RC=0/.test(result.stdout || '')
  const outputTail = `${result.stdout || ''}\n${result.stderr || ''}`.replace(/__SMART_AUDIT_APPLY_RC=\d+\n?/g, '').replace(/__SMART_AUDIT_APPLY_FAILED__\n?/g, '').trim().slice(-3500)
  let restart = null
  if (ok) {
    try { restart = await detectRestartNeeds(alias) } catch { restart = null }
  }
  return {
    ok,
    error: ok ? null : explainSshFailure(result),
    outputTail,
    backupPath: `/var/backups/smart-audit/${planId}`,
    restart,
    code: result.code,
  }
}

export const DNF_PREPARE_SCRIPT = `set -u
export LC_ALL=C LANG=C
if ! command -v dnf >/dev/null 2>&1; then
  echo "该节点未安装 dnf，无法准备依赖" >&2
  exit 90
fi
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
if ! timeout 180 dnf -y -q --setopt=install_weak_deps=False install python3 > "$d/out" 2>&1; then
  tail -c 2500 "$d/out" >&2
  exit 2
fi
# Optional tools: best effort; no automatic EPEL/third-party repository is added.
for p in "$@"; do
  timeout 170 dnf -y -q --setopt=install_weak_deps=False install "$p" >> "$d/out" 2>&1 || true
done
for p in python3 "$@"; do
  v=$(rpm -q --qf '%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n' "$p" 2>/dev/null | head -n 1 || true)
  if [ -n "$v" ]; then
    case "$v" in 0:*) v="\${v#0:}" ;; esac
    echo "$p=$v"
  else
    echo "$p=missing"
  fi
done
`

export async function prepareDnfNodeDependencies(alias, options = {}) {
  const extras = ['lynis', 'yara', 'rkhunter', 'dnf-utils']
  const result = await runRemoteScript(alias, DNF_PREPARE_SCRIPT, extras, {
    elevate: 'required', timeoutMs: 330_000, maxOutputBytes: 600_000, signal: options.signal,
  })
  if (result.code !== 0) {
    const message = result.code === 90 ? '该节点未安装 dnf，无法准备依赖' : explainSshFailure(result)
    return { ok: false, error: message, outputTail: `${result.stderr || ''}`.trim().slice(-2000) }
  }
  const installed = {}
  for (const line of result.stdout.split(/\r?\n/)) {
    const match = line.match(/^([a-z0-9+.-]+)=(.+)$/)
    if (match) installed[match[1]] = match[2]
  }
  return { ok: true, installed, outputTail: result.stdout.trim().slice(-1500) }
}

export function commandPreviewForManager(manager, changes, specs = null) {
  if (manager === 'apk') {
    const names = (changes || []).map((c) => c.name)
    return `apk upgrade --no-progress ${names.map(shellQuote).join(' ')}`
  }
  if (manager === 'dnf') {
    const args = specs || (changes || []).map((c) => dnfSpecForChange(c))
    return `dnf -y --setopt=install_weak_deps=False upgrade ${args.map(shellQuote).join(' ')}`
  }
  const pins = specs || (changes || []).map((c) => `${c.name}=${c.to}`)
  return commandPreview(pins)
}


// ---- apk / Alpine remediation backend (0.4.0, WP4 Tier 2) ------------------
/**
 * Parse `apk upgrade --simulate` transaction lines:
 *   (1/2) Upgrading openssl (3.3.2-r0 -> 3.3.2-r1)
 *   (2/2) Installing libnew (1.0-r0)
 *   (1/1) Purging oldpkg (1.0-r0)
 */
export function parseApkSimulation(text) {
  const installs = []
  const removals = []
  const errors = []
  const seen = new Set()
  for (const rawLine of String(text || '').split(/\r?\n/)) {
    const line = rawLine.replace(/\x1b\[[0-9;]*m/g, '').trim()
    if (!line) continue
    if (/^ERROR:/i.test(line) || /^WARNING:.*(unable|failed|no such)/i.test(line)) { errors.push(line); continue }
    const match = line.match(/^\(\d+\/\d+\)\s+(Upgrading|Installing|Reinstalling|Downgrading|Purging|Removing)\s+(\S+)\s+\(([^)]*)\)/i)
    if (!match) continue
    const action = match[1].toLowerCase()
    const name = match[2]
    const detail = match[3].trim()
    if (!/^[A-Za-z0-9][A-Za-z0-9+._-]*$/.test(name)) continue
    if (action === 'installing') {
      const key = `install|${name}`
      if (!seen.has(key)) { seen.add(key); installs.push({ name, from: null, to: detail, arch: '', action: 'install' }) }
    } else if (action === 'upgrading') {
      const [from, to] = detail.split(/\s*->\s*/)
      if (!from || !to) continue
      const key = `upgrade|${name}`
      if (!seen.has(key)) { seen.add(key); installs.push({ name, from: from.trim(), to: to.trim(), arch: '', action: 'upgrade' }) }
    } else if (action === 'reinstalling') {
      continue
    } else if (action === 'downgrading') {
      errors.push(`模拟包含降级操作：${name}`)
    } else {
      if (!seen.has(`remove|${name}`)) { seen.add(`remove|${name}`); removals.push(name) }
    }
  }
  return { installs, removals, errors }
}

export const APK_SIMULATE_SCRIPT = `set -u
if ! command -v apk >/dev/null 2>&1; then
  echo "SMART_AUDIT_UNSUPPORTED_PACKAGE_MANAGER" >&2
  exit 90
fi
export LC_ALL=C LANG=C
timeout 85 apk upgrade --simulate --no-progress "$@" 2>&1
`

export async function simulateApkUpgrade(alias, packageNames, options = {}) {
  const names = validatePackageNames(packageNames)
  const result = await runRemoteScript(alias, APK_SIMULATE_SCRIPT, names, {
    elevate: 'prefer', timeoutMs: 110_000, maxOutputBytes: 600_000, signal: options.signal,
  })
  if (result.code === 90) return { ok: false, unsupported: true, error: '该节点未安装 apk，无法模拟 Alpine 升级方案' }
  if (result.code !== 0) {
    const output = `${result.stdout}\n${result.stderr}`.trim()
    return { ok: false, error: `无法计算 apk 升级方案：${explainSshFailure(result)}${output ? `（${output.split('\n').slice(-2).join(' · ').slice(0, 200)}）` : ''}` }
  }
  const combined = `${result.stdout || ''}\n${result.stderr || ''}`
  const simulation = parseApkSimulation(combined)
  if (simulation.errors.length && simulation.installs.length === 0) {
    return { ok: false, error: `apk 模拟失败：${simulation.errors[0].slice(0, 220)}` }
  }
  return { ok: true, simulation, raw: combined }
}

const APK_APPLY_SCRIPT = `set -u
plan_id="$1"
shift
if [ "$#" -eq 0 ]; then
  echo "SMART_AUDIT_NO_TARGETS" >&2
  exit 2
fi
if ! command -v apk >/dev/null 2>&1; then
  echo "SMART_AUDIT_UNSUPPORTED_PACKAGE_MANAGER" >&2
  exit 90
fi
d="/var/backups/smart-audit/$plan_id"
umask 077
mkdir -p "$d"
[ -f /lib/apk/db/installed ] && cp -p /lib/apk/db/installed "$d/apk-installed.before"
[ -f /etc/apk/world ] && cp -p /etc/apk/world "$d/apk-world.before"
export LC_ALL=C LANG=C
timeout 240 apk upgrade --no-progress "$@" > "$d/apk-output.log" 2>&1
rc=$?
if [ $rc -ne 0 ]; then
  echo "__SMART_AUDIT_APPLY_RC=$rc"
  echo "__SMART_AUDIT_APPLY_FAILED__"
  tail -c 4000 "$d/apk-output.log"
  exit $rc
fi
[ -f /lib/apk/db/installed ] && cp -p /lib/apk/db/installed "$d/apk-installed.after"
echo "__SMART_AUDIT_APPLY_RC=0"
tail -c 2500 "$d/apk-output.log"
`

export async function applyApkUpgrade(alias, plan) {
  const planId = validatePlanId(plan.id)
  if (!Array.isArray(plan.changes) || plan.changes.length === 0 || plan.changes.length > 80) throw new Error('升级目标列表无效')
  const names = validatePackageNames(plan.changes.map((change) => change.name))
  const result = await runRemoteScript(alias, APK_APPLY_SCRIPT, [planId, ...names], {
    elevate: 'required', timeoutMs: 270_000, maxOutputBytes: 1_500_000,
  })
  const ok = result.code === 0 && /__SMART_AUDIT_APPLY_RC=0/.test(result.stdout || '')
  const outputTail = `${result.stdout || ''}\n${result.stderr || ''}`.replace(/__SMART_AUDIT_APPLY_RC=\d+\n?/g, '').replace(/__SMART_AUDIT_APPLY_FAILED__\n?/g, '').trim().slice(-3500)
  let restart = null
  if (ok) {
    try { restart = await detectRestartNeeds(alias) } catch { restart = null }
  }
  return {
    ok,
    error: ok ? null : explainSshFailure(result),
    outputTail,
    backupPath: `/var/backups/smart-audit/${planId}`,
    restart,
    code: result.code,
  }
}

export const APK_PREPARE_SCRIPT = `set -u
export LC_ALL=C LANG=C
if ! command -v apk >/dev/null 2>&1; then
  echo "该节点未安装 apk，无法准备依赖" >&2
  exit 90
fi
# The collectors need Python 3 and bash; ss (iproute2) feeds port/service discovery.
if ! timeout 180 apk add --no-cache python3 bash iproute2 >/dev/null 2>&1; then
  echo "安装 python3/bash/iproute2 失败，请检查 Alpine 仓库（main/community）配置" >&2
  exit 2
fi
# Optional tools: best effort; no third-party repository is added automatically.
for p in "$@"; do
  timeout 170 apk add --no-cache "$p" >/dev/null 2>&1 || true
done
for p in python3 bash iproute2 "$@"; do
  v=$(apk list --installed "$p" 2>/dev/null | head -n 1 | awk '{print $1}')
  if [ -n "$v" ]; then
    case "$v" in "$p"-*) v="\${v#"$p"-}" ;; esac
  fi
  if [ -n "$v" ]; then echo "$p=$v"; else echo "$p=missing"; fi
done
`

export async function prepareApkNodeDependencies(alias, options = {}) {
  const extras = ['lynis', 'yara', 'rkhunter']
  const result = await runRemoteScript(alias, APK_PREPARE_SCRIPT, extras, {
    elevate: 'required', timeoutMs: 330_000, maxOutputBytes: 600_000, signal: options.signal,
  })
  if (result.code !== 0) {
    const message = result.code === 90 ? '该节点未安装 apk，无法准备依赖' : explainSshFailure(result)
    return { ok: false, error: message, outputTail: `${result.stderr || ''}`.trim().slice(-2000) }
  }
  const installed = {}
  for (const line of result.stdout.split(/\r?\n/)) {
    const match = line.match(/^([A-Za-z0-9+._-]+)=(.+)$/)
    if (match) installed[match[1]] = match[2]
  }
  return { ok: true, installed, outputTail: result.stdout.trim().slice(-1500) }
}

// ---- reversible sysctl configuration remediation --------------------------
const SYSCTL_TARGET = '/etc/sysctl.d/99-smart-audit-hardening.conf'
const ALLOWED_SYSCTL = new Set(SYSCTL_CONTROLS.map((c) => c.key))
const SYSCTL_VALUE_RE = /^[0-9]{1,4}$/

export function validateSysctlSettings(settings) {
  if (!Array.isArray(settings) || settings.length === 0 || settings.length > 20) throw new Error('待应用的 sysctl 配置列表无效')
  const seen = new Set()
  return settings.map((item) => {
    const key = String(item.key || '')
    const desired = String(item.desired ?? '')
    const current = String(item.current ?? '')
    if (!ALLOWED_SYSCTL.has(key)) throw new Error(`不在允许列表中的 sysctl 配置：${key}`)
    if (!SYSCTL_VALUE_RE.test(desired) || !SYSCTL_VALUE_RE.test(current)) throw new Error('sysctl 配置值格式无效')
    if (seen.has(key)) throw new Error(`重复的 sysctl 配置：${key}`)
    seen.add(key)
    return { key, current, desired }
  })
}

export const SYSCTL_APPLY_SCRIPT = `set -u
plan_id="$1"
shift
if [ "$#" -eq 0 ]; then echo SMART_AUDIT_NO_SYSCTL >&2; exit 2; fi
target=/etc/sysctl.d/99-smart-audit-hardening.conf
d="/var/backups/smart-audit/$plan_id"
umask 077
mkdir -p "$d"
had_file=0
if [ -f "$target" ]; then
  cp -p "$target" "$d/sysctl-hardening.before"
  had_file=1
else
  : > "$d/sysctl-hardening.absent"
fi
tmp=$(mktemp)
printf '# Managed by DSH Smart Audit. Roll back from the plugin backup directory.\\n' > "$tmp"
for kv in "$@"; do
  printf '%s = %s\\n' "\${kv%%=*}" "\${kv#*=}" >> "$tmp"
done
restore() {
  if [ "$had_file" -eq 1 ]; then cp -p "$d/sysctl-hardening.before" "$target"; else rm -f "$target"; fi
  sysctl --system >/dev/null 2>&1 || true
}
if ! sysctl -p "$tmp" > "$d/sysctl-output.log" 2>&1; then
  rm -f "$tmp"
  restore
  echo "__SMART_AUDIT_CONFIG_RC=1"
  tail -c 2000 "$d/sysctl-output.log" >&2
  exit 1
fi
install -m 0644 "$tmp" "$target"
rm -f "$tmp"
rc=0
for kv in "$@"; do
  k="\${kv%%=*}"; want="\${kv#*=}"; got=$(sysctl -n "$k" 2>/dev/null || echo MISSING)
  echo "ACTUAL $k=$got"
  if [ "$got" != "$want" ]; then rc=1; fi
done
if [ "$rc" -ne 0 ]; then
  restore
  echo "__SMART_AUDIT_CONFIG_RC=1"
  exit 3
fi
echo "__SMART_AUDIT_CONFIG_RC=0"
`

export async function applySysctlHardening(alias, plan) {
  const planId = validatePlanId(plan.id)
  const settings = validateSysctlSettings(plan.settings || [])
  const args = settings.map((s) => `${s.key}=${s.desired}`)
  const result = await runRemoteScript(alias, SYSCTL_APPLY_SCRIPT, [planId, ...args], {
    elevate: 'required', timeoutMs: 70_000, maxOutputBytes: 400_000,
  })
  const ok = result.code === 0 && /__SMART_AUDIT_CONFIG_RC=0/.test(result.stdout || '')
  return {
    ok, error: ok ? null : explainSshFailure(result),
    outputTail: `${result.stdout || ''}\n${result.stderr || ''}`.replace(/__SMART_AUDIT_CONFIG_RC=\d+\n?/g, '').trim().slice(-2000),
    backupPath: `/var/backups/smart-audit/${planId}`,
  }
}

export const SYSCTL_ROLLBACK_SCRIPT = `set -u
plan_id="$1"
shift
target=/etc/sysctl.d/99-smart-audit-hardening.conf
d="/var/backups/smart-audit/$plan_id"
# Plans applied before the 0.4.4 rename may still point at the former paths.
legacy_target=/etc/sysctl.d/99-server-ctrl-hardening.conf
legacy_d="/var/backups/server-ctrl/$plan_id"
if [ ! -d "$d" ] && [ -d "$legacy_d" ]; then d="$legacy_d"; fi
if [ ! -f "$target" ] && [ -f "$legacy_target" ]; then target="$legacy_target"; fi
if [ -f "$d/sysctl-hardening.before" ]; then
  install -m 0644 "$d/sysctl-hardening.before" "$target"
elif [ -f "$d/sysctl-hardening.absent" ]; then
  rm -f "$target"
else
  echo "SMART_AUDIT_NO_CONFIG_BACKUP" >&2
  exit 4
fi
sysctl --system >/dev/null 2>&1 || true
for kv in "$@"; do
  k="\${kv%%=*}"; val="\${kv#*=}"
  sysctl -w "$k=$val" >/dev/null 2>&1 || true
done
rc=0
for kv in "$@"; do
  k="\${kv%%=*}"; want="\${kv#*=}"; got=$(sysctl -n "$k" 2>/dev/null || echo MISSING)
  echo "ACTUAL $k=$got"
  if [ "$got" != "$want" ]; then rc=1; fi
done
echo "__SMART_AUDIT_ROLLBACK_RC=$rc"
exit $rc
`

export async function rollbackSysctlHardening(alias, plan) {
  const planId = validatePlanId(plan.id)
  const settings = validateSysctlSettings(plan.settings || [])
  const result = await runRemoteScript(alias, SYSCTL_ROLLBACK_SCRIPT, [planId, ...settings.map((s) => `${s.key}=${s.current}`)], {
    elevate: 'required', timeoutMs: 60_000, maxOutputBytes: 300_000,
  })
  const ok = result.code === 0 && /__SMART_AUDIT_ROLLBACK_RC=0/.test(result.stdout || '')
  return {
    ok, error: ok ? null : explainSshFailure(result),
    outputTail: `${result.stdout || ''}\n${result.stderr || ''}`.replace(/__SMART_AUDIT_ROLLBACK_RC=\d+\n?/g, '').trim().slice(-1500),
  }
}

export { SYSCTL_TARGET }
