import { runRemoteScript, explainSshFailure } from './ssh.js'
import { normalizeSeverity, shortHash } from './findings.js'

const OSV_API = 'https://api.osv.dev/v1'
const cache = new Map()
const CACHE_TTL_MS = 30 * 60 * 1000
const CACHE_MAX = 1200

function sleep(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(new Error('aborted'))
    const timer = setTimeout(resolve, ms)
    signal?.addEventListener('abort', () => { clearTimeout(timer); reject(new Error('aborted')) }, { once: true })
  })
}

function cacheGet(key) {
  const entry = cache.get(key)
  if (!entry) return undefined
  if (Date.now() - entry.at > CACHE_TTL_MS) { cache.delete(key); return undefined }
  return entry.value
}

function cacheSet(key, value) {
  if (cache.size >= CACHE_MAX) {
    const oldest = cache.keys().next().value
    if (oldest !== undefined) cache.delete(oldest)
  }
  cache.set(key, { at: Date.now(), value })
}

async function fetchJson(url, init = {}, options = {}) {
  const { timeoutMs = 25_000, signal, attempts = 2 } = options
  let lastError
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    if (signal?.aborted) throw new Error('aborted')
    const ac = new AbortController()
    const timer = setTimeout(() => ac.abort(), timeoutMs)
    const onAbort = () => ac.abort()
    signal?.addEventListener('abort', onAbort, { once: true })
    try {
      const response = await fetch(url, {
        ...init,
        signal: ac.signal,
        headers: { 'user-agent': 'dsh-smart-audit/0.1', ...(init.headers || {}) },
      })
      if (!response.ok) {
        const text = await response.text().catch(() => '')
        const error = new Error(`OSV.dev HTTP ${response.status}${text ? `: ${text.slice(0, 120)}` : ''}`)
        error.status = response.status
        throw error
      }
      return await response.json()
    } catch (error) {
      const timedOutLocally = error.name === 'AbortError' && !signal?.aborted
      lastError = timedOutLocally ? new Error('OSV.dev 请求超时') : error
      const retryable = timedOutLocally || error.status === 429 || (error.status >= 500) || !error.status
      if (!retryable || attempt === attempts || signal?.aborted) break
      await sleep(450 * attempt, signal)
    } finally {
      clearTimeout(timer)
      signal?.removeEventListener('abort', onAbort)
    }
  }
  throw lastError || new Error('OSV.dev 请求失败')
}

async function mapLimit(items, limit, fn, signal) {
  const results = new Array(items.length)
  let next = 0
  async function worker() {
    while (true) {
      if (signal?.aborted) throw new Error('aborted')
      const index = next++
      if (index >= items.length) return
      results[index] = await fn(items[index], index)
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, () => worker()))
  return results
}

export function osvEcosystemFor(os) {
  if (!os || !os.versionId) return null
  if (os.id === 'ubuntu') return `Ubuntu:${os.versionId}`
  if (os.id === 'debian') return `Debian:${os.versionId}`
  return null
}

export async function queryOsvPackage(name, version, ecosystem, options = {}) {
  const key = `q|${ecosystem}|${name}|${version}`
  const cached = cacheGet(key)
  if (cached) return cached
  const data = await fetchJson(`${OSV_API}/query`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ version, package: { name, ecosystem } }),
  }, options)
  const value = Array.isArray(data.vulns) ? data.vulns : []
  cacheSet(key, value)
  return value
}

export async function fetchOsvVuln(id, options = {}) {
  const key = `v|${id}`
  const cached = cacheGet(key)
  if (cached) return cached
  const data = await fetchJson(`${OSV_API}/vulns/${encodeURIComponent(id)}`, {}, options)
  cacheSet(key, data)
  return data
}

function parseDpkgVersion(value) {
  let text = String(value || '').trim()
  let epoch = 0
  const colon = text.indexOf(':')
  if (colon > 0 && /^\d+$/.test(text.slice(0, colon))) {
    epoch = Number(text.slice(0, colon))
    text = text.slice(colon + 1)
  }
  let revision = ''
  const dash = text.lastIndexOf('-')
  if (dash >= 0) {
    revision = text.slice(dash + 1)
    text = text.slice(0, dash)
  }
  return { epoch, upstream: text, revision }
}

function nonDigitOrder(char) {
  if (char === '~') return -1
  if (!char) return 0
  if (/[A-Za-z]/.test(char)) return char.charCodeAt(0)
  return char.charCodeAt(0) + 256
}

function compareVersionPart(a, b) {
  let i = 0
  let j = 0
  while (i < a.length || j < b.length) {
    while ((i < a.length && !/[0-9]/.test(a[i])) || (j < b.length && !/[0-9]/.test(b[j]))) {
      const ac = i < a.length && !/[0-9]/.test(a[i]) ? nonDigitOrder(a[i]) : 0
      const bc = j < b.length && !/[0-9]/.test(b[j]) ? nonDigitOrder(b[j]) : 0
      if (ac !== bc) return ac - bc
      i += 1
      j += 1
    }
    while (a[i] === '0') i += 1
    while (b[j] === '0') j += 1
    let firstDifference = 0
    while (i < a.length && /[0-9]/.test(a[i]) && j < b.length && /[0-9]/.test(b[j])) {
      if (!firstDifference) firstDifference = a.charCodeAt(i) - b.charCodeAt(j)
      i += 1
      j += 1
    }
    if (i < a.length && /[0-9]/.test(a[i])) return 1
    if (j < b.length && /[0-9]/.test(b[j])) return -1
    if (firstDifference) return firstDifference
  }
  return 0
}

/** Debian package version comparison (epoch, upstream, revision). */
export function compareDpkgVersions(a, b) {
  const va = parseDpkgVersion(a)
  const vb = parseDpkgVersion(b)
  if (va.epoch !== vb.epoch) return va.epoch - vb.epoch
  const upstream = compareVersionPart(va.upstream, vb.upstream)
  if (upstream !== 0) return upstream
  return compareVersionPart(va.revision, vb.revision)
}

function looseCompare(a, b) {
  const partsA = String(a).split(/(\d+)/).filter(Boolean)
  const partsB = String(b).split(/(\d+)/).filter(Boolean)
  for (let i = 0; i < Math.max(partsA.length, partsB.length); i += 1) {
    const x = partsA[i] || ''
    const y = partsB[i] || ''
    if (/^\d+$/.test(x) && /^\d+$/.test(y)) {
      const n = Number(x) - Number(y)
      if (n !== 0) return n
    } else if (x !== y) return x < y ? -1 : 1
  }
  return 0
}

function ecosystemMatches(actual, wanted) {
  if (!actual || !wanted) return false
  if (actual === wanted) return true
  if (wanted.startsWith('Ubuntu:')) {
    const release = wanted.slice('Ubuntu:'.length)
    const escaped = release.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    return new RegExp(`^Ubuntu:(?:Pro:)?${escaped}(?::|$)`).test(actual)
  }
  if (wanted.startsWith('Debian:')) {
    const release = wanted.slice('Debian:'.length)
    const escaped = release.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    return new RegExp(`^Debian:${escaped}(?::|$)`).test(actual)
  }
  // RPM-family / Alpine / SUSE ecosystems: exact match, or a sub-ecosystem
  // of the queried series (e.g. Red Hat:...::baseos under Red Hat:...).
  for (const prefix of ['Red Hat:', 'Rocky Linux:', 'AlmaLinux:', 'Alpine:', 'SUSE:', 'openSUSE:', 'openEuler:']) {
    if (wanted.startsWith(prefix)) return actual === wanted || actual.startsWith(`${wanted}::`)
  }
  return false
}

const MAVEN_QUALIFIERS = {
  alpha: 0, a: 0, beta: 1, b: 1, milestone: 2, m: 2, rc: 3, cr: 3,
  snapshot: 4, '': 6, final: 6, ga: 6, release: 6, sp: 7,
}

function mavenTokens(value) {
  const text = String(value || '').trim().replace(/^v/i, '')
  const tokens = []
  for (const chunk of text.split(/[.\-_+]/)) {
    const parts = chunk.match(/\d+|[A-Za-z]+/g)
    if (!parts) continue
    for (const part of parts) tokens.push(/^\d+$/.test(part) ? Number(part) : part.toLowerCase())
  }
  return tokens
}

function mavenRank(token) {
  return Object.hasOwn(MAVEN_QUALIFIERS, token) ? MAVEN_QUALIFIERS[token] : 5
}

/**
 * Compare Maven-style versions well enough to choose a fixed version above an
 * installed one (numeric segments, common qualifier ordering).
 */
export function compareMavenVersions(a, b) {
  const ta = mavenTokens(a)
  const tb = mavenTokens(b)
  const length = Math.max(ta.length, tb.length)
  for (let i = 0; i < length; i += 1) {
    const x = ta[i]
    const y = tb[i]
    if (x === undefined && y === undefined) return 0
    if (x === undefined || y === undefined) {
      const other = x === undefined ? y : x
      const sign = x === undefined ? 1 : -1
      if (typeof other === 'number') {
        if (other === 0) continue
        return other > 0 ? -sign : sign
      }
      const rank = mavenRank(other)
      if (rank < 6) return sign
      if (rank > 6) return -sign
      continue
    }
    if (typeof x === 'number' && typeof y === 'number') {
      if (x !== y) return x > y ? 1 : -1
      continue
    }
    if (typeof x === 'number') return 1
    if (typeof y === 'number') return -1
    const rx = mavenRank(x)
    const ry = mavenRank(y)
    if (rx !== ry) return rx > ry ? 1 : -1
    if (x !== y) {
      const bothKnown = Object.hasOwn(MAVEN_QUALIFIERS, x) && Object.hasOwn(MAVEN_QUALIFIERS, y)
      if (!bothKnown) return x > y ? 1 : -1
    }
  }
  return 0
}

/**
 * Return a fix version for the affected entry that matched this release.
 * OSV entries can contain many release-specific ranges; only the matching
 * release's range is consulted.
 */

// ---- RPM EVR version comparison (0.4.0, WP3) -----------------------------
/** Parse an RPM EVR string: [epoch:]version[-release]. */
export function parseRpmEvr(value) {
  let text = String(value ?? '').trim()
  let epoch = 0
  const colon = text.indexOf(':')
  if (colon > 0 && /^\d+$/.test(text.slice(0, colon))) {
    epoch = Number(text.slice(0, colon))
    text = text.slice(colon + 1)
  }
  let release = ''
  const dash = text.lastIndexOf('-')
  if (dash > 0) {
    release = text.slice(dash + 1)
    text = text.slice(0, dash)
  }
  return { epoch, version: text, release }
}

function rpmvercmp(one, two) {
  if (one === two) return 0
  const isDigit = (c) => c >= '0' && c <= '9'
  const isAlpha = (c) => (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
  const isAlnum = (c) => isDigit(c) || isAlpha(c)
  let i = 0
  let j = 0
  while (i < one.length || j < two.length) {
    while (i < one.length && !isAlnum(one[i]) && one[i] !== '~' && one[i] !== '^') i += 1
    while (j < two.length && !isAlnum(two[j]) && two[j] !== '~' && two[j] !== '^') j += 1
    const aTilde = i < one.length && one[i] === '~'
    const bTilde = j < two.length && two[j] === '~'
    if (aTilde || bTilde) {
      if (!aTilde) return 1
      if (!bTilde) return -1
      i += 1; j += 1
      continue
    }
    const aCaret = i < one.length && one[i] === '^'
    const bCaret = j < two.length && two[j] === '^'
    if (aCaret || bCaret) {
      if (i >= one.length) return -1
      if (j >= two.length) return 1
      if (!aCaret) return 1
      if (!bCaret) return -1
      i += 1; j += 1
      continue
    }
    const aEnd = i >= one.length
    const bEnd = j >= two.length
    if (aEnd || bEnd) {
      if (aEnd && bEnd) return 0
      return aEnd ? -1 : 1
    }
    const aDigit = isDigit(one[i])
    const bDigit = isDigit(two[j])
    if (aDigit !== bDigit) return aDigit ? 1 : -1
    if (aDigit) {
      let ai = i
      while (ai < one.length && isDigit(one[ai])) ai += 1
      let bj = j
      while (bj < two.length && isDigit(two[bj])) bj += 1
      const as = one.slice(i, ai).replace(/^0+/, '')
      const bs = two.slice(j, bj).replace(/^0+/, '')
      if (as.length !== bs.length) return as.length > bs.length ? 1 : -1
      if (as !== bs) return as > bs ? 1 : -1
      i = ai; j = bj
    } else {
      let ai = i
      while (ai < one.length && isAlpha(one[ai])) ai += 1
      let bj = j
      while (bj < two.length && isAlpha(two[bj])) bj += 1
      const as = one.slice(i, ai)
      const bs = two.slice(j, bj)
      if (as !== bs) return as > bs ? 1 : -1
      i = ai; j = bj
    }
  }
  return 0
}

/** Compare two RPM EVR strings using rpmvercmp semantics (epoch, ~, ^). */
export function compareRpmVersions(a, b) {
  const va = parseRpmEvr(a)
  const vb = parseRpmEvr(b)
  if (va.epoch !== vb.epoch) return va.epoch > vb.epoch ? 1 : -1
  const version = rpmvercmp(va.version, vb.version)
  if (version !== 0) return version
  return rpmvercmp(va.release, vb.release)
}

function formatRpmEvr(epoch, version, release) {
  const evr = release ? `${version}-${release}` : String(version || '')
  return epoch && Number(epoch) > 0 ? `${epoch}:${evr}` : evr
}

export function pickFixedVersion(vuln, wantedEcosystem, installedVersion, options = {}) {
  const { debianStyle = false, rpmStyle = false, apkStyle = false, packageName = null } = options
  const mavenStyle = wantedEcosystem === 'Maven' && !debianStyle
  const candidates = []
  for (const affected of vuln?.affected || []) {
    const pkg = affected.package || {}
    if (!ecosystemMatches(pkg.ecosystem, wantedEcosystem)) continue
    if (packageName && pkg.name && pkg.name !== packageName) continue
    const pro = String(pkg.ecosystem || '').startsWith('Ubuntu:Pro:')
    for (const range of affected.ranges || []) {
      if (range.type !== 'ECOSYSTEM') continue
      for (const event of range.events || []) {
        if (!event.fixed) continue
        const fixed = String(event.fixed)
        const after = apkStyle
          ? compareApkVersions(fixed, installedVersion) > 0
          : rpmStyle
          ? compareRpmVersions(fixed, installedVersion) > 0
          : debianStyle
            ? compareDpkgVersions(fixed, installedVersion) > 0
            : mavenStyle
              ? compareMavenVersions(fixed, installedVersion) > 0
              : looseCompare(fixed, installedVersion) !== 0
        if (after) candidates.push({ version: fixed, pro })
      }
    }
  }
  if (candidates.length === 0) return { fixedVersion: null, viaPro: false }
  const standard = candidates.filter((x) => !x.pro)
  const pool = standard.length ? standard : candidates
  pool.sort((a, b) => apkStyle
    ? compareApkVersions(a.version, b.version)
    : rpmStyle
    ? compareRpmVersions(a.version, b.version)
    : debianStyle
      ? compareDpkgVersions(a.version, b.version)
      : mavenStyle ? compareMavenVersions(a.version, b.version) : looseCompare(a.version, b.version))
  return { fixedVersion: pool[0].version, viaPro: !standard.length }
}

function cvssV3Score(vector) {
  const metrics = {}
  for (const part of String(vector).replace(/^CVSS:3\.[01]\//, '').split('/')) {
    const [k, v] = part.split(':')
    if (k) metrics[k] = v
  }
  const av = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[metrics.AV]
  const ac = { L: 0.77, H: 0.44 }[metrics.AC]
  const ui = { N: 0.85, R: 0.62 }[metrics.UI]
  const prMap = metrics.S === 'C' ? { N: 0.85, L: 0.68, H: 0.5 } : { N: 0.85, L: 0.62, H: 0.27 }
  const pr = prMap[metrics.PR]
  const cia = { H: 0.56, L: 0.22, N: 0 }
  const c = cia[metrics.C]
  const i = cia[metrics.I]
  const a = cia[metrics.A]
  if ([av, ac, ui, pr, c, i, a].some((v) => typeof v !== 'number')) return null
  const iss = 1 - (1 - c) * (1 - i) * (1 - a)
  const impact = metrics.S === 'C'
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss
  if (impact <= 0) return 0
  const exploitability = 8.22 * av * ac * pr * ui
  const raw = metrics.S === 'C' ? Math.min(1.08 * (impact + exploitability), 10) : Math.min(impact + exploitability, 10)
  return Math.ceil(raw * 10) / 10
}

function severityFromScore(score) {
  if (score === null || score === undefined || Number.isNaN(score)) return 'unknown'
  if (score >= 9) return 'critical'
  if (score >= 7) return 'high'
  if (score >= 4) return 'medium'
  if (score > 0) return 'low'
  return 'unknown'
}

function estimateV4(vector) {
  const metrics = {}
  for (const part of String(vector).replace(/^CVSS:4\.0\//, '').split('/')) {
    const [k, v] = part.split(':')
    if (k) metrics[k] = v
  }
  const highImpact = ['VC', 'VI', 'VA'].filter((k) => metrics[k] === 'H').length
  if (metrics.AV === 'N') {
    if (highImpact >= 3) return 'critical'
    if (highImpact === 2) return 'high'
    if (highImpact === 1) return 'medium'
    return metrics.AT === 'P' || metrics.UI === 'P' ? 'low' : 'medium'
  }
  if (metrics.AV === 'L' || metrics.AV === 'A') return highImpact ? 'high' : 'medium'
  return highImpact ? 'medium' : 'low'
}

export function extractSeverity(vuln) {
  const labels = []
  let cvss3 = null
  let v4 = null
  for (const sev of vuln?.severity || []) {
    if (sev.type === 'Ubuntu' || sev.type === 'Debian') {
      const lower = String(sev.score || '').toLowerCase()
      labels.push({ label: lower === 'negligible' ? 'low' : normalizeSeverity(lower), source: sev.type })
    } else if (sev.type === 'CVSS_V3') {
      const score = cvssV3Score(sev.score)
      if (score !== null) cvss3 = { score, vector: sev.score }
    } else if (sev.type === 'CVSS_V4') v4 = sev.score
  }
  const preferred = labels.find((x) => x.source === 'Ubuntu') || labels.find((x) => x.source === 'Debian')
  if (preferred && preferred.label !== 'unknown') {
    return { severity: preferred.label, basis: `${preferred.source} 严重级别`, vector: null }
  }
  if (cvss3) return { severity: severityFromScore(cvss3.score), basis: `CVSS v3 基础分 ${cvss3.score}`, vector: cvss3.vector }
  if (v4) return { severity: estimateV4(v4), basis: '按 CVSS v4 向量定性估算', vector: v4, estimated: true }
  return { severity: 'unknown', basis: '数据源未提供可解释的严重级别', vector: null }
}

export function displayCve(vuln) {
  const candidates = [...(vuln?.aliases || []), ...(vuln?.upstream || []), vuln?.id || '']
  const fromList = candidates.find((x) => /^CVE-\d{4}-\d{4,}$/.test(String(x)))
  if (fromList) return fromList
  const stripped = String(vuln?.id || '').replace(/^(UBUNTU|DEBIAN|OSV|GHSA)-/, '')
  return /^CVE-\d{4}-\d{4,}$/.test(stripped) ? stripped : String(vuln?.id || '安全公告')
}

function firstLine(text, limit = 180) {
  const line = String(text || '').split(/\r?\n/).map((x) => x.trim()).find(Boolean) || ''
  return line.length > limit ? `${line.slice(0, limit - 1)}…` : line
}

function clip(text, limit = 1600) {
  const value = String(text || '').trim()
  return value.length > limit ? `${value.slice(0, limit - 1)}…` : value
}

export function vulnLinks(vuln) {
  const links = []
  const seen = new Set()
  for (const ref of vuln?.references || []) {
    if (!ref?.url || seen.has(ref.url) || !/^https?:\/\//.test(ref.url)) continue
    seen.add(ref.url)
    links.push({ label: ref.type === 'ADVISORY' ? '官方公告' : ref.type === 'REPORT' ? '漏洞详情' : (ref.type || '参考链接'), url: ref.url })
    if (links.length >= 5) break
  }
  return links
}

function truncateMessage(text) {
  const max = 320
  const clean = String(text || '').replace(/\x1b\[[0-9;]*m/g, '').trim()
  return clean.length > max ? `${clean.slice(0, max - 1)}…` : clean
}

export function parseDebsecanDetail(text) {
  const blocks = []
  let current = null
  for (const rawLine of String(text || '').split(/\r?\n/)) {
    const line = rawLine.replace(/\s+$/, '')
    const heading = line.match(/^(CVE-\d{4}-\d{4,})\b/)
    if (heading) {
      if (current) blocks.push(current)
      current = {
        cve: heading[1], description: [], installedPackage: null, installedVersion: null,
        sourcePackage: null, sourceVersion: null, fixedVersion: null, fixedSource: null,
        branchVersion: null, branchSource: null,
      }
      continue
    }
    if (!current) continue
    if (!line.trim()) continue
    const trimmed = line.trim()
    let match = trimmed.match(/^installed:\s+(\S+)\s+(\S+)/)
    if (match) { current.installedPackage = match[1]; current.installedVersion = match[2]; continue }
    match = trimmed.match(/^\(built from\s+(\S+)\s+(\S+)\)/)
    if (match) { current.sourcePackage = match[1]; current.sourceVersion = match[2]; continue }
    match = trimmed.match(/^fixed on branch:\s+(\S+)\s+(\S+)/)
    if (match) {
      // A tracker entry can list several branches (e.g. bookworm first, then
      // trixie). debsecan emits the selected suite's branch first; keep that
      // one instead of picking a version from a newer Debian release.
      if (!current.branchVersion) {
        current.branchSource = match[1]
        current.branchVersion = match[2]
      }
      continue
    }
    match = trimmed.match(/^fixed in (?:stable|testing|unstable|experimental|oldstable):\s+(\S+)\s+(\S+)/)
    if (match) {
      if (!current.fixedVersion && !current.fixedSource) { current.fixedSource = match[1]; current.fixedVersion = match[2] }
      continue
    }
    if (/^(fix is available|fixed by|not fixed|no fix|fixed in .*:)/.test(trimmed)) continue
    if (!current.installedPackage) current.description.push(trimmed)
  }
  if (current) blocks.push(current)
  for (const block of blocks) {
    if (block.branchVersion) {
      block.fixedVersion = block.branchVersion
      block.fixedSource = block.branchSource
    }
  }
  return blocks.filter((x) => x.cve && x.fixedVersion)
}

const DEBSECAN_SCRIPT = `set -u
if ! command -v debsecan >/dev/null 2>&1; then
  echo "SMART_AUDIT_MISSING_TOOL:debsecan" >&2
  exit 87
fi
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
timeout 90 debsecan --suite "$1" --only-fixed --format detail > "$d/fixed" 2> "$d/err"
rc1=$?
if [ $rc1 -ne 0 ]; then
  cat "$d/err" >&2
  exit $rc1
fi
timeout 90 debsecan --suite "$1" --format simple > "$d/all" 2>> "$d/err"
rc2=$?
if [ $rc2 -ne 0 ]; then
  cat "$d/err" >&2
  exit $rc2
fi
cat "$d/fixed"
printf '\\n__SMART_AUDIT_ALL_COUNT__=%s\\n' "$(wc -l < "$d/all")"
`

export async function scanDebsecan(alias, osInfo, factsPackages, options = {}) {
  if (osInfo?.id !== 'debian') return { skipped: true, findings: [], engine: 'debsecan', unavailableReason: '仅 Debian 使用 debsecan' }
  const suite = osInfo.codename || osInfo.versionId
  if (!/^[A-Za-z0-9._-]+$/.test(String(suite || ''))) return { ok: false, error: '无法识别 Debian 套件版本' }
  const result = await runRemoteScript(alias, DEBSECAN_SCRIPT, [suite], {
    elevate: 'none',
    timeoutMs: 200_000,
    maxOutputBytes: 2_500_000,
    signal: options.signal,
  })
  if (result.code !== 0) {
    const missing = /SMART_AUDIT_MISSING_TOOL:debsecan/.test(result.stderr || '')
    return { ok: false, missing: missing ? ['debsecan'] : [], error: missing ? '节点未安装 debsecan' : explainSshFailure(result) }
  }
  const markerIndex = result.stdout.lastIndexOf('__SMART_AUDIT_ALL_COUNT__=')
  const detailText = markerIndex >= 0 ? result.stdout.slice(0, markerIndex) : result.stdout
  const countMatch = result.stdout.slice(markerIndex).match(/__SMART_AUDIT_ALL_COUNT__=(\d+)/)
  const allCount = countMatch ? Number(countMatch[1]) : 0
  const records = parseDebsecanDetail(detailText)
  const uniqueCves = [...new Set(records.map((x) => x.cve))]
  const metadata = await mapLimit(uniqueCves, 4, async (cve) => {
    try { return await fetchOsvVuln(cve, { signal: options.signal }) } catch { return null }
  }, options.signal)
  const metaByCve = new Map(uniqueCves.map((cve, index) => [cve, metadata[index]]))
  const findings = []
  const seen = new Set()
  for (const record of records) {
    if (seen.has(record.cve)) continue
    seen.add(record.cve)
    const meta = metaByCve.get(record.cve)
    const affected = (factsPackages || []).filter((p) => p.source === (record.sourcePackage || record.fixedSource)).map((p) => p.name)
    const binaries = [...new Set(affected.length ? affected : [record.installedPackage])]
    const sev = meta ? extractSeverity(meta) : { severity: 'unknown', basis: '数据源未提供严重级别', vector: null }
    const summary = firstLine(meta?.summary || (meta?.details || record.description.join(' '))) || 'Debian 安全公告中的漏洞'
    const links = [{ label: 'Debian 安全跟踪器', url: `https://security-tracker.debian.org/tracker/${record.cve}` }, ...(meta ? vulnLinks(meta) : [])]
    findings.push({
      engine: 'debsecan',
      category: 'vulnerability',
      severity: sev.severity,
      severityBasis: sev.basis,
      severityEstimated: sev.estimated === true,
      cvssVector: sev.vector || null,
      fingerprint: `debsecan|${record.cve}|${record.sourcePackage || record.fixedSource}`,
      cve: record.cve,
      title: `${record.cve} · ${summary}`,
      detail: clip(meta?.details || record.description.join(' ')),
      evidence: `已安装 ${record.installedPackage} ${record.installedVersion}；发行版安全更新版本 ${record.fixedVersion}${record.fixedSource ? `（源包 ${record.fixedSource}）` : ''}`,
      package: record.installedPackage,
      installedVersion: record.installedVersion,
      fixedVersion: record.fixedVersion,
      links: links.slice(0, 6),
      remediation: {
        kind: 'package', manager: 'apt',
        sourcePackage: record.sourcePackage || record.fixedSource,
        binaryPackages: binaries,
        fixedVersion: record.fixedVersion,
      },
      references: links,
    })
  }
  return { ok: true, engine: 'debsecan', findings, fixedCount: findings.length, unfixedCount: Math.max(0, allCount - findings.length), allCount }
}

// ---- Ubuntu Security Notices enrichment for very large source packages -----
const UBUNTU_NOTICES_API = 'https://ubuntu.com/security/notices'
const USN_BROWSER_UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36 SmartAudit/0.2'
const USN_TTL_MS = 6 * 3600 * 1000
const USN_NEGATIVE_TTL_MS = 60 * 60 * 1000
const USN_MAX_PAGES = 20
const USN_PAGE_SIZE = 20
const USN_ELIGIBLE_RE = /^(?:linux(?:-aws|-azure|-gcp|-oracle|-raspi|-meta)?|gcc-\d+)$/
const usnLookupCache = new Map()

function normalizeUsnVersion(value) {
  return String(value || '').trim().replace(/^\d+:/, '')
}

async function fetchUbuntuJson(url, options = {}) {
  const timeoutMs = options.timeoutMs || 25_000
  const ac = new AbortController()
  const timer = setTimeout(() => ac.abort(), timeoutMs)
  const onAbort = () => ac.abort()
  if (options.signal) {
    if (options.signal.aborted) ac.abort()
    else options.signal.addEventListener('abort', onAbort, { once: true })
  }
  try {
    const response = await fetch(url, {
      headers: { 'user-agent': USN_BROWSER_UA, accept: 'application/json' },
      signal: ac.signal,
    })
    if (!response.ok) throw new Error(`Ubuntu 安全公告接口 HTTP ${response.status}`)
    return await response.json()
  } finally {
    clearTimeout(timer)
    options.signal?.removeEventListener('abort', onAbort)
  }
}

async function fetchUsnPage(release, offset, options = {}) {
  const url = `${UBUNTU_NOTICES_API}.json?release=${encodeURIComponent(release)}&limit=${USN_PAGE_SIZE}&offset=${offset}`
  const data = await fetchUbuntuJson(url, { timeoutMs: 25_000, signal: options.signal })
  return Array.isArray(data.notices) ? data.notices : []
}

/**
 * Find Ubuntu Security Notices whose noble source-package version equals the
 * node's installable apt candidate. Only the first 400 recent notices are
 * scanned, and results are cached so this normally costs nothing after the
 * first scan. Unmatched packages keep the update-only fallback.
 */
async function findUsnNotices(entries, release, options = {}) {
  const targets = []
  const found = new Map()
  const now = Date.now()
  for (const entry of entries) {
    if (!entry.candidateVersion) continue
    if (!USN_ELIGIBLE_RE.test(entry.source)) continue
    const key = `${release}|${entry.source}|${entry.candidateVersion}`
    const cached = usnLookupCache.get(key)
    const ttl = cached?.notices?.length ? USN_TTL_MS : USN_NEGATIVE_TTL_MS
    if (cached && now - cached.at < ttl) {
      found.set(key, cached.notices)
      continue
    }
    targets.push({ key, source: entry.source, candidateVersion: entry.candidateVersion })
  }
  const pageErrors = []
  if (targets.length === 0) return { found, pageErrors, fetchedPages: 0 }
  const wantedNoticeKeys = new Map()
  for (const target of targets) {
    // linux-meta delivers the running kernel; Ubuntu publishes its fixes in
    // the linux source-package notice with the same version.
    const noticeName = target.source === 'linux-meta' ? 'linux' : target.source
    wantedNoticeKeys.set(`${noticeName}|${normalizeUsnVersion(target.candidateVersion)}`, target.key)
  }
  let fetchedPages = 0
  for (let batch = 0; batch < USN_MAX_PAGES / 4; batch += 1) {
    const pending = targets.filter((t) => !(found.get(t.key) && found.get(t.key).length))
    if (pending.length === 0) break
    const offsets = [0, 1, 2, 3]
      .map((i) => (batch * 4 + i) * USN_PAGE_SIZE)
      .filter((offset) => offset < USN_MAX_PAGES * USN_PAGE_SIZE)
    const pages = await mapLimit(offsets, 4, async (offset) => {
      try {
        const notices = await fetchUsnPage(release, offset, { signal: options.signal })
        fetchedPages += 1
        return notices
      } catch (error) {
        if (options.signal?.aborted) throw error
        pageErrors.push(error?.message || String(error))
        return []
      }
    }, options.signal)
    for (const notices of pages) {
      for (const notice of notices) {
        const releasePackages = notice?.release_packages?.[release]
        if (!Array.isArray(releasePackages)) continue
        for (const pkg of releasePackages) {
          if (!pkg?.is_source || !pkg?.name || !pkg?.version) continue
          const key = `${pkg.name}|${normalizeUsnVersion(pkg.version)}`
          const targetKey = wantedNoticeKeys.get(key)
          if (!targetKey) continue
          const cvesIds = Array.isArray(notice.cves_ids)
            ? notice.cves_ids
            : Array.isArray(notice.cves) ? notice.cves.map((c) => c?.id).filter(Boolean) : []
          const item = {
            id: notice.id, title: notice.title || notice.id, published: notice.published || null,
            cvesIds, version: pkg.version,
          }
          if (!found.has(targetKey)) found.set(targetKey, [])
          const list = found.get(targetKey)
          if (cvesIds.length && !list.some((x) => x.id === item.id)) list.push(item)
        }
      }
    }
  }
  for (const target of targets) {
    const notices = found.get(target.key) || []
    found.set(target.key, notices)
    if (notices.length || pageErrors.length === 0) {
      usnLookupCache.set(target.key, { at: Date.now(), notices })
    }
  }
  return { found, pageErrors, fetchedPages }
}

async function buildUsnFindings(entry, notices, upgradeBinaries, candidateVersion, ecosystem, options = {}) {
  const seenCves = new Set()
  const cveIds = []
  for (const notice of notices) {
    for (const cve of notice.cvesIds || []) {
      if (!cve || seenCves.has(cve)) continue
      seenCves.add(cve)
      cveIds.push(cve)
      if (cveIds.length >= 120) break
    }
    if (cveIds.length >= 120) break
  }
  if (cveIds.length === 0) return []
  const details = await mapLimit(cveIds, 5, async (cve) => {
    try {
      return await fetchOsvVuln(`UBUNTU-${cve}`, { signal: options.signal })
    } catch {
      try { return await fetchOsvVuln(cve, { signal: options.signal }) } catch { return null }
    }
  }, options.signal)
  const usnIds = [...new Set(notices.map((n) => n.id))]
  const usnTitle = notices[0]?.title || 'Ubuntu 安全公告'
  const noticeDate = notices[0]?.published ? String(notices[0].published).slice(0, 10) : null
  const findings = []
  for (let index = 0; index < cveIds.length; index += 1) {
    const cve = cveIds[index]
    const detail = details[index]
    const sev = detail ? extractSeverity(detail) : { severity: 'unknown', basis: 'OSV 暂未返回该 CVE 的元数据', vector: null }
    const summary = detail
      ? (firstLine(detail.summary || detail.details || '') || usnTitle)
      : usnTitle
    const links = notices.map((n) => ({ label: `Ubuntu 安全公告 ${n.id}`, url: `https://ubuntu.com/security/notices/${n.id}` }))
    for (const link of detail ? vulnLinks(detail) : []) {
      if (!links.some((x) => x.url === link.url)) links.push(link)
    }
    findings.push({
      engine: 'osv',
      category: 'vulnerability',
      severity: sev.severity,
      severityBasis: sev.basis,
      severityEstimated: sev.estimated === true,
      cvssVector: sev.vector || null,
      fingerprint: `osv-ubuntu|${entry.source}|${cve}`,
      cve,
      title: `${cve} · ${summary}`,
      detail: clip(detail?.details || notices.map((n) => `${n.id} ${n.title}`).join('；')),
      evidence: `已安装源包 ${entry.source} ${entry.version}；Ubuntu 安全公告 ${usnIds.join('、')}${noticeDate ? `（${noticeDate}）` : ''}给出的修复版本 ${candidateVersion}；待升级二进制包：${upgradeBinaries.join('、')}`,
      package: entry.source,
      installedVersion: entry.version,
      fixedVersion: candidateVersion,
      links: links.slice(0, 6),
      usnIds,
      remediation: {
        kind: 'package', manager: 'apt', sourcePackage: entry.source, binaryPackages: upgradeBinaries, fixedVersion: candidateVersion,
      },
    })
  }
  return findings
}

export async function scanOsvUbuntu(osInfo, factsPackages, options = {}) {
  if (osInfo?.id !== 'ubuntu') return { skipped: true, findings: [], engine: 'osv', unavailableReason: '仅 Ubuntu 使用 OSV 发行版数据' }
  const ecosystem = osvEcosystemFor(osInfo)
  if (!ecosystem) return { ok: false, engine: 'osv', error: '无法识别 Ubuntu 发行版版本' }
  const groups = new Map()
  for (const pkg of factsPackages || []) {
    const key = `${pkg.source}\u0000${pkg.sourceVersion}`
    if (!groups.has(key)) groups.set(key, { source: pkg.source, version: pkg.sourceVersion, binaries: [] })
    groups.get(key).binaries.push(pkg.name)
  }
  const allEntries = [...groups.values()]
  const upgradableMap = new Map()
  for (const item of Array.isArray(options.upgradable) ? options.upgradable : []) {
    if (item?.name) upgradableMap.set(item.name, item.candidateVersion || null)
  }
  if (upgradableMap.size === 0 && Array.isArray(options.upgradablePackages)) {
    for (const name of options.upgradablePackages) upgradableMap.set(name, null)
  }
  // Only packages with an installable apt upgrade can yield an actionable OS
  // finding. This keeps Ubuntu scans bounded (roughly 100–200 requests rather
  // than one per installed source package) and avoids flooding OSV.dev.
  const entries = upgradableMap.size
    ? allEntries.filter((entry) => entry.binaries.some((name) => upgradableMap.has(name)))
    : allEntries
  const makeUpdateFinding = (entry, reason) => {
    const upgrades = []
    for (const name of entry.binaries) {
      if (!upgradableMap.has(name)) continue
      const candidate = upgradableMap.get(name)
      upgrades.push({ name, candidateVersion: candidate || null })
    }
    if (upgrades.length === 0) return null
    const binaryPackages = [...new Set(upgrades.map((x) => x.name))]
    const versions = [...new Set(upgrades.map((x) => x.candidateVersion).filter(Boolean))].sort(compareDpkgVersions)
    const topVersion = versions.at(-1) || null
    const signature = binaryPackages.map((name) => `${name}=${upgradableMap.get(name) || 'candidate'}`).join(',')
    const reasonText = reason === 'heavy'
      ? '该源包体积较大，OSV.dev 的全量 CVE 明细查询耗时过长，本次按节点可用的软件包更新提示列出'
      : `OSV.dev 明细查询未在时限内完成（${reason}），本次按节点可用的软件包更新提示列出`
    return {
      engine: 'osv',
      category: 'vulnerability',
      severity: 'unknown',
      severityBasis: '按可用更新提示列出，未完成逐条 CVE 匹配',
      severityEstimated: false,
      cvssVector: null,
      fingerprint: `osv-update|${entry.source}|${entry.version}|${shortHash(signature, 10)}`,
      cve: null,
      title: `可用的发行版更新 · ${entry.source}`,
      detail: `${reasonText}。这不等同于完整 CVE 清单；请在人工确认后安装可用更新，并按需重启相关服务或主机。`,
      evidence: `已安装源包 ${entry.source} ${entry.version}；可升级：${upgrades.map((x) => `${x.name}${x.candidateVersion ? ` → ${x.candidateVersion}` : ''}`).join('、')}`,
      package: entry.source,
      installedVersion: entry.version,
      fixedVersion: topVersion,
      links: [{ label: 'Ubuntu 安全公告', url: 'https://ubuntu.com/security/notices' }],
      remediation: {
        kind: 'package', manager: 'apt', sourcePackage: entry.source, binaryPackages, fixedVersion: topVersion,
      },
    }
  }

  // OSV's full query for very large source packages (kernel, GCC) can take
  // minutes and return a multi-megabyte body. Their actionable security
  // signal is the available apt update; represent that directly instead of
  // losing the whole vulnerability step to a timeout.
  const isHeavy = (source) => /^(?:linux(?:$|-)|gcc-\d+$)/.test(source)
  const directEntries = entries.filter((entry) => !isHeavy(entry.source))
  const heavyEntries = entries.filter((entry) => isHeavy(entry.source))
  const heavyWithCandidate = heavyEntries.map((entry) => {
    const upgrades = []
    for (const name of entry.binaries) {
      if (!upgradableMap.has(name)) continue
      upgrades.push({ name, candidateVersion: upgradableMap.get(name) || null })
    }
    const candidates = [...new Set(upgrades.map((x) => x.candidateVersion).filter(Boolean))].sort(compareDpkgVersions)
    return { entry, upgrades, candidateVersion: candidates.at(-1) || null }
  })
  const kernelMetaCandidates = new Set(heavyWithCandidate
    .filter((x) => x.entry.source === 'linux-meta' && x.candidateVersion)
    .map((x) => x.candidateVersion))
  const usnTargets = heavyWithCandidate.filter((x) =>
    USN_ELIGIBLE_RE.test(x.entry.source)
    && x.candidateVersion
    && !(x.entry.source === 'linux' && kernelMetaCandidates.has(x.candidateVersion)))
  const usnRelease = osInfo.codename || ({ '24.04': 'noble', '22.04': 'jammy', '20.04': 'focal' }[osInfo.versionId] || null)
  let usnFound = new Map()
  let usnPageErrors = []
  let usnFetchedPages = 0
  if (usnRelease && usnTargets.length) {
    const lookup = await findUsnNotices(
      usnTargets.map((x) => ({ source: x.entry.source, candidateVersion: x.candidateVersion })),
      usnRelease,
      { signal: options.signal },
    )
    usnFound = lookup.found
    usnPageErrors = lookup.pageErrors
    usnFetchedPages = lookup.fetchedPages
  }
  const queryResults = await mapLimit(directEntries, 6, async (entry) => {
    try {
      const vulns = await queryOsvPackage(entry.source, entry.version, ecosystem, { signal: options.signal })
      return { entry, vulns }
    } catch (error) {
      if (options.signal?.aborted) throw error
      return { entry, vulns: [], error: error?.message || String(error) }
    }
  }, options.signal)
  const findings = []
  const seen = new Set()
  let unfixedCount = 0
  let unfixedHighCount = 0
  let fallbackCount = 0
  let usnEnrichedCount = 0
  const queryErrors = []
  for (const { entry, upgrades, candidateVersion } of heavyWithCandidate) {
    const binaryPackages = [...new Set(upgrades.map((x) => x.name))]
    const notices = candidateVersion && usnRelease ? (usnFound.get(`${usnRelease}|${entry.source}|${candidateVersion}`) || []) : []
    let usnFindings = []
    if (notices.length && binaryPackages.length) {
      usnFindings = await buildUsnFindings(entry, notices, binaryPackages, candidateVersion, ecosystem, { signal: options.signal })
    }
    if (usnFindings.length) {
      findings.push(...usnFindings)
      usnEnrichedCount += 1
      for (const f of usnFindings) if (f.cve) seen.add(`${entry.source}|${f.cve}`)
    } else {
      const finding = makeUpdateFinding(entry, 'heavy')
      if (finding) { findings.push(finding); fallbackCount += 1 }
    }
  }
  for (const { entry, vulns, error } of queryResults) {
    if (error) {
      const finding = makeUpdateFinding(entry, error.slice(0, 90))
      if (finding) { findings.push(finding); fallbackCount += 1 }
      else queryErrors.push(`${entry.source}: ${error}`)
      continue
    }
    for (const vuln of vulns) {
      const cve = displayCve(vuln)
      const key = `${entry.source}|${cve}`
      if (seen.has(key)) continue
      seen.add(key)
      const fixed = pickFixedVersion(vuln, ecosystem, entry.version, { debianStyle: true, packageName: entry.source })
      const sev = extractSeverity(vuln)
      if (!fixed.fixedVersion) {
        unfixedCount += 1
        if (sev.severity === 'high' || sev.severity === 'critical') unfixedHighCount += 1
        continue
      }
      const binaries = [...new Set(entry.binaries)]
      const summary = firstLine(vuln.summary || vuln.details || vuln.id) || cve
      const requiresPro = fixed.viaPro
      findings.push({
        engine: 'osv',
        category: 'vulnerability',
        severity: sev.severity,
        severityBasis: sev.basis,
        severityEstimated: sev.estimated === true,
        cvssVector: sev.vector || null,
        fingerprint: `osv-ubuntu|${entry.source}|${cve}`,
        cve,
        title: `${cve} · ${summary}`,
        detail: clip(vuln.details),
        evidence: `源包 ${entry.source} ${entry.version}（已安装：${binaries.join('、')}）；${fixed.fixedVersion ? `OSV 给出的修复版本 ${fixed.fixedVersion}${requiresPro ? '（仅 Pro/ESM 范围）' : ''}` : '暂未找到发行版修复版本'}`,
        package: entry.source,
        installedVersion: entry.version,
        fixedVersion: fixed.fixedVersion,
        links: vulnLinks(vuln),
        remediation: requiresPro ? {
          kind: 'manual',
          sourcePackage: entry.source,
          binaryPackages: binaries,
          fixedVersion: fixed.fixedVersion,
          requiresPro: true,
          reason: '修复版本仅在 Ubuntu Pro/ESM 范围提供，首版不自动执行。',
        } : {
          kind: 'package', manager: 'apt',
          sourcePackage: entry.source,
          binaryPackages: binaries,
          fixedVersion: fixed.fixedVersion,
        },
      })
    }
  }
  if (queryErrors.length) {
    return { ok: false, engine: 'osv', error: `OSV 发行版查询失败（${queryErrors.length} 个源包）：${queryErrors[0]}` }
  }
  return {
    ok: true, engine: 'osv', findings, unfixedCount, unfixedHighCount,
    sourcePackagesQueried: directEntries.length,
    sourcePackagesTotal: allEntries.length,
    fallbackSourcePackages: fallbackCount,
    usnEnrichedSourcePackages: usnEnrichedCount,
    usnFetchedPages,
    usnPageErrors,
    scope: upgradableMap.size ? 'upgradable' : 'all',
  }
}

export async function scanComponentVulns(components, options = {}) {
  const MAX_COMPONENTS_PER_SCAN = 150
  const candidates = (components || []).filter((c) => c && c.ecosystem && c.name && c.version)
  const unique = []
  const seen = new Set()
  for (const comp of candidates) {
    const key = `${comp.ecosystem}|${comp.name}|${comp.version}`
    if (!seen.has(key)) { seen.add(key); unique.push(comp) }
  }
  const truncated = unique.length > MAX_COMPONENTS_PER_SCAN
  const queried = truncated ? unique.slice(0, MAX_COMPONENTS_PER_SCAN) : unique
  const findings = []
  const matches = new Map()
  const errors = []
  await mapLimit(queried, 3, async (comp) => {
    try {
      const vulns = await queryOsvPackage(comp.name, comp.version, comp.ecosystem, { signal: options.signal })
      matches.set(`${comp.ecosystem}|${comp.name}|${comp.version}`, vulns.length)
      for (const vuln of vulns) {
        const cve = displayCve(vuln)
        const fixed = pickFixedVersion(vuln, comp.ecosystem, comp.version, { debianStyle: false, packageName: comp.name })
        const sev = extractSeverity(vuln)
        const summary = firstLine(vuln.summary || vuln.details || vuln.id) || cve
        const isMaven = comp.ecosystem === 'Maven'
        findings.push({
          engine: 'osv-components',
          category: 'vulnerability',
          severity: sev.severity,
          severityBasis: sev.basis,
          severityEstimated: sev.estimated === true,
          cvssVector: sev.vector || null,
          fingerprint: `component|${comp.ecosystem}|${comp.name}|${comp.version}|${cve}`,
          cve,
          title: `${cve} · ${comp.name}: ${summary}`,
          detail: clip(vuln.details),
          evidence: `组件 ${comp.name} ${comp.version}（${comp.ecosystem}，证据：${comp.path || comp.source}）${fixed.fixedVersion ? `；OSV 给出的修复版本 ${fixed.fixedVersion}` : ''}`,
          package: comp.name,
          installedVersion: comp.version,
          fixedVersion: fixed.fixedVersion,
          component: { name: comp.name, version: comp.version, ecosystem: comp.ecosystem, kind: comp.kind || null, path: comp.path || null },
          links: vulnLinks(vuln),
          remediation: {
            kind: 'manual',
            reason: isMaven
              ? 'Java 框架/库升级需要在构建配置（Maven/Gradle）或应用部署包中更新依赖并重新构建、部署；本版本不自动执行，以免破坏运行中的应用。'
              : '应用组件升级通常需要按项目方式重新安装、构建或部署镜像，本版本不自动执行。',
            guidance: {
              summary: fixed.fixedVersion
                ? `人工将 ${comp.name} 升级到 ${fixed.fixedVersion} 或更高版本`
                : `人工升级 ${comp.name} 到官方最新稳定版本，并确认该 CVE 已修复`,
              steps: isMaven
                ? [
                  `定位来源：${comp.path || comp.source || '节点上的 JAR/WAR'}；查明它由哪个应用、WAR 包或 Spring Boot 可执行 JAR 引入`,
                  fixed.fixedVersion
                    ? `在应用的 pom.xml/build.gradle 或依赖管理平台中把 ${comp.name} 升级到 ${fixed.fixedVersion} 或更高版本；若来自 Spring Boot BOM，先升级 Boot/对应 BOM`
                    : 'OSV 未给出固定版本；查阅该库官方公告，升级到已包含修复的版本',
                  '重新构建应用并替换节点上的 JAR/WAR，按发布流程重启应用；若为自定义 shaded/BOOT-INF 包，请解包确认实际替换了嵌套 JAR',
                  '备份原包与配置，验证业务接口后返回本插件巡检，确认发现项已关闭',
                ]
                : [
                  `确认组件位置与运行方式：${comp.path || comp.source || '节点上的应用组件'}`,
                  fixed.fixedVersion
                    ? `按该组件的项目发布或镜像部署流程，升级到 ${comp.name} ${fixed.fixedVersion} 或更高版本`
                    : 'OSV 未给出固定版本；查阅组件官方公告，升级到已包含修复的版本',
                  '升级前备份当前配置与版本信息，升级后重启相关服务并复核版本',
                  '返回本插件运行一次巡检，确认该发现项已关闭',
                ],
            },
          },
        })
      }
    } catch (error) {
      errors.push(`${comp.name}: ${error?.message || error}`)
    }
  }, options.signal)
  if (errors.length === queried.length) {
    return { ok: false, engine: 'osv-components', error: `OSV 组件查询失败：${errors[0]}` }
  }
  return {
    ok: true, engine: 'osv-components', findings, componentMatches: matches,
    queriedComponents: queried.length, skippedComponents: truncated ? unique.length - queried.length : 0,
    errors: errors.slice(0, 5),
  }
}

export function vulnerabilityJobLabel(engine, result) {
  if (result.ok) {
    if (engine === 'debsecan') return `发现 ${result.findings.length} 个有可用更新的漏洞；另有 ${result.unfixedCount} 个条目暂无发行版修复`
    if (engine === 'osv') return `发现 ${result.findings.length} 个有发行版修复版本的漏洞`
    return `匹配到 ${result.findings.length} 个组件漏洞`
  }
  return truncateMessage(result.error || '漏洞查询失败')
}

// ---- RPM-family distribution advisory scanning (0.4.0, WP3) --------------
const RPM_SECURITY_ID_RE = /^(?:RHSA|RLSA|ALSA)-\d{4}:\d+/
const MAX_RPM_TARGET_PACKAGES = 80
const MAX_RPM_FALLBACK_GROUPS = 120

/**
 * OSV ecosystem identifiers used for a distribution. Red Hat publishes
 * advisories under repository-specific ecosystems (baseos/appstream); Rocky
 * and Alma use a single top-level ecosystem per major release.
 */
export function rpmEcosystemsFor(osInfo) {
  const id = String(osInfo?.id || '').toLowerCase()
  const major = Number.parseInt(String(osInfo?.versionId || '').split('.')[0], 10)
  if (!Number.isInteger(major) || major < 8 || major > 10) return []
  if (id === 'rhel' || id === 'redhat') {
    return [
      { ecosystem: `Red Hat:enterprise_linux:${major}::baseos`, label: 'Red Hat 安全公告', url: 'https://access.redhat.com/security/security-updates/' },
      { ecosystem: `Red Hat:enterprise_linux:${major}::appstream`, label: 'Red Hat 安全公告', url: 'https://access.redhat.com/security/security-updates/' },
    ]
  }
  if (id === 'rocky') {
    return [{ ecosystem: `Rocky Linux:${major}`, label: 'Rocky Linux 安全公告', url: 'https://errata.rockylinux.org/' }]
  }
  if (id === 'almalinux') {
    return [{ ecosystem: `AlmaLinux:${major}`, label: 'AlmaLinux 安全公告', url: 'https://errata.almalinux.org/' }]
  }
  return []
}

/** Only security advisories belong in vulnerability findings (exclude RHBA bug-fix advisories). */
export function isRpmSecurityAdvisory(vuln) {
  const id = String(vuln?.id || '')
  if (RPM_SECURITY_ID_RE.test(id)) return true
  return (Array.isArray(vuln?.aliases) ? vuln.aliases : []).some((alias) => /^CVE-\d{4}-\d{4,}$/.test(String(alias || '')))
}

/**
 * OSV's RPM ecosystems are not version-filtered server-side the way Debian /
 * Ubuntu are, so determine applicability locally with rpmvercmp semantics.
 */
export function rpmAdvisoryApplicability(vuln, wantedEcosystem, packageName, installedVersion) {
  let affected = false
  let unfixed = false
  let fixed = null
  for (const entry of Array.isArray(vuln?.affected) ? vuln.affected : []) {
    const pkg = entry?.package || {}
    if (pkg.name !== packageName) continue
    if (!ecosystemMatches(pkg.ecosystem, wantedEcosystem)) continue
    for (const range of entry.ranges || []) {
      if (range.type !== 'ECOSYSTEM') continue
      let introduced = false
      let hasFixedEvent = false
      for (const event of range.events || []) {
        if (event.introduced !== undefined) {
          if (event.introduced === '0') introduced = true
          else introduced = compareRpmVersions(installedVersion, event.introduced) >= 0
        } else if (event.fixed !== undefined) {
          hasFixedEvent = true
          if (!introduced) continue
          const cmp = compareRpmVersions(event.fixed, installedVersion)
          if (cmp > 0) {
            affected = true
            if (!fixed || compareRpmVersions(event.fixed, fixed) < 0) fixed = event.fixed
          } else {
            // This range is already fixed for the installed version.
            introduced = false
          }
        }
      }
      if (introduced && !hasFixedEvent) unfixed = true
    }
  }
  return { affected, fixedVersion: fixed, unfixed }
}

function advisoryCve(vuln) {
  const candidates = [...(Array.isArray(vuln?.aliases) ? vuln.aliases : []), ...(Array.isArray(vuln?.upstream) ? vuln.upstream : [])]
  return candidates.find((x) => /^CVE-\d{4}-\d{4,}$/.test(String(x || ''))) || null
}

function advisorySeverity(vuln) {
  const sev = extractSeverity(vuln)
  if (sev.severity !== 'unknown') return sev
  const raw = vuln?.database_specific?.severity
  const label = typeof raw === 'string' ? raw.toLowerCase() : ''
  const mapped = label === 'moderate' ? 'medium' : label === 'important' ? 'high' : label
  if (['critical', 'high', 'medium', 'low'].includes(mapped)) {
    return { severity: mapped, basis: `公告严重级别 ${raw}`, vector: null }
  }
  return sev
}

/**
 * RPM-family OS vulnerability scan using OSV distribution advisories.
 * Bounded to packages listed by `dnf check-update` (like Ubuntu's upgradable
 * scope); distributions without OSV coverage get explicit "available update"
 * findings instead of silently empty results.
 */
export async function scanRpmDistro(osInfo, factsPackages, options = {}) {
  const id = String(osInfo?.id || '').toLowerCase()
  if (!['rhel', 'redhat', 'rocky', 'almalinux', 'centos', 'fedora', 'openeuler', 'anolis', 'kylin', 'uos', 'deepin'].includes(id)) {
    return { skipped: true, findings: [], engine: 'rpm', unavailableReason: '非 RPM 系发行版不使用 dnf/rpm 漏洞引擎' }
  }
  const packages = Array.isArray(factsPackages) ? factsPackages : []
  const upgradableMap = new Map()
  for (const item of Array.isArray(options.upgradable) ? options.upgradable : []) {
    if (item?.name) upgradableMap.set(item.name, item.candidateVersion || null)
  }
  if (upgradableMap.size === 0 && Array.isArray(options.upgradablePackages)) {
    for (const name of options.upgradablePackages) upgradableMap.set(name, null)
  }
  const upgradablePackages = packages.filter((p) => p && upgradableMap.has(p.name))
  const findings = []
  let unfixedCount = 0
  let fallbackCount = 0
  let queryErrors = []
  const ecoList = rpmEcosystemsFor(osInfo)

  // Fallback: one "available update" finding per source package.
  const buildUpdateFallback = (sourcePackages) => {
    const groups = new Map()
    for (const pkg of sourcePackages) {
      const source = pkg.source || pkg.name
      const key = `${source}\u0000${pkg.sourceVersion || pkg.version || ''}`
      if (!groups.has(key)) groups.set(key, { source, sourceVersion: pkg.sourceVersion || pkg.version || '', binaries: [] })
      const group = groups.get(key)
      const candidate = upgradableMap.get(pkg.name) || null
      group.binaries.push({ name: pkg.name, candidateVersion: candidate })
    }
    const out = []
    for (const group of [...groups.values()].slice(0, MAX_RPM_FALLBACK_GROUPS)) {
      const upgrades = group.binaries.filter((x) => x.candidateVersion || upgradableMap.has(x.name))
      if (upgrades.length === 0) continue
      const binaries = [...new Set(upgrades.map((x) => x.name))]
      const signature = upgrades.map((x) => `${x.name}=${x.candidateVersion || 'candidate'}`).join(',')
      out.push({
        engine: 'rpm',
        category: 'vulnerability',
        severity: 'unknown',
        severityBasis: '按可用更新提示列出，未完成逐条 CVE 匹配',
        severityEstimated: false,
        cvssVector: null,
        fingerprint: `rpm-update|${id}|${group.source}|${shortHash(signature, 10)}`,
        cve: null,
        advisoryId: null,
        title: `可用的发行版更新 · ${group.source}`,
        detail: ecoList.length
          ? '未能从 OSV 获取该软件包的逐条安全公告明细，本次按节点可用的软件包更新提示列出。这不等同于完整 CVE 清单；请在人工确认后安装可用更新，并按需重启相关服务或主机。'
          : '当前发行版暂无逐条 CVE 的漏洞数据源，本次按节点可用的软件包更新提示列出。这不等同于完整 CVE 清单；请在人工确认后安装可用更新，并按需重启相关服务或主机。',
        evidence: `已安装源包 ${group.source} ${group.sourceVersion}；可升级：${upgrades.map((x) => `${x.name}${x.candidateVersion ? ` → ${x.candidateVersion}` : ''}`).join('、')}`,
        package: group.source,
        installedVersion: group.sourceVersion,
        fixedVersion: upgrades.map((x) => x.candidateVersion).filter(Boolean).sort(compareRpmVersions).at(-1) || null,
        links: ecoList.length ? [...new Set(ecoList.map((x) => x.url).filter(Boolean))].map((url) => ({ label: '发行版安全公告', url })) : [],
        remediation: {
          kind: 'package', manager: 'dnf', sourcePackage: group.source, binaryPackages: binaries,
          fixedVersion: upgrades.map((x) => x.candidateVersion).filter(Boolean).sort(compareRpmVersions).at(-1) || null,
        },
      })
    }
    return out
  }

  if (upgradablePackages.length === 0) {
    return {
      ok: true, engine: 'rpm', findings: [], unfixedCount: 0, fallbackSourcePackages: 0,
      sourcePackagesQueried: 0, sourcePackagesTotal: 0, scope: 'upgradable',
      ecosystems: ecoList.map((x) => x.ecosystem), truncatedTargets: 0,
    }
  }
  if (ecoList.length === 0) {
    const fallback = buildUpdateFallback(upgradablePackages)
    return {
      ok: true, engine: 'rpm', findings: fallback, unfixedCount: 0, fallbackSourcePackages: fallback.length,
      sourcePackagesQueried: 0, sourcePackagesTotal: upgradablePackages.length, scope: 'upgradable',
      ecosystems: [], truncatedTargets: 0, noAdvisorySource: true,
    }
  }

  const targets = upgradablePackages.slice(0, MAX_RPM_TARGET_PACKAGES)
  const truncatedTargets = Math.max(0, upgradablePackages.length - targets.length)
  const queries = []
  for (const pkg of targets) {
    for (const eco of ecoList) queries.push({ pkg, eco: eco.ecosystem, meta: eco })
  }
  const seen = new Set()
  const failedPackages = new Map()
  const perPackageSuccess = new Map()
  await mapLimit(queries, 6, async (query) => {
    try {
      const vulns = await queryOsvPackage(query.pkg.name, query.pkg.version, query.eco, { signal: options.signal })
      perPackageSuccess.set(query.pkg.name, true)
      for (const vuln of vulns) {
        if (!isRpmSecurityAdvisory(vuln)) continue
        const applicability = rpmAdvisoryApplicability(vuln, query.eco, query.pkg.name, query.pkg.version)
        if (!applicability.affected) continue
        if (!applicability.fixedVersion) {
          const key = `${query.pkg.name}|${vuln.id}|unfixed`
          if (!seen.has(key)) { seen.add(key); unfixedCount += 1 }
          continue
        }
        const fp = `rpm-advisory|${query.pkg.name}|${vuln.id}|${applicability.fixedVersion}`
        if (seen.has(fp)) continue
        seen.add(fp)
        const sev = advisorySeverity(vuln)
        const cve = advisoryCve(vuln)
        const summary = firstLine(vuln.summary || vuln.details || vuln.id) || vuln.id
        const links = vulnLinks(vuln)
        if (query.meta.url && !links.some((x) => x.url === query.meta.url)) links.unshift({ label: query.meta.label, url: query.meta.url })
        findings.push({
          engine: 'rpm',
          category: 'vulnerability',
          severity: sev.severity,
          severityBasis: sev.basis,
          severityEstimated: sev.estimated === true,
          cvssVector: sev.vector || null,
          fingerprint: fp,
          cve,
          advisoryId: vuln.id,
          title: `${vuln.id}${cve ? ` (${cve})` : ''} · ${summary}`,
          detail: clip(vuln.details || summary),
          evidence: `已安装 ${query.pkg.name} ${query.pkg.version}${query.pkg.source ? `（源包 ${query.pkg.source}）` : ''}；${query.meta.label} ${vuln.id} 给出的修复版本 ${applicability.fixedVersion}（${query.eco}）`,
          package: query.pkg.name,
          installedVersion: query.pkg.version,
          fixedVersion: applicability.fixedVersion,
          links: links.slice(0, 6),
          remediation: {
            kind: 'package', manager: 'dnf', sourcePackage: query.pkg.source || query.pkg.name,
            binaryPackages: [query.pkg.name], fixedVersion: applicability.fixedVersion,
          },
        })
      }
    } catch (error) {
      if (options.signal?.aborted) throw error
      queryErrors.push(`${query.pkg.name}: ${error?.message || error}`)
      failedPackages.set(query.pkg.name, true)
    }
  }, options.signal)

  if (queryErrors.length) {
    // For packages whose OSV lookup failed (or every package if OSV is down),
    // fall back to clear "available update" findings instead of losing them.
    const fallbackTargets = upgradablePackages.filter((p) => failedPackages.has(p.name) || !perPackageSuccess.get(p.name))
    const alreadyCovered = new Set(findings.flatMap((f) => (f.remediation?.binaryPackages || []).map((b) => `${f.remediation.sourcePackage}|${b}`)))
    const fallback = buildUpdateFallback(fallbackTargets).filter((f) => !f.remediation.binaryPackages.every((b) => alreadyCovered.has(`${f.remediation.sourcePackage}|${b}`)))
    findings.push(...fallback)
    fallbackCount = fallback.length
  }
  if (perPackageSuccess.size === 0) {
    return { ok: false, engine: 'rpm', error: `OSV 发行版查询失败：${queryErrors[0] || '未知错误'}` }
  }
  return {
    ok: true, engine: 'rpm', findings, unfixedCount, fallbackSourcePackages: fallbackCount,
    sourcePackagesQueried: targets.length, sourcePackagesTotal: upgradablePackages.length,
    scope: 'upgradable', ecosystems: ecoList.map((x) => x.ecosystem), truncatedTargets,
    warnings: queryErrors.slice(0, 5),
  }
}

// ---- Alpine apk version comparison + Tier 2 updaters (0.4.0, WP3/WP4) ----
const APK_SUFFIX_RANK = { alpha: -4, beta: -3, pre: -2, rc: -1, cvs: 1, svn: 2, git: 3, hg: 4, p: 5 }

function apkTokens(text) {
  const tokens = []
  const re = /_(alpha|beta|pre|rc|cvs|svn|git|hg|p)|\d+|[A-Za-z]+/g
  let match
  while ((match = re.exec(String(text || ''))) !== null) {
    if (match[1]) tokens.push({ type: 'suffix', rank: APK_SUFFIX_RANK[match[1]] })
    else if (/^\d/.test(match[0])) tokens.push({ type: 'num', value: Number.parseInt(match[0].replace(/^0+(?=\d)/, ''), 10) })
    else tokens.push({ type: 'letter', value: match[0].toLowerCase() })
  }
  return tokens
}

/** Compare Alpine apk versions (main version, _alpha.._p suffixes, -rN revision). */
export function compareApkVersions(a, b) {
  const parse = (value) => {
    const text = String(value ?? '').trim()
    const rev = text.match(/-r(\d+)$/)
    return { main: rev ? text.slice(0, rev.index) : text, revision: rev ? Number(rev[1]) : 0 }
  }
  const va = parse(a)
  const vb = parse(b)
  const ta = apkTokens(va.main)
  const tb = apkTokens(vb.main)
  const zero = { type: 'suffix', rank: 0 }
  const len = Math.max(ta.length, tb.length)
  for (let i = 0; i < len; i += 1) {
    const x = ta[i] || zero
    const y = tb[i] || zero
    if (x.type === 'suffix' && y.type === 'suffix') {
      if (x.rank !== y.rank) return x.rank > y.rank ? 1 : -1
      continue
    }
    if (x.type === 'num' && y.type === 'num') {
      if (x.value !== y.value) return x.value > y.value ? 1 : -1
      continue
    }
    if (x.type === 'letter' && y.type === 'letter') {
      if (x.value !== y.value) return x.value > y.value ? 1 : -1
      continue
    }
    // Mixed token types: numeric segments sort after suffixes/letters for apk.
    const weight = (t) => (t.type === 'suffix' ? t.rank : t.type === 'num' ? 100 : -50)
    const wx = weight(x)
    const wy = weight(y)
    if (wx !== wy) return wx > wy ? 1 : -1
    const sx = String(x.value ?? '')
    const sy = String(y.value ?? '')
    if (sx !== sy) return sx > sy ? 1 : -1
  }
  if (va.revision !== vb.revision) return va.revision > vb.revision ? 1 : -1
  return 0
}

function updateFindingBase(engine, osInfo, source, sourceVersion, upgrades, options = {}) {
  const manager = options.manager || (engine === 'alpine' ? 'apk' : engine === 'suse' ? 'zypper' : 'dnf')
  const binaries = [...new Set(upgrades.map((x) => x.name))]
  const candidateVersions = upgrades.map((x) => x.candidateVersion).filter(Boolean)
  const topVersion = candidateVersions.sort(options.compareVersions || compareRpmVersions).at(-1) || null
  const signature = upgrades.map((x) => `${x.name}=${x.candidateVersion || 'candidate'}`).join(',')
  const manual = options.manual === true
  const remediation = manual
    ? {
      kind: 'manual',
      reason: options.manualReason || '当前发行版在此版本中仅提供只读更新提示，不自动执行软件包升级；请在评估后人工更新。',
    }
    : {
      kind: 'package', manager, sourcePackage: source, binaryPackages: binaries, fixedVersion: topVersion,
    }
  return {
    engine,
    category: 'vulnerability',
    severity: 'unknown',
    severityBasis: '按可用更新提示列出，未完成逐条 CVE 匹配',
    severityEstimated: false,
    cvssVector: null,
    fingerprint: `${engine}-update|${String(osInfo?.id || '')}|${source}|${shortHash(signature, 10)}`,
    cve: null,
    advisoryId: null,
    title: `可用的发行版更新 · ${source}`,
    detail: options.detail || '本次未能取得逐条安全公告明细，按节点可用的软件包更新提示列出。这不等同于完整 CVE 清单；请在人工确认后安装可用更新，并按需重启相关服务或主机。',
    evidence: `已安装 ${source}${sourceVersion ? ` ${sourceVersion}` : ''}；可升级：${upgrades.map((x) => `${x.name}${x.candidateVersion ? ` → ${x.candidateVersion}` : ''}`).join('、')}`,
    package: source,
    installedVersion: sourceVersion || null,
    fixedVersion: topVersion,
    links: Array.isArray(options.links) ? options.links : [],
    remediation,
  }
}

/**
 * Group upgradable packages by source and return explicit "available update"
 * findings. Used by update-only distributions (SUSE/openSUSE Tier 2 and
 * Fedora/CentOS Stream/derivatives) and as a bounded fallback.
 */
export function buildUpdateOnlyFindings(osInfo, factsPackages, options = {}) {
  const engine = options.engine || 'suse'
  const packages = Array.isArray(factsPackages) ? factsPackages : []
  const byName = new Map(packages.map((p) => [p.name, p]))
  const upgradableMap = new Map()
  for (const item of Array.isArray(options.upgradable) ? options.upgradable : []) {
    if (item?.name) upgradableMap.set(item.name, item.candidateVersion || null)
  }
  const groups = new Map()
  for (const [name, candidateVersion] of upgradableMap.entries()) {
    const pkg = byName.get(name)
    const source = pkg?.source || (options.perPackage ? name : pkg?.name || name)
    const sourceVersion = pkg?.sourceVersion || pkg?.version || null
    const key = `${source}\u0000${sourceVersion || ''}`
    if (!groups.has(key)) groups.set(key, { source, sourceVersion, upgrades: [] })
    groups.get(key).upgrades.push({ name, candidateVersion })
  }
  const out = []
  for (const group of [...groups.values()].slice(0, MAX_RPM_FALLBACK_GROUPS)) {
    out.push(updateFindingBase(engine, osInfo, group.source, group.sourceVersion, group.upgrades, options))
  }
  return out
}

/** SUSE/openSUSE Tier 2: read-only available-update coverage (no zypper auto-remediation in 0.4.0). */
export async function scanSuseUpdates(osInfo, factsPackages, options = {}) {
  const findings = buildUpdateOnlyFindings(osInfo, factsPackages, {
    engine: 'suse', manager: 'zypper', manual: true, upgradable: options.upgradable || [], perPackage: false,
    detail: 'SUSE/openSUSE 在 0.4.0 为 Tier 2 只读覆盖：当前版本未接入逐条发行版安全公告，仅按节点可用的软件包更新提示列出；不会自动生成可执行升级方案。这不等同于完整 CVE 清单，请在评估后人工更新。',
    manualReason: 'SUSE/openSUSE 在此版本中仅提供只读巡检与可用更新提示，不自动执行 zypper 修复；请评估后人工更新。',
    links: [{ label: 'SUSE 安全公告', url: 'https://www.suse.com/security/' }],
  })
  return {
    ok: true, engine: 'suse', findings, unfixedCount: 0, fallbackSourcePackages: findings.length,
    sourcePackagesQueried: 0, sourcePackagesTotal: findings.length, scope: 'upgradable', updateOnly: true,
  }
}

export function alpineEcosystemFor(osInfo) {
  if (String(osInfo?.id || '').toLowerCase() !== 'alpine') return null
  const m = String(osInfo?.versionId || '').match(/^(\d+)\.(\d+)/)
  if (!m) return null
  return `Alpine:v${m[1]}.${m[2]}`
}

/**
 * Alpine vulnerability scan using OSV Alpine advisories for upgradable
 * binary packages. Remediation is a dnf-like in-place `apk upgrade` plan
 * handled by the apk backend (Tier 2).
 */
export async function scanAlpineDistro(osInfo, factsPackages, options = {}) {
  if (String(osInfo?.id || '').toLowerCase() !== 'alpine') return { skipped: true, findings: [], engine: 'alpine', unavailableReason: '仅 Alpine 使用 OSV Alpine 发行版数据' }
  const ecosystem = alpineEcosystemFor(osInfo)
  if (!ecosystem) return { ok: false, engine: 'alpine', error: '无法识别 Alpine 发行版版本' }
  const packages = Array.isArray(factsPackages) ? factsPackages : []
  const upgradableMap = new Map()
  for (const item of Array.isArray(options.upgradable) ? options.upgradable : []) {
    if (item?.name) upgradableMap.set(item.name, item.candidateVersion || null)
  }
  const upgradable = packages.filter((p) => p && upgradableMap.has(p.name))
  if (upgradable.length === 0) {
    return { ok: true, engine: 'alpine', findings: [], unfixedCount: 0, fallbackSourcePackages: 0, sourcePackagesQueried: 0, sourcePackagesTotal: 0, scope: 'upgradable', ecosystem }
  }
  const targets = upgradable.slice(0, MAX_RPM_TARGET_PACKAGES)
  const truncatedTargets = Math.max(0, upgradable.length - targets.length)
  const findings = []
  const seen = new Set()
  const failed = []
  let unfixedCount = 0
  await mapLimit(targets, 6, async (pkg) => {
    try {
      const vulns = await queryOsvPackage(pkg.name, pkg.version, ecosystem, { signal: options.signal })
      for (const vuln of vulns) {
        const cve = displayCve(vuln)
        const fp = `alpine|${pkg.name}|${vuln.id}`
        if (seen.has(fp)) continue
        seen.add(fp)
        const fixed = pickFixedVersion(vuln, ecosystem, pkg.version, { apkStyle: true, packageName: pkg.name })
        const sev = extractSeverity(vuln)
        if (!fixed.fixedVersion) {
          unfixedCount += 1
          continue
        }
        const summary = firstLine(vuln.summary || vuln.details || vuln.id) || cve
        findings.push({
          engine: 'alpine',
          category: 'vulnerability',
          severity: sev.severity,
          severityBasis: sev.basis,
          severityEstimated: sev.estimated === true,
          cvssVector: sev.vector || null,
          fingerprint: fp,
          cve: /^CVE-/.test(cve) ? cve : null,
          advisoryId: vuln.id,
          title: `${cve} · ${summary}`,
          detail: clip(vuln.details),
          evidence: `已安装 ${pkg.name} ${pkg.version}；${ecosystem} 安全公告 ${vuln.id} 给出的修复版本 ${fixed.fixedVersion}`,
          package: pkg.name,
          installedVersion: pkg.version,
          fixedVersion: fixed.fixedVersion,
          links: vulnLinks(vuln),
          remediation: { kind: 'package', manager: 'apk', sourcePackage: pkg.name, binaryPackages: [pkg.name], fixedVersion: fixed.fixedVersion },
        })
      }
    } catch (error) {
      if (options.signal?.aborted) throw error
      failed.push(pkg.name)
    }
  }, options.signal)
  let fallbackCount = 0
  if (failed.length) {
    const failedUpgradable = targets.filter((p) => failed.includes(p.name)).map((p) => ({ name: p.name, candidateVersion: upgradableMap.get(p.name) }))
    const fallback = buildUpdateOnlyFindings(osInfo, packages, {
      engine: 'alpine', manager: 'apk', perPackage: true, upgradable: failedUpgradable,
      detail: '部分软件包的 OSV 公告查询未完成，本次按节点可用的软件包更新提示列出。这不等同于完整 CVE 清单。',
      links: [{ label: 'Alpine 安全公告', url: 'https://security.alpinelinux.org/' }],
    })
    findings.push(...fallback)
    fallbackCount = fallback.length
  }
  if (failed.length === targets.length) {
    return { ok: false, engine: 'alpine', error: 'OSV Alpine 发行版查询失败（全部目标软件包）' }
  }
  return {
    ok: true, engine: 'alpine', findings, unfixedCount, fallbackSourcePackages: fallbackCount,
    sourcePackagesQueried: targets.length, sourcePackagesTotal: upgradable.length,
    scope: 'upgradable', ecosystem, truncatedTargets, warnings: failed.slice(0, 5),
  }
}
