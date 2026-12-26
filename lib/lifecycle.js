const EOL_API = 'https://endoflife.date/api'
const TTL_MS = 12 * 3600 * 1000
const FAIL_TTL_MS = 30 * 60 * 1000
const CACHE_MAX = 24
const cache = new Map()
export function compareLooseVersions(a, b) {
  const pa = String(a || '').split(/[^0-9A-Za-z]+/).filter(Boolean)
  const pb = String(b || '').split(/[^0-9A-Za-z]+/).filter(Boolean)
  for (let i = 0; i < Math.max(pa.length, pb.length); i += 1) {
    const x = pa[i] || ''
    const y = pb[i] || ''
    if (/^\d+$/.test(x) && /^\d+$/.test(y)) {
      const n = Number(x) - Number(y)
      if (n !== 0) return n > 0 ? 1 : -1
    } else if (x !== y) {
      return x > y ? 1 : -1
    }
  }
  return 0
}

async function fetchCycles(productId, options = {}) {
  const now = Date.now()
  const cached = cache.get(productId)
  if (cached && now - cached.at < (cached.cycles ? TTL_MS : FAIL_TTL_MS)) return cached.cycles
  const ac = new AbortController()
  const timer = setTimeout(() => ac.abort(), options.timeoutMs || 12_000)
  const onAbort = () => ac.abort()
  if (options.signal) {
    if (options.signal.aborted) ac.abort()
    else options.signal.addEventListener('abort', onAbort, { once: true })
  }
  try {
    const response = await fetch(`${EOL_API}/${encodeURIComponent(productId)}.json`, {
      headers: { accept: 'application/json', 'user-agent': 'dsh-smart-audit/0.4 (runtime lifecycle)' },
      signal: ac.signal,
    })
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    const data = await response.json()
    if (!Array.isArray(data)) throw new Error('返回格式不是数组')
    if (cache.size >= CACHE_MAX) cache.clear()
    cache.set(productId, { at: Date.now(), cycles: data })
    return data
  } catch (error) {
    if (cached?.cycles) return cached.cycles
    if (cache.size >= CACHE_MAX) cache.clear()
    cache.set(productId, { at: Date.now(), cycles: null })
    throw error
  } finally {
    clearTimeout(timer)
    options.signal?.removeEventListener('abort', onAbort)
  }
}

const ADVISORY_LINKS = {
  'apache-http-server': { label: 'Apache HTTP Server 安全公告', url: 'https://httpd.apache.org/security/vulnerabilities_24.html' },
  nginx: { label: 'Nginx 安全公告', url: 'https://nginx.org/en/security_advisories.html' },
}

/**
 * Evaluate lifecycle only for runtimes NOT owned by the OS package manager.
 * Distro-managed Apache/Nginx/Java binaries are patched by the distribution
 * and covered by the OS package vulnerability engines, so upstream version
 * lag must not be reported as a vulnerability there.
 */
export async function evaluateRuntimes(runtimes, options = {}) {
  const info = {
    source: 'endoflife.date', checkedRuntimes: 0, evaluatedRuntimes: 0,
    products: [], errors: [], fetchedAt: new Date().toISOString(),
  }
  const findings = []
  const today = new Date().toISOString().slice(0, 10)
  for (const runtime of runtimes || []) {
    if (!runtime?.productId || !runtime?.version) continue
    info.checkedRuntimes += 1
    let cycles
    try {
      cycles = await fetchCycles(runtime.productId, { signal: options.signal })
    } catch (error) {
      if (options.signal?.aborted) throw error
      info.errors.push(`${runtime.name || runtime.productId}: ${error?.message || error}`)
      continue
    }
    const matched = (cycles || [])
      .filter((cycle) => cycle?.cycle !== undefined
        && (runtime.version === String(cycle.cycle) || runtime.version.startsWith(`${cycle.cycle}.`)))
      .sort((a, b) => String(b.cycle).length - String(a.cycle).length)[0]
    if (!matched) continue
    info.products.push({
      productId: runtime.productId, version: runtime.version, cycle: String(matched.cycle),
      latest: matched.latest || null, eol: matched.eol ?? null, managed: Boolean(runtime.managedBy),
    })
    if (runtime.managedBy) continue
    info.evaluatedRuntimes += 1
    const links = ADVISORY_LINKS[runtime.productId] ? [ADVISORY_LINKS[runtime.productId]] : []
    const eol = matched.eol === true || (typeof matched.eol === 'string' && matched.eol <= today)
    if (eol) {
      findings.push({
        engine: 'lifecycle', category: 'vulnerability', severity: 'high',
        severityBasis: '上游生命周期数据（endoflife.date）',
        fingerprint: `lifecycle|${runtime.productId}|${matched.cycle}|eol`,
        cve: null,
        title: `运行时已停止维护 · ${runtime.name} ${matched.cycle}`,
        detail: `检测到未由系统包管理器安装的 ${runtime.name} ${runtime.version}（${runtime.binary || runtime.source || '节点路径'}）。上游分支 ${matched.cycle} 已停止维护（EOL：${typeof matched.eol === 'string' ? matched.eol : '已到期'}），不再获得安全修复；系统包漏洞匹配无法覆盖该安装。请升级到受支持的分支并重新构建/部署。`,
        evidence: `版本 ${runtime.version}；上游分支 ${matched.cycle}；分支最新版本 ${matched.latest || '未知'}；安装路径 ${runtime.binary || '—'}`,
        links,
        remediation: { kind: 'manual', reason: `请人工升级 ${runtime.name} 到受支持的分支，并复核上游安全公告。本插件不会自动升级独立运行的服务端软件。` },
      })
    } else if (matched.latest && compareLooseVersions(runtime.version, matched.latest) < 0) {
      findings.push({
        engine: 'lifecycle', category: 'vulnerability', severity: 'medium',
        severityBasis: '上游版本对比（endoflife.date）',
        fingerprint: `lifecycle|${runtime.productId}|${matched.cycle}|patch-lag`,
        cve: null,
        title: `运行时版本落后 · ${runtime.name} ${runtime.version}`,
        detail: `未由系统包管理器安装的 ${runtime.name} 当前为 ${runtime.version}，落后于上游分支 ${matched.cycle} 的最新版本 ${matched.latest}。独立安装/源码构建不会自动获得发行版补丁，请对照上游安全公告逐项确认是否缺少安全修复后升级重建。`,
        evidence: `版本 ${runtime.version}；分支 ${matched.cycle}；上游最新 ${matched.latest}；安装路径 ${runtime.binary || '—'}`,
        links,
        remediation: { kind: 'manual', reason: `请人工升级/重建 ${runtime.name} 到 ${matched.latest} 或更高版本，并在变更后重新验证。本插件不会自动升级独立运行的服务端软件。` },
      })
    }
  }
  return { findings, info }
}

export function resetLifecycleCache() {
  cache.clear()
}

// ---- OS release lifecycle (endoflife.date) — 0.4.0 WP2/WP9 ----------------
const OS_PRODUCT_IDS = {
  ubuntu: 'ubuntu', debian: 'debian', rhel: 'rhel', redhat: 'rhel', rocky: 'rocky-linux',
  almalinux: 'almalinux', fedora: 'fedora', centos: 'centos', alpine: 'alpine',
  'opensuse-leap': 'opensuse-leap', opensuse: 'opensuse', sles: 'sles',
}

export function osLifecycleProductId(osInfo) {
  return OS_PRODUCT_IDS[String(osInfo?.id || '').toLowerCase()] || null
}

/**
 * Evaluate the operating-system release against endoflife.date. Only emits
 * findings when the release is EOL or enters its end-of-life window soon;
 * behaviour for managed runtimes is unchanged. Network errors are reported via
 * info.errors and never break the scan.
 */
export async function evaluateOsLifecycle(osInfo, options = {}) {
  const info = { productId: null, cycle: null, eol: null, eolDate: null, latest: null, errors: [] }
  const productId = osLifecycleProductId(osInfo)
  info.productId = productId
  if (!productId) return { findings: [], info }
  const versionId = String(osInfo?.versionId || '')
  if (!versionId) return { findings: [], info }
  let cycles
  try {
    cycles = await fetchCycles(productId, { signal: options.signal })
  } catch (error) {
    if (options.signal?.aborted) throw error
    info.errors.push(error?.message || String(error))
    return { findings: [], info }
  }
  const matched = (cycles || [])
    .filter((cycle) => cycle?.cycle !== undefined
      && (versionId === String(cycle.cycle) || versionId.startsWith(`${cycle.cycle}.`)))
    .sort((a, b) => String(b.cycle).length - String(a.cycle).length)[0]
  if (!matched) return { findings: [], info }
  info.cycle = String(matched.cycle)
  info.eol = matched.eol
  info.latest = matched.latest || null
  const today = new Date()
  const todayText = today.toISOString().slice(0, 10)
  let eolDate = null
  if (typeof matched.eol === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(matched.eol)) eolDate = matched.eol
  info.eolDate = eolDate
  const eolPassed = matched.eol === true || (eolDate && eolDate <= todayText)
  const name = osInfo?.prettyName || `${osInfo?.id || productId} ${versionId}`
  const findings = []
  if (eolPassed) {
    findings.push({
      engine: 'lifecycle', category: 'vulnerability', severity: 'high',
      severityBasis: '发行版生命周期数据（endoflife.date）',
      fingerprint: `lifecycle|os|${productId}|${info.cycle}|eol`,
      cve: null,
      title: `操作系统已停止维护 · ${name}`,
      detail: `${name} 的该发行版本已到达生命周期终点（EOL：${eolDate || '已到期'}），不再获得发行版安全更新；系统包漏洞匹配无法覆盖缺失的补丁。请规划升级到受支持的发行版本。`,
      evidence: `发行版 ${osInfo?.id || productId} ${versionId}；生命周期分支 ${info.cycle}；EOL：${eolDate || '已到期'}`,
      links: [{ label: 'endoflife.date 发行版生命周期', url: `https://endoflife.date/${productId}` }],
      remediation: { kind: 'manual', reason: '操作系统大版本升级需要停机窗口与业务验证，本插件不会自动执行；请人工规划迁移到受支持的版本。' },
    })
  } else if (eolDate) {
    const daysLeft = Math.ceil((new Date(`${eolDate}T00:00:00Z`).getTime() - new Date(`${todayText}T00:00:00Z`).getTime()) / 86_400_000)
    if (daysLeft >= 0 && daysLeft <= 90) {
      findings.push({
        engine: 'lifecycle', category: 'vulnerability', severity: 'medium',
        severityBasis: '发行版生命周期数据（endoflife.date）',
        fingerprint: `lifecycle|os|${productId}|${info.cycle}|eol-soon`,
        cve: null,
        title: `操作系统即将停止维护 · ${name}`,
        detail: `${name} 的该发行版本将在 ${eolDate} 到达生命周期终点（剩余约 ${daysLeft} 天），之后不再获得发行版安全更新。请提前规划升级。`,
        evidence: `发行版 ${osInfo?.id || productId} ${versionId}；生命周期分支 ${info.cycle}；EOL：${eolDate}`,
        links: [{ label: 'endoflife.date 发行版生命周期', url: `https://endoflife.date/${productId}` }],
        remediation: { kind: 'manual', reason: '请提前规划操作系统版本升级；本插件不会自动执行大版本升级。' },
      })
    }
  }
  return { findings, info }
}
