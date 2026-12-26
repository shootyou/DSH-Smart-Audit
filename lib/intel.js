const BROWSER_UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36 SmartAudit/0.2'
const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
const EPSS_URL = 'https://api.first.org/data/v1/epss'
const TTL_MS = 12 * 3600 * 1000
const CVE_RE = /^CVE-\d{4}-\d{4,}$/

let kevCache = null
const epssCache = new Map()

async function fetchJson(url, options = {}) {
  const { timeoutMs = 25_000, signal } = options
  const ac = new AbortController()
  const timer = setTimeout(() => ac.abort(), timeoutMs)
  const onAbort = () => ac.abort()
  if (signal) {
    if (signal.aborted) ac.abort()
    else signal.addEventListener('abort', onAbort, { once: true })
  }
  try {
    const response = await fetch(url, {
      headers: { 'user-agent': BROWSER_UA, accept: 'application/json' },
      signal: ac.signal,
    })
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    return await response.json()
  } finally {
    clearTimeout(timer)
    signal?.removeEventListener('abort', onAbort)
  }
}

export async function loadKevCatalog(options = {}) {
  if (kevCache && Date.now() - kevCache.at < TTL_MS) return kevCache
  try {
    const data = await fetchJson(KEV_URL, { timeoutMs: 30_000, signal: options.signal })
    const map = new Map()
    for (const item of data.vulnerabilities || []) {
      if (!item?.cveID) continue
      map.set(item.cveID, {
        dateAdded: item.dateAdded || null,
        dueDate: item.dueDate || null,
        vendorProject: item.vendorProject || '',
        product: item.product || '',
        name: item.vulnerabilityName || '',
        ransomware: /known/i.test(String(item.knownRansomwareCampaignUse || '')) ? true : false,
      })
    }
    kevCache = { at: Date.now(), map, catalogVersion: data.catalogVersion || null, dateReleased: data.dateReleased || null }
    return kevCache
  } catch (error) {
    if (kevCache) return { ...kevCache, stale: true, error: error?.message || String(error) }
    throw error
  }
}

export async function loadEpssScores(cves, options = {}) {
  const unique = [...new Set(cves.filter((cve) => CVE_RE.test(String(cve || ''))))]
  const now = Date.now()
  const missing = unique.filter((cve) => {
    const entry = epssCache.get(cve)
    return !entry || now - entry.at >= TTL_MS
  })
  let failedChunks = 0
  let lastError = null
  for (let i = 0; i < missing.length; i += 80) {
    const chunk = missing.slice(i, i + 80)
    try {
      const data = await fetchJson(`${EPSS_URL}?cve=${encodeURIComponent(chunk.join(','))}`, {
        timeoutMs: 25_000, signal: options.signal,
      })
      const returned = new Map()
      for (const row of data.data || []) {
        if (!row?.cve) continue
        const score = Number(row.epss)
        const percentile = Number(row.percentile)
        returned.set(row.cve, Number.isFinite(score)
          ? { score, percentile: Number.isFinite(percentile) ? percentile : null, date: row.date || null }
          : null)
      }
      for (const cve of chunk) epssCache.set(cve, { at: Date.now(), value: returned.get(cve) || null })
    } catch (error) {
      failedChunks += 1
      lastError = error
    }
  }
  const map = new Map()
  for (const cve of unique) {
    const entry = epssCache.get(cve)
    if (entry?.value) map.set(cve, entry.value)
  }
  return { map, requested: unique.length, missing: missing.length, failedChunks, error: lastError?.message || null }
}

/**
 * Attach KEV / EPSS signals to findings. Feed failures are recorded in the
 * returned metadata and never make the vulnerability scan itself fail.
 */
export async function enrichFindingsRisk(findings, options = {}) {
  const info = {
    kevOk: false, epssOk: false, kevCatalogVersion: null, kevDateReleased: null,
    kevCount: 0, epssRequested: 0, epssReturned: 0, epssFailedChunks: 0, errors: [],
  }
  let kevMap = new Map()
  try {
    const catalog = await loadKevCatalog({ signal: options.signal })
    kevMap = catalog.map
    info.kevOk = true
    info.kevCatalogVersion = catalog.catalogVersion || null
    info.kevDateReleased = catalog.dateReleased || null
    if (catalog.stale) info.errors.push(`KEV 使用缓存：${catalog.error || '刷新失败'}`)
  } catch (error) {
    if (options.signal?.aborted) throw error
    info.errors.push(`KEV 获取失败：${error?.message || error}`)
  }
  const cves = [...new Set(findings.map((f) => f.cve).filter((cve) => CVE_RE.test(String(cve || ''))))]
  let epssMap = new Map()
  try {
    const epss = await loadEpssScores(cves, { signal: options.signal })
    epssMap = epss.map
    info.epssRequested = epss.requested
    info.epssReturned = epss.map.size
    info.epssFailedChunks = epss.failedChunks
    info.epssOk = epss.failedChunks === 0
    if (epss.error) info.errors.push(`EPSS 部分刷新失败：${epss.error}`)
  } catch (error) {
    if (options.signal?.aborted) throw error
    info.errors.push(`EPSS 获取失败：${error?.message || error}`)
  }
  const enriched = findings.map((finding) => {
    const cve = CVE_RE.test(String(finding.cve || '')) ? finding.cve : null
    const kev = cve ? kevMap.get(cve) || null : null
    const epss = cve ? epssMap.get(cve) || null : null
    if (kev) info.kevCount += 1
    return {
      ...finding,
      kev: kev ? { dateAdded: kev.dateAdded, ransomware: kev.ransomware, product: [kev.vendorProject, kev.product].filter(Boolean).join(' ').trim() || null } : null,
      epss: epss ? { score: epss.score, percentile: epss.percentile, date: epss.date } : null,
    }
  })
  return { findings: enriched, info }
}

export function resetIntelCache() {
  kevCache = null
  epssCache.clear()
}
