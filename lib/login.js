import fs from 'node:fs/promises'
import path from 'node:path'
import net from 'node:net'
import { fileURLToPath } from 'node:url'
import { runRemoteScript, explainSshFailure } from './ssh.js'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const SCRIPT_PATH = path.join(HERE, '..', 'scripts', 'login_logs.py')
const GEO_ENDPOINT = 'https://ipwho.is/'
const GEO_TTL_MS = 24 * 3600 * 1000
const GEO_FAIL_TTL_MS = 3600 * 1000
const GEO_MAX_NEW_PER_SCAN = 24
const FAIL_THRESHOLD = 20
const FAIL_HIGH = 200
const INVALID_ENUM_THRESHOLD = 8
const MAX_BRUTE_FINDINGS = 15
let scriptCache = null
const geoCache = new Map()

async function getScript() {
  if (!scriptCache) scriptCache = await fs.readFile(SCRIPT_PATH, 'utf8')
  return scriptCache
}

export function isPublicIp(ip) {
  let value = String(ip || '').trim()
  if (!value) return false
  if (value.startsWith('::ffff:')) value = value.slice(7)
  const kind = net.isIP(value)
  if (kind === 6) {
    const lower = value.toLowerCase()
    if (lower === '::1' || lower === '::') return false
    if (/^(?:fc|fd|fe8|fe9|fea|feb)/.test(lower)) return false
    return true
  }
  if (kind !== 4) return false
  const parts = value.split('.').map(Number)
  if (parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false
  const [a, b] = parts
  if (a === 10 || a === 127 || a === 0) return false
  if (a === 169 && b === 254) return false
  if (a === 172 && b >= 16 && b <= 31) return false
  if (a === 192 && b === 168) return false
  if (a === 100 && b >= 64 && b <= 127) return false
  if (a === 192 && b === 0 && (parts[2] === 0 || parts[2] === 2)) return false
  if (a === 198 && (b === 18 || b === 19)) return false
  if (a === 198 && b === 51 && parts[2] === 100) return false
  if (a === 203 && b === 0 && parts[2] === 113) return false
  if (a >= 224) return false
  return true
}

function timeoutSignal(externalSignal, timeoutMs) {
  const ac = new AbortController()
  const timer = setTimeout(() => ac.abort(), timeoutMs)
  const onAbort = () => ac.abort()
  if (externalSignal) {
    if (externalSignal.aborted) ac.abort()
    else externalSignal.addEventListener('abort', onAbort, { once: true })
  }
  return {
    signal: ac.signal,
    cleanup: () => {
      clearTimeout(timer)
      externalSignal?.removeEventListener('abort', onAbort)
    },
  }
}

export async function lookupGeo(ip, options = {}) {
  const now = Date.now()
  const cached = geoCache.get(ip)
  if (cached && ((cached.geo && now - cached.at < GEO_TTL_MS) || (!cached.geo && now - cached.at < GEO_FAIL_TTL_MS))) {
    return { geo: cached.geo, cached: true, attempted: false }
  }
  if (!isPublicIp(ip)) return { geo: null, cached: false, attempted: false }
  const timeout = timeoutSignal(options.signal, 9000)
  try {
    const response = await fetch(GEO_ENDPOINT + encodeURIComponent(ip), {
      headers: { 'user-agent': 'dsh-smart-audit/0.2 (login-geo)', accept: 'application/json' },
      signal: timeout.signal,
    })
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    const data = await response.json()
    const geo = data?.success && data?.country_code
      ? { country: data.country || '', countryCode: data.country_code, region: data.region || '', city: data.city || '' }
      : null
    geoCache.set(ip, { at: Date.now(), geo })
    return { geo, cached: false, attempted: true }
  } catch {
    geoCache.set(ip, { at: Date.now(), geo: null })
    return { geo: null, cached: false, attempted: true }
  } finally {
    timeout.cleanup()
  }
}

export async function mapLimit(items, limit, fn, signal) {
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

async function attachGeo(activity, options = {}) {
  const accepted = (activity.acceptedByIp || []).map((row) => ({ ...row }))
  const failed = (activity.failedByIp || []).map((row) => ({ ...row }))
  const ordered = []
  const seen = new Set()
  for (const row of [...accepted, ...failed]) {
    if (!row.ip || seen.has(row.ip) || !isPublicIp(row.ip)) continue
    seen.add(row.ip)
    ordered.push(row.ip)
  }
  let newLookups = 0
  let lookups = 0
  let failures = 0
  const pending = new Map()
  for (const ip of ordered) {
    const cached = geoCache.get(ip)
    const now = Date.now()
    const fresh = cached && ((cached.geo && now - cached.at < GEO_TTL_MS) || (!cached.geo && now - cached.at < GEO_FAIL_TTL_MS))
    if (fresh) continue
    if (newLookups >= GEO_MAX_NEW_PER_SCAN) break
    newLookups += 1
    pending.set(ip, true)
  }
  const ips = [...pending.keys()]
  const results = await mapLimit(ips, 4, async (ip) => {
    const result = await lookupGeo(ip, options)
    lookups += result.attempted ? 1 : 0
    if (result.attempted && !result.geo) failures += 1
    return result
  }, options.signal)
  const resolved = new Map(ips.map((ip, i) => [ip, results[i].geo]))
  // Populate from cache for IPs beyond the per-scan new-lookup cap.
  for (const ip of ordered) {
    if (resolved.has(ip)) continue
    const cached = geoCache.get(ip)
    const now = Date.now()
    if (cached && cached.geo && now - cached.at < GEO_TTL_MS) resolved.set(ip, cached.geo)
  }
  for (const row of accepted) row.geo = resolved.get(row.ip) || null
  for (const row of failed) row.geo = resolved.get(row.ip) || null
  return { acceptedByIp: accepted, failedByIp: failed, geoLookups: lookups, geoFailures: failures }
}

function topEntries(failedByIp, acceptedByIp) {
  const accepted = new Map(acceptedByIp.map((row) => [row.ip, row]))
  const findings = []
  const bruteCandidates = []
  for (const row of failedByIp) {
    const invalidCount = Array.isArray(row.invalidUsers) ? row.invalidUsers.length : 0
    const brute = row.count >= FAIL_THRESHOLD || (invalidCount >= INVALID_ENUM_THRESHOLD && row.count >= 5)
    if (!brute) continue
    const high = row.count >= FAIL_HIGH || (row.count >= 100 && invalidCount >= 5)
    const location = row.geo?.country
      ? `来源地区：${row.geo.country}${row.geo.city ? ` · ${row.geo.city}` : ''}。`
      : ''
    const tried = Array.isArray(row.users) && row.users.length
      ? `主要尝试账户：${row.users.slice(0, 6).join('、')}。`
      : ''
    bruteCandidates.push({
      count: row.count,
      finding: {
      engine: 'login',
      category: 'login',
      severity: high ? 'high' : 'medium',
      fingerprint: `login|bruteforce|${row.ip}`,
      title: `疑似 SSH 暴力破解 · ${row.ip}`,
      detail: `最近 ${row.windowDays || 7} 天该来源登录失败 ${row.count} 次${invalidCount ? `，涉及 ${invalidCount} 个无效/异常用户名` : ''}。${tried}${location}`,
      evidence: `失败次数 ${row.count}；首次 ${row.firstAt || '—'}；最近 ${row.lastAt || '—'}${row.geo?.country ? `；地区 ${row.geo.country}${row.geo.city ? ' · ' + row.geo.city : ''}` : ''}`,
      links: [],
      remediation: { kind: 'manual', reason: '建议在防火墙或 fail2ban 中限制该来源 IP，并核对对应时间段内是否发生过成功登录。' },
      loginKind: 'brute_force',
      sourceIp: row.ip,
      geo: row.geo || null,
      },
    })
    const acc = accepted.get(row.ip)
    if (acc && acc.count > 0) {
      findings.push({
        engine: 'login',
        category: 'login',
        severity: 'critical',
        fingerprint: `login|success_after_failures|${row.ip}`,
        title: `疑似爆破后成功登录 · ${row.ip}`,
        detail: `该来源在最近统计窗口内既有 ${row.count} 次 SSH 登录失败，也有 ${acc.count} 次成功登录（${acc.users?.join('、') || '未知账户'}；方式：${acc.methods?.join('、') || '未知'}）。请立即核实是否为授权访问。`,
        evidence: `失败 ${row.count} 次；成功 ${acc.count} 次；最近成功 ${acc.lastAt || '—'}${row.geo?.country ? `；地区 ${row.geo.country}${row.geo.city ? ' · ' + row.geo.city : ''}` : ''}`,
        links: [],
        remediation: { kind: 'manual', reason: '立即核实该来源 IP 的成功登录是否为授权行为；必要时轮换凭据、封禁 IP 并检查主机是否被入侵。' },
        loginKind: 'success_after_failures',
        sourceIp: row.ip,
        geo: row.geo || null,
      })
    }
  }
  bruteCandidates.sort((a, b) => b.count - a.count)
  findings.push(...bruteCandidates.slice(0, MAX_BRUTE_FINDINGS).map((candidate) => candidate.finding))
  return { findings, suppressedBrute: Math.max(0, bruteCandidates.length - MAX_BRUTE_FINDINGS) }
}

export function buildLoginFindings(activity, previousLoginInfo = null) {
  const accepted = activity.acceptedByIp || []
  const failed = activity.failedByIp || []
  const top = topEntries(failed.map((r) => ({ ...r, windowDays: activity.windowDays })), accepted)
  const findings = top.findings
  const prevKnown = new Set((previousLoginInfo?.knownCountries || []).filter(Boolean))
  const groups = new Map()
  for (const row of accepted) {
    const code = row.geo?.countryCode
    if (!code) continue
    let group = groups.get(code)
    if (!group) {
      group = { code, country: row.geo.country || code, users: new Set(), ips: [], count: 0, lastAt: null }
      groups.set(code, group)
    }
    for (const user of row.users || []) group.users.add(user)
    group.ips.push({ ip: row.ip, count: row.count })
    group.count += row.count
    if (!group.lastAt || String(row.lastAt) > group.lastAt) group.lastAt = row.lastAt
  }
  if (prevKnown.size > 0) {
    for (const [code, group] of groups) {
      if (prevKnown.has(code)) continue
      const rootLogin = group.users.has('root')
      findings.push({
        engine: 'login',
        category: 'login',
        severity: rootLogin ? 'high' : 'medium',
        fingerprint: `login|new_country|${code}`,
        title: `异常登录地 · ${group.country} (${code})`,
        detail: `成功 SSH 登录首次来自 ${group.country}${group.users.size ? `，账户：${[...group.users].join('、')}` : ''}。此前记录的成功登录国家/地区：${[...prevKnown].join('、')}。请确认是否为本人、新增办公出口或跳板机；如非授权访问，请立即按安全事件处理。`,
        evidence: `来源 IP：${group.ips.slice(0, 5).map((x) => `${x.ip}（${x.count} 次）`).join('、')}；最近成功 ${group.lastAt || '—'}`,
        links: [],
        remediation: { kind: 'manual', reason: '核对是否为授权的新登录地点；如不是，立即修改凭据、检查登录会话与主机完整性。' },
        loginKind: 'new_country',
        geo: { country: group.country, countryCode: code },
      })
    }
  }
  const knownCountries = [...new Set([...prevKnown, ...groups.keys()])].sort()
  return { findings, knownCountries, suppressedBruteCount: top.suppressedBrute }
}

export async function scanLoginLogs(alias, options = {}) {
  const script = await getScript()
  const result = await runRemoteScript(alias, script, [], {
    interpreter: 'python3',
    elevate: 'prefer',
    timeoutMs: 45_000,
    maxOutputBytes: 3_000_000,
    signal: options.signal,
  })
  if (result.code !== 0) {
    return { ok: false, engine: 'login', error: explainSshFailure(result) }
  }
  let activity
  try {
    activity = JSON.parse(result.stdout.trim())
  } catch {
    return { ok: false, engine: 'login', error: '登录日志解析结果不是有效 JSON' }
  }
  if (!activity || activity.schemaVersion !== 1) {
    return { ok: false, engine: 'login', error: '登录日志解析结果格式不符合预期' }
  }
  if (activity.source === 'none') {
    return {
      ok: true, engine: 'login', unavailable: true, findings: [],
      message: '未找到可读取的 SSH 登录日志（auth.log / journalctl），已保留上次登录检查结果',
    }
  }
  const geo = await attachGeo(activity, { signal: options.signal })
  const enriched = { ...activity, ...geo }
  const built = buildLoginFindings(enriched, options.previousLoginInfo || null)
  const loginInfo = {
    collectedAt: activity.generatedAt,
    source: activity.source,
    sources: activity.sources || [],
    windowDays: activity.windowDays,
    windowStart: activity.windowStart,
    windowEnd: activity.windowEnd,
    parsedLines: activity.parsedLines,
    matchedEvents: activity.matchedEvents,
    totalFailed: activity.totalFailed,
    totalAccepted: activity.totalAccepted,
    failedIpCount: activity.failedIpCount,
    acceptedIpCount: activity.acceptedIpCount,
    geoProvider: 'ipwho.is',
    geoLookups: geo.geoLookups,
    geoFailures: geo.geoFailures,
    knownCountries: built.knownCountries,
    suppressedBruteCount: built.suppressedBruteCount || 0,
    failedByIp: geo.failedByIp.slice(0, 80),
    acceptedByIp: geo.acceptedByIp.slice(0, 40),
  }
  return {
    ok: true, engine: 'login', findings: built.findings, loginInfo,
    message: `登录日志 ${activity.source}：失败 ${activity.totalFailed} 次 / 成功 ${activity.totalAccepted} 次，${built.findings.length} 条异常`,
  }
}
