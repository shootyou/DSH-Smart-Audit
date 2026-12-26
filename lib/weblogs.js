import fs from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { runRemoteScript, explainSshFailure } from './ssh.js'
import { lookupGeo, mapLimit } from './login.js'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const SCRIPT_PATH = path.join(HERE, '..', 'scripts', 'web_logs.py')
const MAX_GEO_LOOKUPS_PER_SCAN = 16
let scriptCache = null

async function getScript() {
  if (!scriptCache) scriptCache = await fs.readFile(SCRIPT_PATH, 'utf8')
  return scriptCache
}

export const WEB_PATTERN_META = {
  log4j_jndi: {
    label: 'Log4j JNDI 注入探测（Log4Shell 类）',
    severity: 'high',
    detail: '请求中出现 ${jndi:...} 这类 Log4j JNDI 查找载荷；常见于利用 Log4Shell 及其绕过变体的远程代码执行尝试。',
    links: [{ label: 'Apache Log4j 安全公告', url: 'https://logging.apache.org/log4j/2.x/security.html' }],
  },
  spring_spel_rce: {
    label: 'Spring 框架 SpEL / 参数绑定利用探测',
    severity: 'high',
    detail: '请求包含 Spring 表达式或 class.module.classLoader 绑定特征，可能针对 Spring4Shell、Spring Cloud Function 或 Spring Cloud Gateway 等 SpEL 注入面。',
    links: [{ label: 'Spring 安全公告', url: 'https://spring.io/security' }],
  },
  struts_ognl_rce: {
    label: 'Struts / OGNL 表达式注入探测',
    severity: 'high',
    detail: '请求中出现 OGNL 成员访问或表达式特征，可能是 Struts2 等 Java 框架远程代码执行探测。',
    links: [{ label: 'Apache Struts 安全公告', url: 'https://struts.apache.org/security/' }],
  },
  fastjson_deser: {
    label: 'Fastjson autoType 反序列化探测',
    severity: 'high',
    detail: '请求中出现 Fastjson @type 指向危险类的载荷，可能尝试触发反序列化利用链。',
    links: [{ label: 'Fastjson 安全公告', url: 'https://github.com/alibaba/fastjson/wiki/security_update_20220523' }],
  },
  java_deser_payload: {
    label: 'Java 原生反序列化载荷探测',
    severity: 'high',
    detail: '请求或应用日志中出现 Java 序列化流魔数（rO0AB / aced0005）或常见利用链类名，疑似反序列化利用尝试。',
    links: [{ label: 'Oracle Java 反序列化指南', url: 'https://www.oracle.com/java/technologies/javase/serialization-white-paper.html' }],
  },
  shiro_rememberme: {
    label: 'Shiro rememberMe 反序列化探测',
    severity: 'high',
    detail: '日志中出现很长的 rememberMe 参数/ Cookie，可能针对 Apache Shiro 的反序列化漏洞（如 CVE-2016-4437）。访问日志仅记录 Cookie 时才可能命中。',
    links: [{ label: 'Apache Shiro 安全公告', url: 'https://shiro.apache.org/security.html' }],
  },
  weblogic_rce: {
    label: 'WebLogic 已知 RCE 路径探测',
    severity: 'high',
    detail: '请求命中 WebLogic 的 wls-wsat、AsyncResponseService、uddiexplorer 等历史远程代码执行或未授权利用路径。',
    links: [{ label: 'Oracle Critical Patch Updates', url: 'https://www.oracle.com/security-alerts/' }],
  },
  confluence_ognl: {
    label: 'Confluence OGNL 注入探测',
    severity: 'high',
    detail: '请求命中 Confluence 的 OGNL 注入利用路径（如 doenterpagevariables.action、text-inline.vm 等）。',
    links: [{ label: 'Atlassian 安全公告', url: 'https://www.atlassian.com/trust/security/advisories' }],
  },
  java_el_rce: {
    label: 'Java 表达式/反射执行链探测',
    severity: 'high',
    detail: '请求中出现 Runtime、ProcessBuilder 或 Commons IO 反射调用等 Java 表达式执行链特征，疑似 OGNL/SpEL/EL 注入利用。',
    links: [{ label: 'OWASP 表达式语言注入', url: 'https://owasp.org/www-community/vulnerabilities/Expression_Language_Injection' }],
  },
  text4shell: {
    label: 'Commons Text 插值（Text4Shell 类）探测',
    severity: 'high',
    detail: '请求中出现 ${script:...}、${dns:...} 或 ${url:...} 这类 Commons Text 插值载荷，可能尝试利用 Text4Shell（CVE-2022-42889）。',
    links: [{ label: 'Apache Commons Text 公告', url: 'https://commons.apache.org/proper/commons-text/security.html' }],
  },
  sensitive_java_endpoint: {
    label: 'Java 敏感诊断/管理端点探测',
    severity: 'medium',
    detail: '请求探测 Actuator、Jolokia、Druid、Nacos、H2 Console、Solr、Tomcat Manager 等敏感端点；若服务实际暴露这些路径，可能泄露配置或导致进一步利用。',
    links: [{ label: 'Spring Boot Actuator 安全建议', url: 'https://docs.spring.io/spring-boot/docs/current/reference/html/actuator.html' }],
  },
  sqli_probe: {
    label: 'SQL 注入探测',
    severity: 'medium',
    detail: '请求中出现 UNION SELECT、布尔/时间盲注等 SQL 注入特征，疑似自动化或人工 SQL 注入探测。',
    links: [{ label: 'OWASP SQL 注入', url: 'https://owasp.org/www-community/attacks/SQL_Injection' }],
  },
  path_traversal_probe: {
    label: '路径穿越 / 本地文件读取探测',
    severity: 'medium',
    detail: '请求中出现 ../、%2e%2e、/etc/passwd 等路径穿越特征，疑似尝试读取服务器本地文件。',
    links: [{ label: 'OWASP 路径穿越', url: 'https://owasp.org/www-community/attacks/Path_Traversal' }],
  },
}

function timeText(value) {
  return value || '—'
}

function validateWebActivity(data) {
  if (!data || data.schemaVersion !== 1) return false
  if (data.patterns && (typeof data.patterns !== 'object' || Array.isArray(data.patterns))) return false
  if (Object.keys(data.patterns || {}).length > 40) return false
  for (const row of Object.values(data.patterns || {})) {
    if (!row || typeof row !== 'object' || !Number.isFinite(row.count)) return false
    if (row.topIps && (!Array.isArray(row.topIps) || row.topIps.length > 20)) return false
    if (row.paths && (!Array.isArray(row.paths) || row.paths.length > 10)) return false
    for (const path of row.paths || []) if (typeof path !== 'string' || path.length > 300) return false
  }
  const auth = data.authFailures
  if (auth && (!Number.isFinite(auth.total) || (auth.byIp && (!Array.isArray(auth.byIp) || auth.byIp.length > 30)))) return false
  for (const row of auth?.byIp || []) {
    if (!row || typeof row.ip !== 'string' || !Number.isFinite(row.failCount)) return false
    if (row.paths && (!Array.isArray(row.paths) || row.paths.length > 10)) return false
    if (row.successPaths && (!Array.isArray(row.successPaths) || row.successPaths.length > 10)) return false
  }
  return true
}

function geoText(geo) {
  if (!geo?.country) return ''
  return `${geo.country}${geo.city ? ` · ${geo.city}` : ''}`
}

async function enrichEvidenceGeo(activity, context = {}) {
  const patternRows = activity.patterns || {}
  const authRows = activity.authFailures?.byIp || []
  const targets = []
  const seen = new Set()
  for (const row of authRows.slice(0, 10)) {
    if (row.ip && !seen.has(row.ip)) { seen.add(row.ip); targets.push(row.ip) }
  }
  for (const pattern of Object.values(patternRows)) {
    for (const row of (pattern.topIps || []).slice(0, 3)) {
      if (row.ip && !seen.has(row.ip)) { seen.add(row.ip); targets.push(row.ip) }
    }
  }
  const lookupList = targets.slice(0, MAX_GEO_LOOKUPS_PER_SCAN)
  let lookups = 0
  let failures = 0
  const results = await mapLimit(lookupList, 4, async (ip) => {
    const result = await lookupGeo(ip, { signal: context.signal })
    if (result.attempted) {
      lookups += 1
      if (!result.geo) failures += 1
    }
    return [ip, result.geo || null]
  }, context.signal)
  const map = new Map(results)
  for (const row of authRows) row.geo = map.get(row.ip) || null
  const patterns = {}
  for (const [id, pattern] of Object.entries(patternRows)) {
    patterns[id] = {
      ...pattern,
      topIps: (pattern.topIps || []).map((row) => ({ ...row, geo: map.get(row.ip) || null })),
    }
  }
  return {
    patterns,
    authFailures: { ...(activity.authFailures || {}), byIp: authRows },
    geoLookups: lookups,
    geoFailures: failures,
  }
}

export function buildWebFindings(activity) {
  const findings = []
  const patterns = activity.patterns || {}
  for (const [patternId, row] of Object.entries(patterns)) {
    const meta = WEB_PATTERN_META[patternId]
    if (!meta || !row?.count) continue
    const topIps = row.topIps || []
    const ipText = topIps.length
      ? `主要来源：${topIps.slice(0, 5).map((item) => `${item.ip}（${item.count} 次${item.geo?.country ? `，${geoText(item.geo)}` : ''}）`).join('、')}。`
      : ''
    const pathText = row.paths?.length ? `样本路径：${row.paths.join('、')}` : ''
    findings.push({
      engine: 'web',
      category: 'web',
      severity: meta.severity,
      fingerprint: `web|pattern|${patternId}`,
      title: `Web 攻击探测 · ${meta.label}`,
      detail: `最近 ${activity.windowDays || 7} 天的 Web/应用日志中命中 ${row.count} 次「${meta.label}」。${meta.detail}采集仅来自访问日志与应用错误特征，命中不代表利用成功；请结合响应码、应用日志与补丁版本复核。`,
      evidence: `匹配次数 ${row.count}；首次 ${timeText(row.firstAt)}；最近 ${timeText(row.lastAt)}${topIps.length ? `；${ipText}` : '；未从日志行中提取到来源 IP'}${pathText ? `；${pathText}` : ''}`,
      links: meta.links || [],
      webKind: 'exploit_pattern',
      patternId,
      remediation: {
        kind: 'manual',
        reason: '核查是否命中成功及对应组件版本；及时升级/修补受影响框架，或在 WAF/反向代理限制来源。本插件不会自动封禁或修改应用。',
      },
    })
  }
  const authRows = activity.authFailures?.byIp || []
  for (const row of authRows) {
    if (!row?.ip) continue
    if (!(row.failCount >= 20 || (row.failCount >= 10 && row.successCount > 0))) continue
    const successAfter = row.successCount > 0 && row.failCount >= 10
      && Boolean(row.lastSuccessAt && row.firstFailAt && row.lastSuccessAt >= row.firstFailAt)
    const high = row.failCount >= 100 || successAfter
    const location = row.geo?.country ? `来源地区：${geoText(row.geo)}。` : ''
    const paths = row.paths?.length ? `主要认证路径：${row.paths.join('、')}。` : ''
    const successPaths = row.successPaths?.length ? `成功路径：${row.successPaths.join('、')}。` : ''
    findings.push({
      engine: 'web',
      category: 'web',
      severity: high ? 'high' : 'medium',
      fingerprint: `web|app_auth_brute|${row.ip}`,
      title: successAfter
        ? `疑似应用登录爆破后出现成功请求 · ${row.ip}`
        : `疑似应用登录接口爆破尝试 · ${row.ip}`,
      detail: `最近 ${activity.windowDays || 7} 天，该来源在疑似认证接口产生 ${row.failCount} 次 HTTP 401/403${row.successCount ? `，并有 ${row.successCount} 次 POST/PUT/PATCH 返回 2xx（可能是登录成功或业务接口状态；也可能仍被 MFA 拦截）` : ''}。${paths}${successAfter ? '成功状态出现在失败之后，请优先核实是否为授权用户或自动化客户端，并检查对应账户的会话记录。' : '请核实是否为正常失败登录；若为攻击，可在 WAF/反向代理限制该来源。'}${location}`,
      evidence: `认证失败 ${row.failCount} 次；成功状态 ${row.successCount} 次；首次失败 ${timeText(row.firstFailAt)}；最近失败 ${timeText(row.lastFailAt)}${successAfter ? `；成功路径 ${successPaths}` : ''}`,
      links: [],
      webKind: 'app_auth_brute',
      sourceIp: row.ip,
      geo: row.geo || null,
      remediation: {
        kind: 'manual',
        reason: '结合应用认证日志核实；必要时启用 MFA/速率限制/WAF，封禁异常来源并核查成功请求对应的会话。本插件不会自动封禁或修改应用。',
      },
    })
  }
  return findings
}

export async function scanWebLogs(alias, options = {}) {
  const script = await getScript()
  let result
  try {
    result = await runRemoteScript(alias, script, [], {
      interpreter: 'python3',
      elevate: 'prefer',
      timeoutMs: 45_000,
      maxOutputBytes: 2_500_000,
      signal: options.signal,
    })
  } catch (error) {
    return { ok: false, engine: 'web', error: `Web 日志检测执行失败：${error?.message || error}` }
  }
  if (result.code !== 0) {
    return { ok: false, engine: 'web', error: explainSshFailure(result) }
  }
  let activity
  try {
    activity = JSON.parse(result.stdout.trim())
  } catch {
    return { ok: false, engine: 'web', error: 'Web 日志分析结果不是有效 JSON' }
  }
  if (!validateWebActivity(activity)) {
    return { ok: false, engine: 'web', error: 'Web 日志分析结果格式不符合预期' }
  }
  // Always attach geo even when no logs? No network calls when nothing found.
  if (options.signal?.aborted) throw new Error('aborted')
  if (activity.source === 'none') {
    return {
      ok: true, engine: 'web', unavailable: true, findings: [],
      message: '未找到可读取的 Web 访问或应用日志（Apache/Nginx/Tomcat），已保留上次 Web 日志检测结果',
    }
  }
  const enriched = await enrichEvidenceGeo(activity, { signal: options.signal })
  const merged = { ...activity, ...enriched }
  const findings = buildWebFindings(merged)
  const patternSummary = Object.entries(merged.patterns || {})
    .filter(([id, row]) => WEB_PATTERN_META[id] && row.count)
    .map(([id, row]) => ({ id, count: row.count }))
    .sort((a, b) => b.count - a.count)
  const webInfo = {
    collectedAt: activity.generatedAt,
    windowDays: activity.windowDays,
    windowStart: activity.windowStart,
    windowEnd: activity.windowEnd,
    source: activity.source,
    sources: activity.sources || [],
    scannedFiles: activity.scannedFiles || 0,
    parsedLines: activity.parsedLines || 0,
    matchedEvents: activity.matchedEvents || 0,
    patterns: patternSummary,
    authFailureTotal: merged.authFailures?.total || 0,
    authFailByIp: (merged.authFailures?.byIp || []).slice(0, 12),
    geoProvider: 'ipwho.is',
    geoLookups: merged.geoLookups,
    geoFailures: merged.geoFailures,
  }
  return {
    ok: true, engine: 'web', findings, webInfo,
    message: `Web 日志 ${activity.scannedFiles} 个文件：命中 ${patternSummary.length} 类特征（共 ${activity.matchedEvents} 次）；认证失败 ${webInfo.authFailureTotal} 次`,
  }
}
