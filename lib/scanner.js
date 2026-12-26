import fs from 'node:fs/promises'
import path from 'node:path'
import crypto from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { runRemoteScript, explainSshFailure } from './ssh.js'
import { profileSteps, profileLabel } from './schedule.js'
import { findingId, normalizeSeverity, sortFindings, summarizeFindings, applyAcknowledgements } from './findings.js'
import { scanLynis } from './lynis.js'
import { scanDebsecan, scanOsvUbuntu, scanRpmDistro, scanSuseUpdates, scanAlpineDistro, scanComponentVulns } from './vuln.js'
import { scanYara, scanRkhunter } from './malware.js'
import { scanLoginLogs } from './login.js'
import { scanWebLogs } from './weblogs.js'
import { enrichFindingsRisk } from './intel.js'
import { evaluateSysctlConfig } from './config.js'
import { evaluateRuntimes, evaluateOsLifecycle } from './lifecycle.js'
import { resolveModules, moduleInfoView } from './modules.js'
import { detectPlatform, platformSummary, SUPPORT_TIERS } from './platform.js'
import { evaluateBaselinePolicies } from './baseline.js'
import { annotateFindings } from './policies.js'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const COLLECT_PATH = path.join(HERE, '..', 'scripts', 'collect.py')
const BASELINE_INTERVAL_MS = 7 * 24 * 3600 * 1000
let collectScriptCache = null

function topologyFingerprint(facts) {
  const ports = (facts.ports || []).map((p) => `${p.protocol || ''}:${p.port}:${p.process || ''}`).sort()
  const services = [...(facts.servicesRunning || [])].map(String).sort()
  const runtimes = (facts.runtimes || []).map((r) => `${r.productId || r.name || ''}@${r.version || ''}`).sort()
  return crypto.createHash('sha256').update(JSON.stringify({ ports, services, runtimes })).digest('hex').slice(0, 16)
}

/** Pure schedule decision for the weekly/change-triggered Lynis baseline. */
export function baselineSchedule({
  profile = 'standard', baselineMode = 'auto', previousSnapshot = null, topologyHash = '', now = Date.now(),
}) {
  const baselinePrev = previousSnapshot?.baseline || null
  const checkedAt = baselinePrev?.checkedAt || (baselinePrev ? previousSnapshot?.collectedAt : null)
  const parsed = checkedAt ? Date.parse(checkedAt) : NaN
  const age = Number.isFinite(parsed) ? now - parsed : Infinity
  const topologyChanged = Boolean(baselinePrev?.checkedHash && baselinePrev.checkedHash !== topologyHash)
  let reason = null
  if (!baselinePrev) reason = '首次巡检需建立基线'
  else if (topologyChanged) reason = '服务、端口或运行时拓扑发生变化'
  else if (!(age < BASELINE_INTERVAL_MS)) reason = '已超过 7 天基线周期'
  const forced = profile === 'full' || baselineMode === 'on'
  return {
    needsBaseline: forced || Boolean(reason),
    forced, reason, topologyChanged, checkedAt,
    baselinePrev,
  }
}

async function getCollectScript() {
  if (!collectScriptCache) collectScriptCache = await fs.readFile(COLLECT_PATH, 'utf8')
  return collectScriptCache
}

export class ScanError extends Error {
  constructor(message, details = {}) {
    super(message)
    this.name = 'ScanError'
    this.details = details
  }
}

function makeSteps(profile) {
  if (profile === 'quick') return [{ id: 'facts', label: '基础信息采集', status: 'pending', message: '' }]
  if (profile === 'full') {
    return [
      { id: 'facts', label: '基础信息采集', status: 'pending', message: '' },
      { id: 'login', label: '登录日志异常检测', status: 'pending', message: '' },
      { id: 'web', label: 'Web 攻击日志检测', status: 'pending', message: '' },
      { id: 'baseline', label: 'Lynis 登录与配置基线', status: 'pending', message: '' },
      { id: 'vuln', label: '漏洞与组件情报匹配', status: 'pending', message: '' },
      { id: 'malware', label: 'YARA / rkhunter 恶意文件检查', status: 'pending', message: '' },
    ]
  }
  return [
    { id: 'facts', label: '基础信息采集', status: 'pending', message: '' },
    { id: 'login', label: '登录日志异常检测', status: 'pending', message: '' },
    { id: 'web', label: 'Web 攻击日志检测', status: 'pending', message: '' },
    { id: 'baseline', label: 'Lynis 登录与配置基线', status: 'pending', message: '' },
    { id: 'vuln', label: '漏洞与组件情报匹配', status: 'pending', message: '' },
  ]
}

export function plannedSteps(profile) {
  return makeSteps(profile).map((step) => ({ ...step }))
}

function stampStep(steps, id, patch) {
  const now = new Date().toISOString()
  const step = steps.find((x) => x.id === id)
  if (!step) return
  const was = step.status
  Object.assign(step, patch)
  if (was === 'pending' && patch.status === 'running') step.startedAt = now
  if (['ok', 'error', 'skipped', 'missing_dependency', 'partial'].includes(patch.status)) step.finishedAt = now
}

function parseFactsOutput(stdout) {
  let facts
  try { facts = JSON.parse(stdout.trim()) } catch { throw new Error('节点采集结果不是有效 JSON') }
  if (!facts || facts.schemaVersion !== 1 || !facts.os || !Array.isArray(facts.packages)) {
    throw new Error('节点采集结果格式不符合预期')
  }
  return facts
}

function engineFindingsWithIds(nodeId, engineFindings, now) {
  const seen = new Set()
  const out = []
  for (const finding of engineFindings) {
    if (!finding.fingerprint || seen.has(finding.fingerprint)) continue
    seen.add(finding.fingerprint)
    out.push({
      ...finding,
      severity: normalizeSeverity(finding.severity),
      id: findingId(nodeId, finding.fingerprint),
      firstSeenAt: now,
      lastSeenAt: now,
      isNew: true,
      stale: false,
    })
  }
  return out
}

function mergeEngineFindings({ nodeId, now, previous, engineStatus, collected, carriedEngines = new Set() }) {
  const previousFindings = previous?.findings || []
  const prevByEngine = new Map()
  for (const finding of previousFindings) {
    if (!prevByEngine.has(finding.engine)) prevByEngine.set(finding.engine, [])
    prevByEngine.get(finding.engine).push(finding)
  }
  const prevByFingerprint = new Map(previousFindings.map((f) => [f.fingerprint, f]))
  const final = []
  const resolved = []
  const evaluatedEngines = new Set(Object.keys(engineStatus))

  for (const [engine, status] of Object.entries(engineStatus)) {
    const prevList = prevByEngine.get(engine) || []
    if (status === 'ok') {
      const incoming = collected.get(engine) || []
      const seen = new Set()
      for (const finding of incoming) {
        if (seen.has(finding.fingerprint)) continue
        seen.add(finding.fingerprint)
        const old = prevByFingerprint.get(finding.fingerprint)
        final.push({
          ...finding,
          severity: normalizeSeverity(finding.severity),
          id: findingId(nodeId, finding.fingerprint),
          firstSeenAt: old?.firstSeenAt || now,
          lastSeenAt: now,
          isNew: !old,
          stale: false,
        })
      }
      for (const old of prevList) {
        if (!seen.has(old.fingerprint)) {
          resolved.push({
            fingerprint: old.fingerprint,
            engine: old.engine,
            title: old.title,
            severity: old.severity,
            resolvedAt: now,
          })
        }
      }
    } else {
      // An engine that did not complete must not make old findings look fixed.
      for (const old of prevList) final.push({ ...old, isNew: false, stale: true })
    }
  }

  for (const [engine, list] of prevByEngine) {
    if (evaluatedEngines.has(engine)) continue
    for (const old of list) {
      if (carriedEngines.has(engine)) final.push({ ...old, isNew: false, stale: false })
      else final.push({ ...old, isNew: false, stale: true, disabledModule: true })
    }
  }
  return { findings: sortFindings(final), resolved }
}

function unavailableStep(step, message, missing = false) {
  return { status: missing ? 'missing_dependency' : 'error', message }
}

export async function scanNode(options) {
  const {
    alias, nodeId, profile = 'standard', previousSnapshot = null,
    signal = null, onSteps = null, acknowledgements = [], modules = null,
    globalPolicyOverrides = {}, nodePolicyOverrides = {},
  } = options
  const now = new Date().toISOString()
  const steps = makeSteps(profile)
  const notify = () => { if (typeof onSteps === 'function') onSteps(steps.map((s) => ({ ...s }))) }
  const engineStatus = {}
  const carriedEngines = new Set()
  const collected = new Map()
  let facts = null
  let baselineSummary = previousSnapshot?.baseline || null
  let loginInfo = previousSnapshot?.loginInfo || null
  let webInfo = previousSnapshot?.webInfo || null
  let lifecycleInfo = previousSnapshot?.lifecycleInfo || null
  let resolvedModules = null
  let moduleInfo = previousSnapshot?.moduleInfo || null
  // ---- facts (mandatory) ------------------------------------------------
  stampStep(steps, 'facts', { status: 'running' }); notify()
  try {
    const script = await getCollectScript()
    const prevJavaHash = previousSnapshot?.facts?.javaInventory?.hash || null
    const collectArgs = prevJavaHash ? [`--prev-java-hash=${prevJavaHash}`] : []
    const result = await runRemoteScript(alias, script, collectArgs, {
      elevate: 'prefer', interpreter: 'python3', timeoutMs: 60_000, maxOutputBytes: 3_000_000, signal,
    })
    if (result.code !== 0) throw new ScanError(explainSshFailure(result))
    facts = parseFactsOutput(result.stdout)
    let javaReused = 0
    if (facts.javaInventory?.skipped) {
      const previousJava = (previousSnapshot?.facts?.components || []).filter((c) => c.ecosystem === 'Maven')
      facts.components = [
        ...(facts.components || []).filter((c) => c.ecosystem !== 'Maven'),
        ...previousJava,
      ]
      javaReused = previousJava.length
      facts.javaInventory = { ...facts.javaInventory, reused: javaReused }
    }
    if (facts.components?.length && facts.discovery) {
      facts.discovery.ecosystems = [...new Set([
        ...(facts.discovery.ecosystems || []),
        ...facts.components.map((c) => c.ecosystem).filter(Boolean),
      ])].sort()
    }
    stampStep(steps, 'facts', {
      status: 'ok',
      message: `${facts.os.prettyName} · ${facts.packageCount} 个系统包 · ${facts.components.length} 个应用组件${javaReused ? `（Java 清单无变化，复用 ${javaReused} 项）` : ''}`,
    })
    const platform = detectPlatform(facts.os)
    resolvedModules = resolveModules(modules, facts, profile, { globalPolicyOverrides, nodePolicyOverrides })
    moduleInfo = moduleInfoView(resolvedModules)
    for (const step of steps) {
      if (step.id !== 'facts' && !resolvedModules.enabled.has(step.id)) {
        stampStep(steps, step.id, { status: 'skipped', message: resolvedModules.reasons[step.id]?.reason || '模块未启用' })
      }
    }
    notify()
  } catch (error) {
    stampStep(steps, 'facts', { status: 'error', message: error?.message || String(error) }); notify()
    throw error instanceof ScanError ? error : new ScanError(error?.message || String(error))
  }
  notify()
  const components = (facts.components || []).map((comp) => ({
    ...comp,
    coverage: comp.ecosystem ? 'osv' : 'uncovered',
    coverageNote: comp.ecosystem
      ? '已按组件生态与精确版本查询 OSV.dev'
      : '无生态包清单可匹配；已登记版本，但首版无法自动覆盖该二进制的漏洞',
  }))

  // ---- deterministic, reversible configuration checks --------------------
  if (resolvedModules.enabled.has('config') && facts.sysctl && typeof facts.sysctl === 'object') {
    engineStatus.config = 'ok'
    collected.set('config', evaluateSysctlConfig(facts.sysctl))
  }

  // ---- built-in security baseline policy pack (read-only, facts only) ----
  {
    const policyPlatform = detectPlatform(facts.os)
    if (profile !== 'quick' && policyPlatform.supportTier !== SUPPORT_TIERS.unsupported) {
      engineStatus.policy = 'ok'
      const enabledPolicyIds = new Set((resolvedModules?.adaptive?.coverage?.policies || [])
        .filter((p) => p.enabled).map((p) => p.id))
      collected.set('policy', evaluateBaselinePolicies(facts).filter((f) => enabledPolicyIds.has(f.policyId)))
    }
  }

  // ---- login logs -------------------------------------------------------
  if (resolvedModules.enabled.has('login')) {
    stampStep(steps, 'login', { status: 'running' }); notify()
    try {
      const login = await scanLoginLogs(alias, { previousLoginInfo: previousSnapshot?.loginInfo || null, signal })
      if (login.ok && !login.unavailable) {
        engineStatus.login = 'ok'
        collected.set('login', login.findings || [])
        loginInfo = login.loginInfo
        stampStep(steps, 'login', { status: 'ok', message: login.message || `登录日志异常 ${login.findings.length} 条` })
      } else if (login.ok && login.unavailable) {
        engineStatus.login = 'skipped'
        stampStep(steps, 'login', { status: 'skipped', message: login.message || '未找到登录日志' })
      } else {
        engineStatus.login = 'error'
        stampStep(steps, 'login', { status: 'error', message: login.error || '登录日志扫描失败' })
      }
    } catch (error) {
      if (signal?.aborted) throw error
      engineStatus.login = 'error'
      stampStep(steps, 'login', { status: 'error', message: `登录日志扫描失败：${error?.message || error}` })
    }
    notify()
  }

  // ---- Web / application attack logs ------------------------------------
  if (resolvedModules.enabled.has('web')) {
    stampStep(steps, 'web', { status: 'running' }); notify()
    try {
      const web = await scanWebLogs(alias, { signal })
      if (web.ok && !web.unavailable) {
        engineStatus.web = 'ok'
        collected.set('web', web.findings || [])
        webInfo = web.webInfo
        stampStep(steps, 'web', { status: 'ok', message: web.message || `Web 攻击日志发现 ${web.findings.length} 条` })
      } else if (web.ok && web.unavailable) {
        engineStatus.web = 'skipped'
        stampStep(steps, 'web', { status: 'skipped', message: web.message || '未找到 Web 访问日志' })
      } else {
        engineStatus.web = 'error'
        stampStep(steps, 'web', { status: 'error', message: web.error || 'Web 日志扫描失败' })
      }
    } catch (error) {
      if (signal?.aborted) throw error
      engineStatus.web = 'error'
      stampStep(steps, 'web', { status: 'error', message: `Web 日志扫描失败：${error?.message || error}` })
    }
    notify()
  }

  // ---- baseline (Lynis) -------------------------------------------------
  const topologyHash = topologyFingerprint(facts)
  const baselineMode = resolvedModules.reasons?.baseline?.mode || 'auto'
  const baselinePlan = baselineSchedule({ profile, baselineMode, previousSnapshot, topologyHash, now: Date.parse(now) })
  const baselinePrev = baselinePlan.baselinePrev
  const baselineCheckedAt = baselinePlan.checkedAt
  const baselineReason = baselinePlan.reason
  const baselineEnabled = resolvedModules.enabled.has('baseline')
  const needsBaseline = baselineEnabled && baselinePlan.needsBaseline
  if (baselineEnabled && !needsBaseline) {
    if (baselinePrev) {
      baselineSummary = {
        ...baselinePrev,
        checkedAt: baselinePrev.checkedAt || baselineCheckedAt,
        checkedHash: baselinePrev.checkedHash || topologyHash,
        deferred: true,
        deferredAt: now,
        topologyHash,
      }
    }
    carriedEngines.add('lynis')
    stampStep(steps, 'baseline', {
      status: 'skipped',
      message: `Lynis 基线未到期（每 7 天或服务/端口/运行时变化时运行；上次 ${baselineCheckedAt || '未知'}）；已保留上次基线结果`,
    })
  }
  if (needsBaseline) {
    stampStep(steps, 'baseline', { status: 'running' }); notify()
    if (!facts.tools?.lynis?.installed) {
      engineStatus.lynis = 'missing'
      stampStep(steps, 'baseline', { ...unavailableStep(steps, '节点未安装 Lynis，可先在节点卡片中准备轻量依赖', true) })
    } else {
      const lynis = await scanLynis(alias, { signal })
      if (lynis.ok) {
        engineStatus.lynis = 'ok'
        collected.set('lynis', lynis.findings)
        baselineSummary = {
          hardeningIndex: lynis.hardeningIndex ?? null,
          warningCount: lynis.parsed.warnings.length,
          suggestionCount: lynis.parsed.suggestions.length,
          testsExecuted: lynis.parsed.testsExecuted,
          checkedAt: now,
          checkedHash: topologyHash,
          checkedReason: baselineReason || (profile === 'full' ? '深度/完整巡检' : baselineMode === 'on' ? '模块策略强制开启' : '手动触发'),
        }
        stampStep(steps, 'baseline', { status: 'ok', message: `加固指数 ${baselineSummary.hardeningIndex ?? '—'} · ${baselineSummary.warningCount} 条警告 · ${baselineSummary.suggestionCount} 条建议` })
      } else {
        engineStatus.lynis = lynis.missing?.length ? 'missing' : 'error'
        stampStep(steps, 'baseline', { status: lynis.missing?.length ? 'missing_dependency' : 'error', message: lynis.error || 'Lynis 执行失败' })
      }
    }
    notify()
  }

  // ---- vulnerabilities + components ------------------------------------
  const needsVuln = resolvedModules.enabled.has('vuln')
  let vulnInfo = { ...(previousSnapshot?.vulnInfo || {}) }
  if (needsVuln) {
    stampStep(steps, 'vuln', { status: 'running' }); notify()
    const messages = []
    let completed = 0
    let problems = 0
    let missingOnly = true
    const platform = detectPlatform(facts.os)
    const vulnEngines = []
    if (platform.capabilities.vuln) {
      if (platform.vulnEngine === 'debsecan') vulnEngines.push('debsecan')
      else if (platform.vulnEngine === 'osv-usn') vulnEngines.push('osv')
      else if (platform.vulnEngine === 'rpm') vulnEngines.push('rpm')
      else vulnEngines.push(platform.vulnEngine)
    }
    const activeEcosystems = new Set(resolvedModules.adaptive.ecosystems)
    const queriedComponents = components.filter((comp) => comp.ecosystem && activeEcosystems.has(comp.ecosystem))
    if (queriedComponents.length) vulnEngines.push('osv-components')

    try {
      if (platform.capabilities.vuln && platform.vulnEngine === 'debsecan') {
        const deb = await scanDebsecan(alias, facts.os, facts.packages, { signal })
        if (deb.ok) {
          engineStatus.debsecan = 'ok'
          collected.set('debsecan', deb.findings)
          vulnInfo.debsecanUnfixedCount = deb.unfixedCount || 0
          vulnInfo.debsecanAllCount = deb.allCount || 0
          messages.push(`Debian 安全跟踪：${deb.findings.length} 个有可用更新，${deb.unfixedCount} 个暂无发行版修复`)
          completed += 1
        } else if (deb.missing?.length) {
          engineStatus.debsecan = 'missing'
          messages.push('Debian 漏洞匹配缺少 debsecan')
          problems += 1
        } else if (!deb.skipped) {
          engineStatus.debsecan = 'error'
          messages.push(deb.error || 'debsecan 执行失败')
          problems += 1
          missingOnly = false
        }
      } else if (platform.capabilities.vuln && platform.vulnEngine === 'osv-usn') {
        const osv = await scanOsvUbuntu(facts.os, facts.packages, {
          signal, upgradable: facts.upgradable || [], upgradablePackages: facts.upgradablePackages || [],
        })
        if (osv.ok) {
          engineStatus.osv = 'ok'
          collected.set('osv', osv.findings)
          vulnInfo.osvUnfixedCount = osv.unfixedCount || 0
          vulnInfo.osvUnfixedHighCount = osv.unfixedHighCount || 0
          vulnInfo.osvSourcePackagesQueried = osv.sourcePackagesQueried || 0
          vulnInfo.osvSourcePackagesTotal = osv.sourcePackagesTotal || 0
          vulnInfo.osvScope = osv.scope || 'all'
          vulnInfo.osvFallbackSourcePackages = osv.fallbackSourcePackages || 0
          vulnInfo.osvUsnSourcePackages = osv.usnEnrichedSourcePackages || 0
          vulnInfo.osvUsnFetchedPages = osv.usnFetchedPages || 0
          vulnInfo.osvUsnPageErrors = osv.usnPageErrors || []
          messages.push(`Ubuntu OSV/USN：${osv.findings.length} 个发现（${osv.usnEnrichedSourcePackages || 0} 个大型源包已由 Ubuntu 安全公告补全 CVE，${osv.fallbackSourcePackages || 0} 个仍按可用更新提示），另有 ${osv.unfixedCount} 个暂无发行版修复`)
          completed += 1
        } else if (!osv.skipped) {
          engineStatus.osv = 'error'
          messages.push(osv.error || 'OSV 发行版查询失败')
          problems += 1
          missingOnly = false
        }
      } else if (platform.capabilities.vuln && platform.vulnEngine === 'rpm') {
        const rpm = await scanRpmDistro(facts.os, facts.packages, {
          signal, upgradable: facts.upgradable || [], upgradablePackages: facts.upgradablePackages || [],
        })
        if (rpm.ok) {
          engineStatus.rpm = 'ok'
          collected.set('rpm', rpm.findings)
          vulnInfo.rpmUnfixedCount = rpm.unfixedCount || 0
          vulnInfo.rpmFallbackSourcePackages = rpm.fallbackSourcePackages || 0
          vulnInfo.rpmSourcePackagesQueried = rpm.sourcePackagesQueried || 0
          vulnInfo.rpmSourcePackagesTotal = rpm.sourcePackagesTotal || 0
          vulnInfo.rpmScope = rpm.scope || 'upgradable'
          vulnInfo.rpmTruncatedTargets = rpm.truncatedTargets || 0
          vulnInfo.rpmEcosystems = rpm.ecosystems || []
          vulnInfo.rpmNoAdvisorySource = rpm.noAdvisorySource === true
          messages.push(rpm.noAdvisorySource || platform.vulnCoverage === 'update-only'
            ? `RPM 系漏洞覆盖：该发行版暂无逐条安全公告源，按可用更新提示列出 ${rpm.findings.length} 个源包`
            : `RPM 发行版公告（${rpm.ecosystems.join('、')}）：${rpm.findings.length} 个发现（${rpm.fallbackSourcePackages || 0} 个源包按可用更新提示兜底${rpm.unfixedCount ? `，另有 ${rpm.unfixedCount} 条暂无修复版本` : ''}${rpm.truncatedTargets ? `，超出单次上限的 ${rpm.truncatedTargets} 个软件包未查询` : ''}）`)
          completed += 1
        } else {
          engineStatus.rpm = 'error'
          messages.push(rpm.error || 'RPM 发行版漏洞查询失败')
          problems += 1
          missingOnly = false
        }
      } else if (platform.capabilities.vuln && platform.vulnEngine === 'suse') {
        const suse = await scanSuseUpdates(facts.os, facts.packages, { signal, upgradable: facts.upgradable || [] })
        if (suse.ok) {
          engineStatus.suse = 'ok'
          collected.set('suse', suse.findings)
          vulnInfo.suseFallbackSourcePackages = suse.fallbackSourcePackages || 0
          messages.push(`SUSE/openSUSE 只读覆盖（Tier 2）：按可用更新提示列出 ${suse.findings.length} 个源包，不自动生成 zypper 修复方案`)
          completed += 1
        } else {
          engineStatus.suse = 'error'
          messages.push(suse.error || 'SUSE 更新查询失败')
          problems += 1
          missingOnly = false
        }
      } else if (platform.capabilities.vuln && platform.vulnEngine === 'alpine') {
        const alpine = await scanAlpineDistro(facts.os, facts.packages, {
          signal, upgradable: facts.upgradable || [], upgradablePackages: facts.upgradablePackages || [],
        })
        if (alpine.ok) {
          engineStatus.alpine = 'ok'
          collected.set('alpine', alpine.findings)
          vulnInfo.alpineUnfixedCount = alpine.unfixedCount || 0
          vulnInfo.alpineFallbackSourcePackages = alpine.fallbackSourcePackages || 0
          vulnInfo.alpineSourcePackagesQueried = alpine.sourcePackagesQueried || 0
          vulnInfo.alpineSourcePackagesTotal = alpine.sourcePackagesTotal || 0
          vulnInfo.alpineScope = alpine.scope || 'upgradable'
          vulnInfo.alpineEcosystem = alpine.ecosystem || null
          messages.push(`Alpine OSV（${alpine.ecosystem}）：${alpine.findings.length} 个发现（${alpine.fallbackSourcePackages || 0} 个包按可用更新提示兜底${alpine.unfixedCount ? `，另有 ${alpine.unfixedCount} 条暂无修复版本` : ''}${alpine.truncatedTargets ? `，超出单次上限的 ${alpine.truncatedTargets} 个软件包未查询` : ''}）`)
          completed += 1
        } else {
          engineStatus.alpine = 'error'
          messages.push(alpine.error || 'OSV Alpine 查询失败')
          problems += 1
          missingOnly = false
        }
      } else {
        messages.push(platform.vulnReason || `当前发行版暂无系统包漏洞引擎（${facts.os.prettyName}）`)
      }

      if (queriedComponents.length) {
        const compResult = await scanComponentVulns(queriedComponents, { signal })
        if (compResult.ok) {
          engineStatus['osv-components'] = 'ok'
          collected.set('osv-components', compResult.findings)
          vulnInfo.componentQueried = compResult.queriedComponents ?? queriedComponents.length
          vulnInfo.componentSkipped = compResult.skippedComponents ?? 0
          messages.push(`组件 OSV：${compResult.findings.length} 个匹配${compResult.skippedComponents ? `（跳过 ${compResult.skippedComponents} 个上限外组件）` : ''}`)
          completed += 1
        } else {
          engineStatus['osv-components'] = 'error'
          messages.push(compResult.error || '组件 OSV 查询失败')
          problems += 1
          missingOnly = false
        }
      }
      const activeProducts = new Set(resolvedModules.adaptive.lifecycleProducts)
      try {
        const lifecycle = await evaluateRuntimes((facts.runtimes || []).filter((r) => !r.productId || activeProducts.has(r.productId)), { signal })
        let osLifecycle = { findings: [], info: null }
        try {
          osLifecycle = await evaluateOsLifecycle(facts.os, { signal })
        } catch (error) {
          if (signal?.aborted) throw error
          osLifecycle = { findings: [], info: { errors: [error?.message || String(error)] } }
        }
        lifecycle.findings = [...lifecycle.findings, ...(osLifecycle.findings || [])]
        lifecycle.info = { ...lifecycle.info, os: osLifecycle.info }
        if (lifecycle.info.errors.length) {
          engineStatus.lifecycle = 'error'
          messages.push(`运行时生命周期查询失败：${lifecycle.info.errors[0]}`)
          problems += 1
          missingOnly = false
        } else {
          engineStatus.lifecycle = 'ok'
          collected.set('lifecycle', lifecycle.findings)
          if (lifecycle.findings.length) messages.push(`运行时生命周期：${lifecycle.findings.length} 条提示`)
        }
        lifecycleInfo = lifecycle.info
      } catch (error) {
        if (signal?.aborted) throw error
        engineStatus.lifecycle = 'error'
        lifecycleInfo = { ...(lifecycleInfo || {}), errors: [error?.message || String(error)], fetchedAt: new Date().toISOString() }
        messages.push(`运行时生命周期查询失败：${error?.message || error}`)
        problems += 1
        missingOnly = false
      }
      vulnInfo.unfixedTotal = (vulnInfo.debsecanUnfixedCount || 0) + (vulnInfo.osvUnfixedCount || 0) + (vulnInfo.rpmUnfixedCount || 0) + (vulnInfo.alpineUnfixedCount || 0)
      vulnInfo.unfixedHigh = vulnInfo.osvUnfixedHighCount || 0
      const status = problems === 0
        ? (completed > 0 ? 'ok' : 'skipped')
        : completed > 0 ? 'partial' : missingOnly ? 'missing_dependency' : 'error'
      stampStep(steps, 'vuln', { status, message: messages.join('；') })
    } catch (error) {
      if (signal?.aborted) throw error
      // Only the engines relevant to this OS/component set are marked; the
      // other OS's engine must not be reported as failed or overwrite its data.
      for (const engine of vulnEngines) if (!(engine in engineStatus)) engineStatus[engine] = 'error'
      stampStep(steps, 'vuln', { status: completed > 0 ? 'partial' : 'error', message: `漏洞情报查询中断：${error?.message || error}` })
    }
    notify()
  }

  // ---- malware (YARA + limited rkhunter) --------------------------------
  const needsMalware = resolvedModules.enabled.has('malware')
  let malwareInfo = { ...(previousSnapshot?.malwareInfo || {}) }
  if (needsMalware) {
    stampStep(steps, 'malware', { status: 'running' }); notify()
    const messages = []
    let ran = 0
    let problems = 0
    let missingOnly = true
    for (const [engine, installed, runner] of [
      ['yara', facts.tools?.yara?.installed, scanYara],
      ['rkhunter', facts.tools?.rkhunter?.installed, scanRkhunter],
    ]) {
      if (!installed) {
        engineStatus[engine] = 'missing'
        messages.push(`${engine === 'yara' ? 'YARA' : 'rkhunter'} 未安装`)
        problems += 1
        continue
      }
      try {
        const result = await runner(alias, { signal })
        if (result.ok) {
          engineStatus[engine] = 'ok'
          collected.set(engine, result.findings)
          if (engine === 'yara') {
            malwareInfo.yara = { scannedFiles: result.scannedFiles, totalMatches: result.totalMatches, totalMatchedRules: result.findings.length, matchesCapped: result.matchesCapped, rules: result.rules, scanScope: result.scanScope }
            messages.push(`YARA ${result.scannedFiles} 个文件 / ${result.totalMatches} 个命中`)
          } else {
            malwareInfo.rkhunter = { warnings: result.warnings, tests: result.tests }
            messages.push(`rkhunter ${result.warnings} 条警告`)
          }
          ran += 1
        } else {
          engineStatus[engine] = result.missing?.length ? 'missing' : 'error'
          messages.push(result.error || `${engine} 执行失败`)
          problems += 1
          if (!result.missing?.length) missingOnly = false
        }
      } catch (error) {
        if (signal?.aborted) throw error
        engineStatus[engine] = 'error'
        messages.push(`${engine === 'yara' ? 'YARA' : 'rkhunter'} 执行失败：${error?.message || error}`)
        problems += 1
        missingOnly = false
      }
    }
    const status = problems === 0 ? 'ok' : ran > 0 ? 'partial' : missingOnly ? 'missing_dependency' : 'error'
    stampStep(steps, 'malware', { status, message: messages.join('；') })
    notify()
  }

  const merged = mergeEngineFindings({ nodeId, now, previous: previousSnapshot, engineStatus, collected, carriedEngines })
  let finalFindings = merged.findings
  let riskIntel = previousSnapshot?.riskIntel || null
  if (needsVuln) {
    try {
      const oldByFp = new Map((previousSnapshot?.findings || []).map((f) => [f.fingerprint, f]))
      const intel = await enrichFindingsRisk(finalFindings, { signal })
      finalFindings = sortFindings(intel.findings.map((f) => {
        if (f.kev || f.epss) return f
        const old = oldByFp.get(f.fingerprint)
        return old && (old.kev || old.epss)
          ? { ...f, kev: f.kev ?? old.kev ?? null, epss: f.epss ?? old.epss ?? null }
          : f
      }))
      riskIntel = { ...intel.info, fetchedAt: new Date().toISOString() }
    } catch (error) {
      if (signal?.aborted) throw error
      riskIntel = { ...(previousSnapshot?.riskIntel || {}), error: error?.message || String(error), fetchedAt: new Date().toISOString() }
    }
  }
  finalFindings = sortFindings(applyAcknowledgements(annotateFindings(finalFindings), acknowledgements, nodeId))
  const summary = summarizeFindings(finalFindings)
  summary.unfixedTotal = vulnInfo.unfixedTotal || 0
  summary.unfixedHigh = vulnInfo.unfixedHigh || 0
  if (baselineSummary?.hardeningIndex !== undefined) summary.hardeningIndex = baselineSummary.hardeningIndex
  const snapshot = {
    collectedAt: now,
    profile,
    profileLabel: profileLabel(profile),
    facts,
    components,
    findings: finalFindings,
    resolved: merged.resolved,
    summary,
    engines: engineStatus,
    baseline: baselineSummary,
    loginInfo,
    webInfo,
    vulnInfo,
    lifecycleInfo,
    moduleInfo,
    platform: platformSummary(detectPlatform(facts.os)),
    policyCoverage: resolvedModules?.adaptive?.coverage || null,
    malwareInfo,
    riskIntel,
    scanMeta: {
      shas: {},
      profile,
    },
  }
  return { snapshot, steps }
}

export function snapshotView(snapshot) {
  if (!snapshot) return null
  const facts = snapshot.facts ? { ...snapshot.facts } : null
  if (facts) delete facts.packages
  return {
    ...snapshot,
    facts,
  }
}

export function stepStatusToJob(steps) {
  if (!Array.isArray(steps) || steps.length === 0) return 'succeeded'
  if (steps.some((s) => s.status === 'error')) return 'partial'
  if (steps.some((s) => s.status === 'missing_dependency' || s.status === 'skipped' || s.status === 'partial')) return 'partial'
  if (steps.some((s) => s.status === 'pending' || s.status === 'running')) return 'partial'
  return 'succeeded'
}
