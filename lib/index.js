import crypto from 'node:crypto'
import path from 'node:path'
import { Store, resolveDataDir, migrateLegacyDataDir } from './store.js'
import { listSshCandidates } from './ssh.js'
import { shortHash, applyAcknowledgements, summarizeFindings } from './findings.js'
import { normalizeModules, resolveModules, moduleInfoView } from './modules.js'
import {
  isPackageRemediation, isSysctlRemediation, isAutoRemediation, remediationKind, remediationManager,
  normalizeFindingRemediation, normalizePlanRecord, normalizeRemediation, planPackageManager,
} from './remediation-schema.js'
import { detectPlatform, probeHostPlatform, platformSummary } from './platform.js'
import { POLICY_DEFS, POLICY_BY_ID, POLICY_LIBRARY_VERSION, normalizePolicyState, policyEnabled } from './policies.js'
import {
  AI_NOTICE_VERSION, AI_PROMPT_VERSION, normalizeAiState, getDefaultSelection, getLlm,
  isAiConsentValid, buildAiEvidence, evidenceFingerprint, analyzeWithDshModel,
  adviseBatchOrderWithDshModel, sanitizeAiText,
  buildPolicySuggestionEvidence, suggestPolicyWithDshModel, AI_POLICY_PROMPT_VERSION,
} from './ai.js'
import {
  defaultSchedule, normalizeSchedule, computeNextRun, isScanProfile, profileLabel,
} from './schedule.js'
import { scanNode, plannedSteps, snapshotView, stepStatusToJob } from './scanner.js'
import {
  simulateUpgrade, simulateDnfUpgrade, simulateApkUpgrade, sameSourceBinaryPackages, analyzeUpgradeSimulation, upgradeImpact, validatePackageNames,
  applyAptUpgrade, applyDnfUpgrade, applyApkUpgrade, prepareNodeDependencies, commandPreview, commandPreviewForManager, dnfSpecForChange, validatePlanId,
  applySysctlHardening, rollbackSysctlHardening, validateSysctlSettings,
  readSysctlValues,
} from './remediation.js'

// Plugin build 0.4.0-alpha.1: DSH default-model advisory + routine scan cadence.
export const name = 'dsh-smart-audit'
export const inject = ['connection']

const MAX_JOBS = 200
const MAX_PLANS = 40
const MAX_BATCHES = 20
const MAX_BATCH_ITEMS = 20
const SNAPSHOT_SCHEMA_VERSION = 4
const SCHEDULER_INTERVAL_MS = 30_000
const CANDIDATE_TTL_MS = 60_000

function userError(message, status = 400) {
  const error = new Error(message)
  error.status = status
  return error
}

function newId(prefix, bytes = 6) {
  return `${prefix}_${crypto.randomBytes(bytes).toString('hex')}`
}

function nowIso() {
  return new Date().toISOString()
}

function sleepMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

function normalizePolicyOverrides(input) {
  return normalizePolicyState({ overrides: input && typeof input === 'object' && !Array.isArray(input) ? input : {} }).overrides
}

function jobSummary(job) {
  return {
    id: job.id, nodeId: job.nodeId, nodeAlias: job.nodeAlias,
    profile: job.profile, profileLabel: job.profileLabel, trigger: job.trigger,
    status: job.status, createdAt: job.createdAt || null,
    startedAt: job.startedAt || null, finishedAt: job.finishedAt || null,
    currentStep: job.currentStep || null, steps: job.steps || [],
    summary: job.summary || null, error: job.error || null,
    verificationForPlanId: job.verificationForPlanId || null,
  }
}

export class SmartAuditService {
  constructor(options = {}) {
    this.store = new Store(options.file || path.join(options.dataDir || resolveDataDir(), 'state.json'))
    this.queue = []
    this.running = null
    this.draining = false
    this.applyBusy = false
    this.disposed = false
    this.schedulerTimer = null
    this.candidates = null
    this.candidatesAt = 0
    this.prepareInFlight = new Set()
    this.batchRunner = null
    this.batchPlanning = false
    this.ctx = options.ctx || null
    this.aiBusyNodeId = null
    // null means "read from state.settings.defaultEnrollAliases"; public
    // default is an empty list so no personal host names are hard-coded.
    this.seedAliases = Array.isArray(options.seedAliases) ? options.seedAliases : null
    this.probeHost = typeof options.probeHost === 'function' ? options.probeHost : probeHostPlatform
  }

  _settingsView() {
    const settings = this.state.settings && typeof this.state.settings === 'object' ? this.state.settings : {}
    return {
      defaultEnrollAliases: Array.isArray(settings.defaultEnrollAliases) ? [...settings.defaultEnrollAliases] : [],
    }
  }

  get state() { return this.store.state }

  async init() {
    await this.store.load()
    const state = this.state
    // Rename migration (0.4.4): plans created before the rename still carry
    // the old backup path in their stored rollback text. Update only plans
    // that have not been applied yet; applied history keeps its real backup path.
    for (const plan of state.plans || []) {
      if (['planned', 'unsupported', 'stale', 'expired'].includes(plan.status) && typeof plan.rollback === 'string') {
        plan.rollback = plan.rollback.split('/var/backups/server-ctrl/').join('/var/backups/smart-audit/')
      }
    }
    state.ai = normalizeAiState(state.ai)
    state.settings = { ...(state.settings && typeof state.settings === 'object' ? state.settings : {}) }
    state.settings.defaultEnrollAliases = Array.isArray(state.settings.defaultEnrollAliases)
      ? [...new Set(state.settings.defaultEnrollAliases.filter((a) => typeof a === 'string' && a.trim()).map((a) => a.trim()))]
      : []
    state.policyOverrides = normalizePolicyOverrides(state.policyOverrides)
    // Neutral remediation schema migration (0.4.0, WP1/WP8): legacy apt
    // findings/plans become { kind: 'package', manager: 'apt' }. Idempotent.
    for (const node of Object.values(state.nodes || {})) {
      const snapshot = node.snapshot
      if (snapshot && Array.isArray(snapshot.findings)) {
        snapshot.findings = snapshot.findings.map(normalizeFindingRemediation)
      }
      if (snapshot && Array.isArray(snapshot.previousFindings)) {
        snapshot.previousFindings = snapshot.previousFindings.map(normalizeFindingRemediation)
      }
    }
    state.plans = (Array.isArray(state.plans) ? state.plans : []).map(normalizePlanRecord)
    if (!state.meta) state.meta = {}
    if (state.meta.remediationSchema !== 2) state.meta.remediationSchema = 2
    for (const job of state.jobs) {
      if (job.status === 'queued' || job.status === 'running') {
        job.status = 'failed'
        job.error = '上次 DSH 退出或插件重载中断了任务'
        job.finishedAt = job.finishedAt || nowIso()
        job.currentStep = null
        for (const step of job.steps || []) {
          if (step.status === 'running') { step.status = 'error'; step.message = '任务被中断' }
        }
      }
    }
    for (const plan of state.plans) {
      if (plan.status === 'applying') {
        plan.status = 'failed'
        plan.finishedAt = plan.finishedAt || nowIso()
        plan.error = '修复执行期间 DSH 退出；请核对节点软件包状态后重新生成方案，勿直接重试旧方案。'
      }
      if (plan.status === 'applied') {
        plan.status = 'verification_failed'
        plan.verificationNote = 'DSH 重启或插件重载中断了复扫，请重新复扫确认漏洞是否关闭'
      }
    }
    for (const batch of Array.isArray(state.batches) ? state.batches : []) {
      if (batch.status === 'running') {
        batch.status = 'stopped'
        batch.error = 'DSH 退出或插件重载中断了批次，请核对当前项后继续剩余项'
        batch.finishedAt = batch.finishedAt || nowIso()
        for (const item of batch.items || []) {
          if (item.status === 'running' || item.status === 'verifying') {
            item.status = 'failed'
            item.error = '批次执行被中断，请核对节点状态后重新生成该环节方案'
            item.finishedAt = nowIso()
          }
        }
      }
    }
    if (!state.seeded) {
      const aliases = Array.isArray(this.seedAliases) ? this.seedAliases : state.settings.defaultEnrollAliases
      if (aliases.length) {
        const candidates = await this.getCandidates(true)
        for (const alias of aliases) {
          const candidate = candidates.find((c) => c.alias === alias)
          if (!candidate || Object.values(state.nodes).some((n) => n.alias === alias)) continue
          let probe = null
          try { probe = await this.probeHost(alias) } catch (error) { probe = { ok: false, error: error?.message || String(error) } }
          if (probe?.ok && probe.supported === false) {
            console.warn(`[smart-audit] skip default-enroll ${alias}: ${probe.reason || 'unsupported host'}`)
            continue
          }
          this._addNode(candidate, 'seed')
        }
      }
      state.seeded = true
    }
    for (const node of Object.values(state.nodes)) {
      const schedule = { ...defaultSchedule(), ...(node.schedule || {}) }
      schedule.profile = schedule.profile === 'full' ? 'full' : 'standard'
      schedule.frequency = ['hourly', 'every6h', 'every12h', 'daily', 'weekly'].includes(schedule.frequency) ? schedule.frequency : 'daily'
      schedule.time = /^([01]\d|2[0-3]):[0-5]\d$/.test(schedule.time || '') ? schedule.time : '03:30'
      schedule.weekday = Number.isInteger(schedule.weekday) && schedule.weekday >= 0 && schedule.weekday <= 6 ? schedule.weekday : 1
      schedule.enabled = schedule.enabled === true
      if (schedule.enabled && node.enabled && !schedule.nextRunAt) schedule.nextRunAt = computeNextRun(schedule, new Date())
      if (!schedule.enabled || !node.enabled) schedule.nextRunAt = null
      node.schedule = schedule
      node.enabled = node.enabled !== false
      node.modules = normalizeModules(node.modules)
      node.source = node.source || 'user'
      node.lastPrepare = node.lastPrepare || null
      node.lastScanAt = node.lastScanAt || null
      node.ai = node.ai && typeof node.ai === 'object' ? node.ai : null
      node.aiPolicyDraft = node.aiPolicyDraft && typeof node.aiPolicyDraft === 'object' ? node.aiPolicyDraft : null
      node.policyOverrides = normalizePolicyOverrides(node.policyOverrides)
    }
    // One-time refresh after upgrading the plugin so older snapshots receive
    // the new login-log / KEV-EPSS / Ubuntu USN fields without requiring a
    // manual click. This only queues read-only standard scans.
    const snapshotSchema = Number.isInteger(state.meta.snapshotSchema) ? state.meta.snapshotSchema : 0
    if (snapshotSchema < SNAPSHOT_SCHEMA_VERSION) {
      for (const node of Object.values(state.nodes)) {
        if (!node.enabled || !node.snapshot) continue
        if (node.snapshot.loginInfo !== undefined && node.snapshot.riskIntel !== undefined
          && node.snapshot.webInfo !== undefined && node.snapshot.lifecycleInfo !== undefined
          && node.snapshot.moduleInfo !== undefined && node.snapshot.facts?.discovery) continue
        if (!this._nodeHasPendingJob(node.id)) this._enqueueJob(node, 'standard', 'manual', {})
      }
      state.meta.snapshotSchema = SNAPSHOT_SCHEMA_VERSION
    }
    this._pruneHistory()
    await this.store.flush()
  }

  _pruneHistory() {
    const state = this.state
    if (state.jobs.length > MAX_JOBS) state.jobs = state.jobs.slice(0, MAX_JOBS)
    if (state.plans.length > MAX_PLANS) {
      const active = state.plans.filter((p) => p.status === 'planned' || p.status === 'applying' || p.status === 'applied')
      const batchPlanIds = new Set()
      for (const batch of Array.isArray(state.batches) ? state.batches : []) {
        if (!['planned', 'running', 'partial', 'stopped'].includes(batch.status)) continue
        for (const item of batch.items || []) if (item.status !== 'verified') batchPlanIds.add(item.planId)
      }
      const protectedPlans = state.plans.filter((p) => active.includes(p) || batchPlanIds.has(p.id))
      const terminal = state.plans.filter((p) => !protectedPlans.includes(p))
      state.plans = [...protectedPlans, ...terminal].slice(0, MAX_PLANS)
    }
    if (Array.isArray(state.batches) && state.batches.length > MAX_BATCHES) {
      state.batches = state.batches.slice(0, MAX_BATCHES)
    }
  }

  _newNode(candidate, source) {
    return {
      id: 'node_' + shortHash(candidate.alias, 10),
      alias: candidate.alias,
      hostname: candidate.hostname || candidate.alias,
      user: candidate.user || '',
      port: candidate.port || 22,
      enabled: true,
      source,
      enrolledAt: nowIso(),
      schedule: { ...defaultSchedule(), nextRunAt: null },
      modules: normalizeModules(null),
      policyOverrides: {},
      ai: null,
      aiPolicyDraft: null,
      snapshot: null,
      lastScanAt: null,
      lastPrepare: null,
    }
  }

  _addNode(candidate, source) {
    const node = this._newNode(candidate, source)
    this.state.nodes[node.id] = node
    return node
  }

  _findJob(id) {
    return this.state.jobs.find((j) => j.id === id)
  }

  _nodeHasPendingJob(nodeId) {
    if (this.running && this.running.nodeId === nodeId) return true
    for (const jobId of this.queue) {
      const job = this._findJob(jobId)
      if (job && job.nodeId === nodeId && job.status === 'queued') return true
    }
    return false
  }

  _anyPendingJobs() {
    return Boolean(this.running) || this.applyBusy || this.queue.some((id) => this._findJob(id)?.status === 'queued')
  }

  async getCandidates(force = false) {
    if (!force && this.candidates && Date.now() - this.candidatesAt < CANDIDATE_TTL_MS) return this.candidates
    this.candidates = await listSshCandidates()
    this.candidatesAt = Date.now()
    return this.candidates
  }

  async overview() {
    const state = this.state
    const candidates = await this.getCandidates(false)
    const nodeList = Object.values(state.nodes)
    const enrolledAliases = new Set(nodeList.map((n) => n.alias))
    const nodes = nodeList
      .sort((a, b) => String(a.alias).localeCompare(String(b.alias)))
      .map((node) => this._nodeView(node))
    const totals = {
      nodes: nodeList.length,
      activeNodes: nodeList.filter((n) => n.enabled).length,
      critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0,
      actionable: 0, newCount: 0, unfixedTotal: 0, unfixedHigh: 0,
      kevCount: 0, acknowledgedCount: 0, runningBatches: 0,
      runningJobs: this.running ? 1 : 0,
      queuedJobs: this.queue.filter((id) => this._findJob(id)?.status === 'queued').length,
      scheduledNodes: nodeList.filter((n) => n.enabled && n.schedule?.enabled).length,
      scannedNodes: 0,
    }
    for (const node of nodeList) {
      const summary = node.snapshot?.summary
      if (!summary) continue
      totals.scannedNodes += 1
      for (const key of ['critical', 'high', 'medium', 'low', 'info', 'unknown', 'actionable', 'newCount', 'kevCount']) {
        totals[key] += Number(summary[key] || 0)
      }
      totals.unfixedTotal += Number(summary.unfixedTotal || 0)
      totals.unfixedHigh += Number(summary.unfixedHigh || 0)
      totals.acknowledgedCount += Number(summary.acknowledgedCount || 0)
    }
    totals.runningBatches = (state.batches || []).filter((b) => b.status === 'running').length
    return {
      generatedAt: nowIso(),
      timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'local',
      scheduler: { running: Boolean(this.schedulerTimer), intervalSeconds: SCHEDULER_INTERVAL_MS / 1000 },
      nodes,
      candidates: candidates
        .filter((c) => !enrolledAliases.has(c.alias))
        .map((c) => ({ alias: c.alias, hostname: c.hostname, user: c.user, port: c.port, enrolled: false })),
      jobs: state.jobs.slice(0, MAX_JOBS).map(jobSummary),
      plans: state.plans.slice(0, MAX_PLANS),
      batches: (state.batches || []).slice(0, MAX_BATCHES),
      totals,
      ai: this._aiOverview(),
      settings: this._settingsView(),
      policies: this._policiesView(),
      controlPlane: {
        localScannerInstalled: false,
        note: 'Mac 控制端仅运行 DSH 插件并调用系统自带 ssh；扫描与采集在节点上执行，漏洞数据通过 HTTPS 查询。',
      },
    }
  }

  _nodeView(node) {
    const latestJob = this.state.jobs.find((j) => j.nodeId === node.id) || null
    const running = this.running && this.running.nodeId === node.id
    return {
      id: node.id, alias: node.alias, hostname: node.hostname, user: node.user, port: node.port,
      enabled: node.enabled !== false, source: node.source, enrolledAt: node.enrolledAt,
      schedule: node.schedule,
      modules: node.modules,
      policyOverrides: node.policyOverrides || {},
      platform: node.snapshot?.platform || node.preflightPlatform || null,
      policyCoverage: node.snapshot?.policyCoverage || null,
      ai: node.ai || null,
      aiPolicyDraft: node.aiPolicyDraft || null,
      lastScanAt: node.lastScanAt || null,
      lastPrepare: node.lastPrepare || null,
      scanning: Boolean(running),
      queued: this.queue.some((id) => this._findJob(id)?.nodeId === node.id),
      latestJob: latestJob ? { id: latestJob.id, status: latestJob.status, finishedAt: latestJob.finishedAt || null } : null,
      snapshot: (() => {
        const view = snapshotView(node.snapshot || null)
        if (view) {
          if (!view.moduleInfo && view.facts?.discovery) {
            view.moduleInfo = moduleInfoView(resolveModules(node.modules, view.facts, view.profile))
          } else if (!view.moduleInfo) {
            view.moduleInfo = { stale: true, reason: '旧快照缺少发现数据，请重新巡检后查看模块决策' }
          }
        }
        return view
      })(),
    }
  }

  async _response(notice, extra = {}) {
    const data = { overview: await this.overview() }
    if (notice) data.notice = notice
    if (extra && typeof extra === 'object') Object.assign(data, extra)
    return data
  }

  async handle(body) {
    if (!body || typeof body !== 'object' || typeof body.action !== 'string') throw userError('请求格式无效')
    const action = body.action
    switch (action) {
      case 'bootstrap':
        return this._response()
      case 'nodes.refreshCandidates':
        await this.getCandidates(true)
        return this._response('已刷新 ~/.ssh/config 中的候选主机')
      case 'nodes.enroll':
        return this._enrollNode(body.alias)
      case 'nodes.setEnabled':
        return this._setNodeEnabled(body.id, body.enabled)
      case 'nodes.remove':
        return this._removeNode(body.id)
      case 'node.prepare':
        return this._prepareNode(body.nodeId)
      case 'scan.start':
        return this._startScan(body.nodeId, body.profile || 'standard')
      case 'schedule.save':
        return this._saveSchedule(body)
      case 'modules.save':
        return this._saveModules(body)
      case 'settings.save':
        return this._saveSettings(body)
      case 'policies.save':
        return this._savePolicies(body)
      case 'ai.consent':
        return this._saveAiConsent(body.grant === true)
      case 'ai.analyze':
        return this._analyzeWithAi(body.nodeId, body.force === true)
      case 'ai.clear':
        return this._clearAiResult(body.nodeId)
      case 'ai.policyDraft.suggest':
        return this._suggestPolicyDraft(body.nodeId)
      case 'ai.policyDraft.apply':
        return this._applyPolicyDraft(body.nodeId, body.draftId)
      case 'ai.policyDraft.dismiss':
        return this._dismissPolicyDraft(body.nodeId)
      case 'findings.acknowledge':
        return this._acknowledgeFinding(body.findingId, body.note)
      case 'findings.unacknowledge':
        return this._unacknowledgeFinding(body.findingId)
      case 'findings.acknowledgeBatch':
        return this._acknowledgeFindingsBatch(body.findingIds, body.note)
      case 'findings.unacknowledgeBatch':
        return this._unacknowledgeFindingsBatch(body.findingIds)
      case 'remediation.batch.plan':
        return this._planBatch(body.findingIds)
      case 'remediation.batch.smart':
        return this._smartBatch(body.findingIds)
      case 'remediation.batch.approve':
        return this._approveBatch(body.batchId)
      case 'remediation.batch.resume':
        return this._resumeBatch(body.batchId)
      case 'remediation.plan':
        return this._planRemediation(body.findingId)
      case 'remediation.replan':
        return this._replanRemediation(body.planId)
      case 'remediation.approve':
        return this._approvePlan(body.planId)
      case 'remediation.recheck':
        return this._recheckPlan(body.planId)
      case 'remediation.rollback':
        return this._rollbackPlan(body.planId)
      default:
        throw userError(`未知操作：${action}`)
    }
  }

  async _enrollNode(alias) {
    if (typeof alias !== 'string' || !alias) throw userError('缺少主机别名')
    const candidates = await this.getCandidates(true)
    const candidate = candidates.find((c) => c.alias === alias)
    if (!candidate) throw userError('未在 ~/.ssh/config 中找到该主机别名，请刷新后重试')
    if (Object.values(this.state.nodes).some((n) => n.alias === alias)) throw userError('该主机已在监控范围中')
    let probe = null
    try { probe = await this.probeHost(alias) } catch (error) { probe = { ok: false, error: error?.message || String(error) } }
    if (probe?.ok && probe.supported === false) {
      throw userError(probe.reason || '仅支持 Linux 服务器节点（Windows/macOS/BSD 暂不支持）')
    }
    const node = this._addNode(candidate, 'user')
    if (probe?.ok && probe.supported && probe.platform) node.preflightPlatform = platformSummary(probe.platform)
    await this.store.flush()
    const note = probe?.ok === false ? '（暂未能预检，首次巡检时确认节点是否为受支持的 Linux）' : ''
    return this._response(`已将 ${node.alias} 加入监控范围${note}；默认不启用定时任务`)
  }

  _policiesView() {
    const globalOverrides = this.state.policyOverrides || {}
    return {
      version: POLICY_LIBRARY_VERSION,
      globalOverrides: { ...globalOverrides },
      definitions: POLICY_DEFS.map((def) => ({
        id: def.id, title: def.title, version: def.version, level: def.level, category: def.category,
        description: def.description,
        enabled: policyEnabled(def.id, { overrides: globalOverrides }),
        overridden: Object.hasOwn(globalOverrides, def.id),
      })),
    }
  }

  async _savePolicies(body = {}) {
    const targetNode = body.nodeId !== undefined && body.nodeId !== null && body.nodeId !== ''
      ? this._getNode(body.nodeId)
      : null
    const incoming = body.overrides
    if (!incoming || typeof incoming !== 'object' || Array.isArray(incoming)) throw userError('策略覆盖必须是对象')
    const cleaned = {}
    for (const [id, value] of Object.entries(incoming)) {
      if (!POLICY_BY_ID[id]) throw userError(`未知策略：${id}`)
      if (typeof value !== 'boolean' && !['auto', 'on', 'off'].includes(value)) throw userError(`策略 ${id} 的取值无效`)
      cleaned[id] = value
    }
    const current = { ...(targetNode ? targetNode.policyOverrides : this.state.policyOverrides) }
    for (const [id, value] of Object.entries(cleaned)) {
      if (value === 'auto' || value === null) delete current[id]
      else current[id] = value
    }
    if (body.clear === true) {
      if (targetNode) targetNode.policyOverrides = {}
      else this.state.policyOverrides = {}
    } else if (targetNode) {
      targetNode.policyOverrides = normalizePolicyOverrides(current)
    } else {
      this.state.policyOverrides = normalizePolicyOverrides(current)
    }
    await this.store.flush()
    return this._response(targetNode ? `已保存 ${targetNode.alias} 的策略覆盖` : '已保存全局策略覆盖')
  }

  async _saveSettings(body = {}) {
    if (body.defaultEnrollAliases !== undefined) {
      if (!Array.isArray(body.defaultEnrollAliases)) throw userError('defaultEnrollAliases 必须是字符串数组')
      const cleaned = []
      for (const entry of body.defaultEnrollAliases) {
        if (typeof entry !== 'string' || !entry.trim()) throw userError('默认纳入主机别名格式无效')
        const alias = entry.trim()
        if (alias.length > 128 || !/^[A-Za-z0-9][A-Za-z0-9._@-]*$/.test(alias)) throw userError(`默认纳入主机别名格式无效：${alias}`)
        if (!cleaned.includes(alias)) cleaned.push(alias)
      }
      if (cleaned.length > 64) throw userError('默认纳入清单最多 64 项')
      this.state.settings.defaultEnrollAliases = cleaned
    }
    await this.store.flush()
    return this._response('已保存设置')
  }

  _getNode(id) {
    const node = this.state.nodes[id]
    if (!node) throw userError('节点不存在或已移出监控范围')
    return node
  }

  async _setNodeEnabled(id, enabled) {
    const node = this._getNode(id)
    if (typeof enabled !== 'boolean') throw userError('enabled 必须是布尔值')
    if (!enabled && this._nodeHasPendingJob(node.id)) throw userError('该节点有任务正在进行，请等待任务完成后再暂停监控')
    node.enabled = enabled
    if (!enabled) {
      node.schedule.nextRunAt = null
    } else if (node.schedule.enabled) {
      node.schedule.nextRunAt = computeNextRun(node.schedule, new Date())
    }
    await this.store.flush()
    return this._response(enabled ? `已恢复 ${node.alias} 的监控` : `已暂停 ${node.alias} 的监控；不会触发新的定时巡检`)
  }

  async _removeNode(id) {
    const node = this._getNode(id)
    if (this._nodeHasPendingJob(node.id)) throw userError('该节点有任务正在进行，请等待任务完成后再移出监控范围')
    if (this.applyBusy) throw userError('正在执行修复，请稍后再试')
    if (this.state.plans.some((p) => p.nodeId === node.id && p.status === 'applying')) throw userError('该节点有修复正在执行')
    delete this.state.nodes[node.id]
    for (const jobId of this.queue) {
      const job = this._findJob(jobId)
      if (job && job.nodeId === node.id && job.status === 'queued') {
        job.status = 'failed'
        job.error = '节点已移出监控范围'
        job.finishedAt = nowIso()
      }
    }
    this.queue = this.queue.filter((jobId) => this._findJob(jobId)?.status === 'queued')
    await this.store.flush()
    return this._response(`已将 ${node.alias} 移出监控范围；没有修改 SSH 配置`)
  }

  async _prepareNode(nodeId) {
    const node = this._getNode(nodeId)
    if (!node.enabled) throw userError('节点监控已暂停，请先恢复监控')
    if (this._nodeHasPendingJob(node.id) || this.applyBusy) throw userError('当前有任务正在执行，请稍后再准备依赖')
    if (this.prepareInFlight.has(node.id)) throw userError('该节点正在准备依赖，请稍候')
    this.prepareInFlight.add(node.id)
    try {
      const manager = node.snapshot?.platform?.manager || node.preflightPlatform?.manager || null
      const result = await prepareNodeDependencies(node.alias, { manager })
      node.lastPrepare = {
        at: nowIso(),
        status: result.ok ? 'ok' : 'error',
        message: result.ok ? '轻量依赖已准备好，请重新巡检以刷新结果' : (result.error || '依赖准备失败'),
        installed: result.ok ? result.installed : null,
      }
      await this.store.flush()
      return this._response(result.ok ? `${node.alias} 的轻量依赖已准备好；请重新巡检` : `依赖准备失败：${result.error || '未知错误'}`)
    } finally {
      this.prepareInFlight.delete(node.id)
    }
  }

  async _startScan(nodeId, profile) {
    const node = this._getNode(nodeId)
    if (!node.enabled) throw userError('节点监控已暂停，请先恢复监控')
    if (!isScanProfile(profile)) throw userError('未知的巡检策略')
    if (this.applyBusy) throw userError('正在执行修复，请等待修复完成后再发起巡检')
    if (this._nodeHasPendingJob(node.id)) throw userError('该节点已有任务在执行或排队')
    if (this.queue.length >= 6) throw userError('等待队列较长，请稍后再试')
    const job = this._enqueueJob(node, profile, 'manual')
    await this.store.flush()
    this._drain()
    return this._response(`已开始 ${node.alias} 的${profileLabel(profile)}（任务 ${job.id}）`)
  }

  async _saveSchedule(body) {
    const node = this._getNode(body.nodeId)
    const normalized = normalizeSchedule({
      enabled: body.enabled, frequency: body.frequency, time: body.time,
      weekday: body.weekday, profile: body.profile,
    })
    node.schedule = {
      ...node.schedule, ...normalized,
      nextRunAt: normalized.enabled && node.enabled ? computeNextRun(normalized, new Date()) : null,
    }
    await this.store.flush()
    if (!normalized.enabled) return this._response(`已关闭 ${node.alias} 的定时巡检`)
    return this._response(node.enabled
      ? `已保存 ${node.alias} 的定时策略，下次执行 ${node.schedule.nextRunAt}`
      : '定时策略已保存，但节点监控处于暂停状态，恢复监控后才会生效')
  }

  async _saveModules(body) {
    const input = body.modules
    if (!input || typeof input !== 'object' || Array.isArray(input)) throw userError('扫描模块配置格式无效')
    const allowed = new Set(['facts', 'login', 'web', 'baseline', 'vuln', 'config', 'malware'])
    for (const [key, value] of Object.entries(input)) {
      if (!allowed.has(key)) throw userError(`未知的扫描模块：${key}`)
      if (key === 'facts' && value !== 'on') throw userError('基础信息发现模块始终启用')
      if (!['auto', 'on', 'off'].includes(value)) throw userError(`模块 ${key} 的配置值无效`)
    }
    if (this.running || this.queue.length) throw userError('当前有巡检任务正在执行或排队，请在巡检完成后保存模块策略')
    const node = this._getNode(body.nodeId)
    const normalized = normalizeModules(input)
    node.modules = normalized
    await this.store.flush()
    const active = Object.entries(normalized).filter(([, v]) => v !== 'off').map(([k]) => k).join('、')
    return this._response(`已保存 ${node.alias} 的扫描模块策略；下次巡检按「自动发现 + 按需加载」执行（启用/自动：${active}）。`)
  }

  _aiOverview() {
    const aiState = normalizeAiState(this.state.ai)
    const selection = getDefaultSelection(this.ctx)
    const llmReady = Boolean(getLlm(this.ctx))
    return {
      noticeVersion: AI_NOTICE_VERSION,
      promptVersion: AI_PROMPT_VERSION,
      consent: aiState.consent,
      consentValid: isAiConsentValid(aiState, selection),
      defaultModel: selection,
      available: Boolean(selection && llmReady),
      busyNodeId: this.aiBusyNodeId || null,
    }
  }

  async _saveAiConsent(grant) {
    const selection = getDefaultSelection(this.ctx)
    const aiState = normalizeAiState(this.state.ai)
    if (grant) {
      if (!selection) throw userError('当前 DSH 未提供可用的默认模型，无法启用 AI 研判')
      if (!getLlm(this.ctx)) throw userError('当前 DSH 未提供可用的模型调用服务，无法启用 AI 研判')
      aiState.consent = {
        granted: true,
        grantedAt: nowIso(),
        revokedAt: null,
        noticeVersion: AI_NOTICE_VERSION,
        provider: selection.provider,
        model: selection.model,
      }
      this.state.ai = aiState
      await this.store.flush()
      return this._response('已确认数据发送提示并启用 AI 研判；仅向所选模型供应商发送脱敏摘要，仅在点击按钮时调用。')
    }
    aiState.consent = {
      granted: false,
      grantedAt: null,
      revokedAt: nowIso(),
      noticeVersion: AI_NOTICE_VERSION,
      provider: null,
      model: null,
    }
    this.state.ai = aiState
    await this.store.flush()
    return this._response('已撤回 AI 数据发送同意；后续不会调用模型，已有 AI 研判结果仍保留在本地，可手动清除。')
  }

  async _analyzeWithAi(nodeId, force = false) {
    if (this.aiBusyNodeId) throw userError('已有 AI 研判正在生成，请稍候再试')
    const node = this._getNode(nodeId)
    if (!node.snapshot) throw userError('该节点还没有巡检快照，请先完成一次巡检')
    const selection = getDefaultSelection(this.ctx)
    if (!selection) throw userError('当前 DSH 未提供可用的默认模型')
    if (!getLlm(this.ctx)) throw userError('当前 DSH 未提供可用的模型调用服务')
    const aiState = normalizeAiState(this.state.ai)
    if (!aiState.consent.granted || aiState.consent.noticeVersion !== AI_NOTICE_VERSION) {
      throw userError('使用 AI 研判前需先阅读并确认数据发送提示')
    }
    if (aiState.consent.provider !== selection.provider) {
      throw userError('DSH 默认模型的供应商已变化，请重新确认 AI 数据发送提示')
    }
    const evidence = buildAiEvidence(node, node.snapshot)
    const evidenceHash = evidenceFingerprint(evidence.payload, selection)
    if (!force && node.ai?.status === 'ok' && node.ai.evidenceHash === evidenceHash) {
      if (node.ai.basedOnCollectedAt !== node.snapshot.collectedAt) {
        node.ai.basedOnCollectedAt = node.snapshot.collectedAt
        await this.store.flush()
      }
      return this._response('证据未变化，已复用上次 AI 研判结果（未再次调用模型）。', { ai: node.ai })
    }
    this.aiBusyNodeId = node.id
    const startedAt = Date.now()
    try {
      const analysis = await analyzeWithDshModel({ ctx: this.ctx, payload: evidence.payload, refs: evidence.refs })
      node.ai = {
        status: 'ok',
        evidenceHash,
        basedOnCollectedAt: node.snapshot.collectedAt,
        analyzedAt: nowIso(),
        elapsedMs: Date.now() - startedAt,
        model: { provider: selection.provider, model: selection.model },
        usage: analysis.usage || null,
        promptVersion: AI_PROMPT_VERSION,
        noticeVersion: AI_NOTICE_VERSION,
        result: analysis.result,
      }
      this.aiBusyNodeId = null
      await this.store.flush()
      return this._response('AI 研判已生成（仅为建议，不会执行修复或改变发现项状态）。', { ai: node.ai })
    } catch (error) {
      const message = String(error?.message || error).trim().slice(0, 400) || '模型调用失败'
      node.ai = {
        status: 'error',
        evidenceHash,
        basedOnCollectedAt: node.snapshot.collectedAt,
        analyzedAt: nowIso(),
        elapsedMs: Date.now() - startedAt,
        model: { provider: selection.provider, model: selection.model },
        promptVersion: AI_PROMPT_VERSION,
        noticeVersion: AI_NOTICE_VERSION,
        error: message,
      }
      this.aiBusyNodeId = null
      await this.store.flush().catch(() => {})
      throw userError(`AI 研判失败：${message}`)
    } finally {
      if (this.aiBusyNodeId === node.id) this.aiBusyNodeId = null
    }
  }

  async _clearAiResult(nodeId) {
    const node = this._getNode(nodeId)
    if (this.aiBusyNodeId === node.id) throw userError('该节点的 AI 研判正在生成，请稍候再清除')
    node.ai = null
    await this.store.flush()
    return this._response('已清除该节点的 AI 研判结果（不会影响扫描发现项与修复状态）。')
  }

  async _suggestPolicyDraft(nodeId) {
    if (this.aiBusyNodeId) throw userError('已有 AI 请求正在生成，请稍候再试')
    const node = this._getNode(nodeId)
    if (!node.snapshot) throw userError('该节点还没有巡检快照，请先完成一次巡检')
    const selection = getDefaultSelection(this.ctx)
    if (!selection) throw userError('当前 DSH 未提供可用的默认模型')
    if (!getLlm(this.ctx)) throw userError('当前 DSH 未提供可用的模型调用服务')
    const aiState = normalizeAiState(this.state.ai)
    if (!aiState.consent.granted || aiState.consent.noticeVersion !== AI_NOTICE_VERSION) {
      throw userError('生成扩展建议前需先阅读并确认 AI 数据发送提示')
    }
    if (aiState.consent.provider !== selection.provider) {
      throw userError('DSH 默认模型的供应商已变化，请重新确认 AI 数据发送提示')
    }
    const facts = node.snapshot.facts || {}
    const coverage = node.snapshot.policyCoverage || null
    if (!coverage) throw userError('该节点的快照缺少覆盖策略信息，请重新巡检后再试')
    if ((facts.components || []).length === 0 && (coverage.detectedServices || []).length === 0) {
      throw userError('该节点尚未发现应用组件或服务，暂无需要 AI 归类的延伸项')
    }
    const payload = buildPolicySuggestionEvidence(node.snapshot)
    const allowedPolicyIds = payload.allowedPolicyIds
    this.aiBusyNodeId = node.id
    try {
      const suggestion = await suggestPolicyWithDshModel({ ctx: this.ctx, payload, allowedPolicyIds })
      const draft = {
        id: newId('pd', 6),
        status: 'pending',
        createdAt: nowIso(),
        basedOnCollectedAt: node.snapshot.collectedAt,
        model: { provider: selection.provider, model: selection.model },
        usage: suggestion.usage || null,
        promptVersion: AI_POLICY_PROMPT_VERSION,
        noticeVersion: AI_NOTICE_VERSION,
        summary: suggestion.draft.summary,
        classifications: suggestion.draft.classifications,
        policyChanges: suggestion.draft.policyChanges,
        notes: suggestion.draft.notes,
      }
      node.aiPolicyDraft = draft
      this.aiBusyNodeId = null
      await this.store.flush()
      return this._response('AI 已给出扩展建议草稿（仅建议）；请核对后再决定是否应用。', { draft })
    } catch (error) {
      const message = String(error?.message || error).trim().slice(0, 400) || '模型调用失败'
      throw userError(`AI 扩展建议生成失败：${message}`)
    } finally {
      if (this.aiBusyNodeId === node.id) this.aiBusyNodeId = null
    }
  }

  async _applyPolicyDraft(nodeId, draftId = null) {
    if (this.aiBusyNodeId) throw userError('有 AI 请求正在生成，请稍候再应用')
    const node = this._getNode(nodeId)
    const draft = node.aiPolicyDraft
    if (!draft || draft.status !== 'pending') throw userError('没有待审核的 AI 策略草稿，可能已应用或已忽略')
    if (draftId && draft.id !== draftId) throw userError('策略草稿已更新，请刷新后重新查看')
    const applied = []
    const overrides = { ...(node.policyOverrides || {}) }
    for (const change of draft.policyChanges || []) {
      if (!POLICY_BY_ID[change.policyId] || typeof change.enabled !== 'boolean') continue
      if (change.enabled) overrides[change.policyId] = true
      else overrides[change.policyId] = false
      applied.push({ policyId: change.policyId, enabled: change.enabled })
    }
    node.policyOverrides = normalizePolicyOverrides(overrides)
    node.aiPolicyDraft = {
      ...draft,
      status: 'applied',
      appliedAt: nowIso(),
      appliedChanges: applied,
    }
    await this.store.flush()
    let scanned = false
    if (applied.length > 0 && !this.applyBusy && !this._anyPendingJobs() && this.queue.length < 6) {
      const job = this._enqueueJob(node, 'standard', 'manual')
      await this.store.flush()
      this._drain()
      scanned = true
      return this._response(`已应用 ${applied.length} 项策略变更并开始重新巡检（任务 ${job.id}）；请留意新结果。`, { draft: node.aiPolicyDraft })
    }
    return this._response(applied.length > 0
      ? `已应用 ${applied.length} 项策略变更；将在下次巡检时生效。`
      : '草稿没有需要变更的策略项；归类建议仅作参考，未改动任何策略。', { draft: node.aiPolicyDraft })
  }

  async _dismissPolicyDraft(nodeId) {
    if (this.aiBusyNodeId) throw userError('有 AI 请求正在生成，请稍候再操作')
    const node = this._getNode(nodeId)
    if (!node.aiPolicyDraft) return this._response('没有待处理的 AI 策略草稿')
    node.aiPolicyDraft = null
    await this.store.flush()
    return this._response('已忽略并清除该 AI 策略草稿')
  }

  _enqueueJob(node, profile, trigger, meta = {}) {
    const job = {
      id: newId('job'),
      nodeId: node.id,
      nodeAlias: node.alias,
      profile,
      profileLabel: profileLabel(profile),
      trigger,
      status: 'queued',
      createdAt: nowIso(),
      startedAt: null,
      finishedAt: null,
      currentStep: null,
      steps: plannedSteps(profile),
      summary: null,
      error: null,
      verificationForPlanId: meta.verificationForPlanId || null,
    }
    this.state.jobs.unshift(job)
    this.queue.push(job.id)
    return job
  }

  _drain() {
    if (this.draining || this.running || this.disposed || this.applyBusy) return
    this.draining = true
    Promise.resolve().then(async () => {
      try {
        while (!this.disposed && !this.applyBusy) {
          let job = null
          while (this.queue.length && !job) {
            const jobId = this.queue.shift()
            const candidate = this._findJob(jobId)
            if (candidate && candidate.status === 'queued') job = candidate
          }
          if (!job) break
          const node = this.state.nodes[job.nodeId]
          if (!node || !node.enabled) {
            job.status = 'failed'
            job.error = !node ? '节点已移出监控范围' : '节点监控已暂停'
            job.finishedAt = nowIso()
            await this.store.flush()
            continue
          }
          const controller = new AbortController()
          this.running = { jobId: job.id, nodeId: node.id, controller }
          job.status = 'running'
          job.startedAt = nowIso()
          job.currentStep = job.steps.find((s) => s.status === 'running')?.id || null
          await this.store.flush()
          try {
            const result = await scanNode({
              alias: node.alias,
              nodeId: node.id,
              profile: job.profile,
              previousSnapshot: node.snapshot || null,
              acknowledgements: this.state.acknowledgements || [],
              modules: node.modules,
              globalPolicyOverrides: this.state.policyOverrides || {},
              nodePolicyOverrides: node.policyOverrides || {},
              signal: controller.signal,
              onSteps: (steps) => {
                job.steps = steps
                job.currentStep = steps.find((s) => s.status === 'running')?.id || null
                void this.store.flush().catch(() => {})
              },
            })
            job.steps = result.steps
            job.currentStep = null
            job.status = stepStatusToJob(result.steps)
            job.finishedAt = nowIso()
            job.summary = result.snapshot.summary
            job.error = null
            const currentAcks = this._acknowledgements()
            result.snapshot.findings = applyAcknowledgements(result.snapshot.findings, currentAcks, node.id)
            result.snapshot.summary = summarizeFindings(result.snapshot.findings)
            result.snapshot.summary.unfixedTotal = result.snapshot.vulnInfo?.unfixedTotal || 0
            result.snapshot.summary.unfixedHigh = result.snapshot.vulnInfo?.unfixedHigh || 0
            if (result.snapshot.baseline?.hardeningIndex !== undefined) {
              result.snapshot.summary.hardeningIndex = result.snapshot.baseline.hardeningIndex
            }
            node.snapshot = result.snapshot
            node.lastScanAt = result.snapshot.collectedAt
            this._touchAcknowledgements(node.id, result.snapshot)
            this._finalizePlanForJob(job, result.snapshot)
          } catch (error) {
            job.status = 'failed'
            job.finishedAt = nowIso()
            job.error = error?.message || String(error)
            job.currentStep = null
            for (const step of job.steps || []) {
              if (step.status === 'running') { step.status = 'error'; step.message = job.error; step.finishedAt = job.finishedAt }
            }
            if (job.verificationForPlanId) {
              const plan = this.state.plans.find((p) => p.id === job.verificationForPlanId)
              if (plan) {
                plan.status = 'verification_failed'
                plan.verificationNote = `复扫失败：${job.error}。请重新复扫或人工确认`
              }
            }
          }
          this.running = null
          await this.store.flush()
        }
      } catch (error) {
        console.error('[smart-audit] scan queue error:', error)
      } finally {
        const running = this.running
        this.running = null
        this.draining = false
        if (running?.controller && this.disposed) {
          try { running.controller.abort() } catch {}
        }
        if (!this.disposed && !this.applyBusy && this.queue.length) queueMicrotask(() => this._drain())
      }
    })
  }

  _finalizePlanForJob(job, snapshot) {
    if (!job.verificationForPlanId) return
    const plan = this.state.plans.find((p) => p.id === job.verificationForPlanId)
    if (!plan || plan.status !== 'applied') return
    const targetIds = Array.isArray(plan.findingIds) && plan.findingIds.length ? plan.findingIds : [plan.findingId].filter(Boolean)
    const targetFingerprints = Array.isArray(plan.findingFingerprints) && plan.findingFingerprints.length
      ? plan.findingFingerprints
      : [plan.findingFingerprint].filter(Boolean)
    const remaining = snapshot.findings.filter((f) => targetIds.includes(f.id) || targetFingerprints.includes(f.fingerprint))
    const stillThere = remaining.length > 0
    if (!stillThere) {
      if (snapshot.engines?.[plan.engine] === 'ok') {
        plan.status = 'verified'
        plan.verifiedAt = nowIso()
        plan.verificationNote = plan.kind === 'sysctl'
          ? '加固后复扫未再发现该配置问题'
          : targetIds.length > 1
            ? `修复后复扫未再发现相关的 ${targetIds.length} 项问题`
            : '修复后复扫未再发现该问题'
      } else {
        plan.status = 'verification_failed'
        plan.verificationNote = '修复后复扫未能完成对应的检查引擎，效果尚未确认，请重新复扫'
      }
    } else {
      plan.status = 'still_present'
      plan.verificationNote = targetIds.length > 1
        ? `修复后复扫仍检测到 ${remaining.length} 项相关问题；请查看最新结果，勿假定修复已生效`
        : '修复后复扫仍检测到该问题；请查看最新结果，勿假定修复已生效'
    }
    this._syncBatchAfterPlan(plan)
  }

  _syncBatchAfterPlan(plan) {
    for (const batch of this.state.batches || []) {
      const item = (batch.items || []).find((entry) => entry.planId === plan.id)
      if (!item) continue
      if (plan.status === 'verified' && item.status !== 'verified') {
        item.status = 'verified'
        item.error = null
        item.finishedAt = nowIso()
      } else if (['still_present', 'verification_failed', 'failed', 'stale'].includes(plan.status)
        && item.status !== 'verified') {
        item.status = 'failed'
        item.error = plan.error || plan.verificationNote || `方案状态：${plan.status}`
        item.finishedAt = nowIso()
      }
      if (batch.status === 'running') continue
      const items = batch.items || []
      if (items.every((entry) => entry.status === 'verified')) {
        batch.status = 'completed'
        batch.error = null
        batch.finishedAt = batch.finishedAt || nowIso()
      } else if (items.some((entry) => entry.status === 'failed')) {
        batch.status = items.some((entry) => entry.status === 'verified') ? 'partial' : 'stopped'
        batch.error = `未完成项：${items.filter((entry) => entry.status === 'failed').map((entry) => entry.title).join('、')}`
        batch.finishedAt = batch.finishedAt || nowIso()
      }
    }
  }

  _findFinding(findingId) {
    for (const node of Object.values(this.state.nodes)) {
      const finding = (node.snapshot?.findings || []).find((f) => f.id === findingId)
      if (finding) return { node, finding }
    }
    return null
  }

  _acknowledgements() {
    if (!Array.isArray(this.state.acknowledgements)) this.state.acknowledgements = []
    return this.state.acknowledgements
  }

  _recomputeNodeSummary(node) {
    if (!node.snapshot) return
    const prev = node.snapshot.summary || {}
    const next = summarizeFindings(node.snapshot.findings || [])
    next.unfixedTotal = prev.unfixedTotal ?? node.snapshot.vulnInfo?.unfixedTotal ?? 0
    next.unfixedHigh = prev.unfixedHigh ?? node.snapshot.vulnInfo?.unfixedHigh ?? 0
    if (prev.hardeningIndex !== undefined) next.hardeningIndex = prev.hardeningIndex
    node.snapshot.summary = next
  }

  _touchAcknowledgements(nodeId, snapshot) {
    const acks = this._acknowledgements()
    if (!acks.length) return
    const present = new Map((snapshot.findings || []).map((finding) => [finding.fingerprint, finding]))
    const kept = []
    for (const ack of acks) {
      if (ack.nodeId !== nodeId) {
        kept.push(ack)
        continue
      }
      const finding = present.get(ack.fingerprint)
      if (!finding) {
        // The finding genuinely resolved; drop its acknowledgement so a future
        // regression is reported as a new risk instead of silently suppressed.
        continue
      }
      ack.lastSeenAt = nowIso()
      ack.seenCount = Number(ack.seenCount || 1) + 1
      if (finding.title) ack.title = finding.title
      if (finding.severity) ack.severity = finding.severity
      kept.push(ack)
    }
    if (kept.length !== acks.length) this.state.acknowledgements = kept
  }

  _invalidatePlansForAcknowledgement(node, finding) {
    for (const plan of this.state.plans || []) {
      if (plan.nodeId !== node.id || plan.status !== 'planned') continue
      const fingerprints = Array.isArray(plan.findingFingerprints) && plan.findingFingerprints.length
        ? plan.findingFingerprints
        : [plan.findingFingerprint].filter(Boolean)
      if (!fingerprints.includes(finding.fingerprint)) continue
      plan.status = 'stale'
      plan.error = '关联风险已被标记为已知晓，方案已失效；请重新生成方案'
    }
    for (const batch of this.state.batches || []) {
      if (!['planned', 'running', 'partial', 'stopped'].includes(batch.status)) continue
      let changed = false
      for (const item of batch.items || []) {
        if (item.status !== 'pending') continue
        const plan = (this.state.plans || []).find((p) => p.id === item.planId)
        if (plan && plan.status === 'stale') {
          item.status = 'failed'
          item.error = '关联风险已被标记为已知晓，批次项已失效'
          item.finishedAt = nowIso()
          changed = true
        }
      }
      if (changed && batch.status !== 'running') {
        batch.status = 'stopped'
        batch.error = '批次中有关联风险已被标记为已知晓，请查看失败项并重新规划'
        batch.finishedAt = nowIso()
      }
    }
  }

  async _acknowledgeFinding(findingId, note) {
    if (typeof findingId !== 'string' || !findingId.startsWith('f_')) throw userError('发现项 ID 无效')
    const located = this._findFinding(findingId)
    if (!located) throw userError('未找到该发现项，可能已被新一次巡检替换；请刷新后重试')
    const { node, finding } = located
    const cleanNote = typeof note === 'string' ? note.trim().slice(0, 500) : ''
    const acks = this._acknowledgements()
    let ack = acks.find((item) => item.nodeId === node.id && item.fingerprint === finding.fingerprint)
    if (!ack) {
      ack = {
        id: newId('ack', 6), nodeId: node.id, nodeAlias: node.alias,
        fingerprint: finding.fingerprint, title: finding.title,
        category: finding.category, severity: finding.severity,
        cve: finding.cve || null, package: finding.package || null,
        note: cleanNote, createdAt: nowIso(), lastSeenAt: nowIso(), seenCount: 1,
      }
      acks.unshift(ack)
    } else {
      ack.note = cleanNote
      ack.lastSeenAt = nowIso()
    }
    node.snapshot.findings = applyAcknowledgements(node.snapshot.findings, acks, node.id)
    this._recomputeNodeSummary(node)
    this._invalidatePlansForAcknowledgement(node, finding)
    await this.store.flush()
    return this._response('已标记为已知晓；后续巡检不再默认提醒，可在「显示已知晓」中查看或取消。', { ackId: ack.id })
  }

  async _unacknowledgeFinding(findingId) {
    if (typeof findingId !== 'string' || !findingId.startsWith('f_')) throw userError('发现项 ID 无效')
    const located = this._findFinding(findingId)
    if (!located) throw userError('未找到该发现项，可能已被新一次巡检替换；请刷新后重试')
    const { node, finding } = located
    const acks = this._acknowledgements()
    const remaining = acks.filter((ack) => !(ack.nodeId === node.id && ack.fingerprint === finding.fingerprint))
    if (remaining.length === acks.length) {
      node.snapshot.findings = applyAcknowledgements(node.snapshot.findings, acks, node.id)
      this._recomputeNodeSummary(node)
      await this.store.flush()
      return this._response('该发现项当前未被标记为已知晓。')
    }
    this.state.acknowledgements = remaining
    node.snapshot.findings = applyAcknowledgements(node.snapshot.findings, remaining, node.id)
    this._recomputeNodeSummary(node)
    await this.store.flush()
    return this._response('已取消已知晓；后续巡检会重新按正常风险提醒。')
  }

  _locatedFindings(findingIds) {
    if (!Array.isArray(findingIds) || findingIds.length === 0) throw userError('请先选择至少一个发现项')
    if (findingIds.length > 500) throw userError('一次最多选择 500 项')
    const ids = [...new Set(findingIds)]
    if (ids.some((id) => typeof id !== 'string' || !id.startsWith('f_'))) throw userError('发现项 ID 无效')
    return ids.map((id) => {
      const located = this._findFinding(id)
      if (!located) throw userError('有发现项已被新一次巡检替换，请刷新后重试')
      return located
    })
  }

  async _acknowledgeFindingsBatch(findingIds, note) {
    const located = this._locatedFindings(findingIds)
    const cleanNote = typeof note === 'string' ? note.trim().slice(0, 500) : ''
    const acks = this._acknowledgements()
    const nodes = new Map()
    const ackIds = []
    let added = 0
    let existing = 0
    for (const { node, finding } of located) {
      nodes.set(node.id, node)
      let ack = acks.find((item) => item.nodeId === node.id && item.fingerprint === finding.fingerprint)
      if (ack) {
        existing += 1
        if (cleanNote) ack.note = cleanNote
        continue
      }
      ack = {
        id: newId('ack', 6), nodeId: node.id, nodeAlias: node.alias,
        fingerprint: finding.fingerprint, title: finding.title,
        category: finding.category, severity: finding.severity,
        cve: finding.cve || null, package: finding.package || null,
        note: cleanNote, createdAt: nowIso(), lastSeenAt: nowIso(), seenCount: 1,
      }
      acks.unshift(ack)
      ackIds.push(ack.id)
      added += 1
    }
    for (const [nodeId, node] of nodes) {
      node.snapshot.findings = applyAcknowledgements(node.snapshot.findings, acks, nodeId)
      this._recomputeNodeSummary(node)
    }
    for (const { node, finding } of located) this._invalidatePlansForAcknowledgement(node, finding)
    await this.store.flush()
    const notice = added
      ? `已将 ${added} 项风险标记为已知晓${existing ? `（另有 ${existing} 项原来已是已知晓）` : ''}；后续巡检不再默认提醒。`
      : '所选风险均已是已知晓。'
    return this._response(notice, { ackIds, added, existing })
  }

  async _unacknowledgeFindingsBatch(findingIds) {
    const located = this._locatedFindings(findingIds)
    const acks = this._acknowledgements()
    const keys = new Set(located.map(({ node, finding }) => `${node.id}|${finding.fingerprint}`))
    const remaining = acks.filter((ack) => !keys.has(`${ack.nodeId}|${ack.fingerprint}`))
    const removed = acks.length - remaining.length
    this.state.acknowledgements = remaining
    const nodes = new Map(located.map(({ node }) => [node.id, node]))
    for (const [nodeId, node] of nodes) {
      node.snapshot.findings = applyAcknowledgements(node.snapshot.findings, remaining, nodeId)
      this._recomputeNodeSummary(node)
    }
    await this.store.flush()
    return this._response(removed
      ? `已取消 ${removed} 项已知晓；后续巡检会重新按正常风险提醒。`
      : '所选项当前均未被标记为已知晓。', { removed })
  }

  async _replanRemediation(planId) {
    const id = validatePlanId(planId)
    const plan = this.state.plans.find((item) => item.id === id)
    if (!plan) throw userError('修复方案不存在或已被清理')
    const expiredLocally = plan.status === 'planned' && plan.expiresAt && new Date(plan.expiresAt).getTime() < Date.now()
    if (!['unsupported', 'stale', 'expired'].includes(plan.status) && !expiredLocally) {
      throw userError(`该方案当前状态为「${plan.status}」，无需重新生成`)
    }
    if (!plan.findingId) throw userError('该方案缺少原始发现项，请前往发现项页重新选择漏洞生成方案')
    return this._planRemediation(plan.findingId)
  }

  async _planRemediation(findingId) {
    if (typeof findingId !== 'string' || !findingId.startsWith('f_')) throw userError('发现项 ID 无效')
    const located = this._findFinding(findingId)
    if (!located) throw userError('未找到该发现项，可能已被新一次巡检替换；请刷新后重试')
    const { node, finding } = located
    if (!node.enabled) throw userError('节点监控已暂停，请先恢复监控')
    const activeStatuses = ['planned', 'applying', 'applied', 'verification_failed']
    const findActivePlan = (ids) => this.state.plans.find((p) => p.nodeId === node.id
      && activeStatuses.includes(p.status)
      && (Array.isArray(p.findingIds) && p.findingIds.length ? p.findingIds : [p.findingId]).some((id) => ids.includes(id)))
    if (this.applyBusy || this.running || this.queue.length) throw userError('当前有任务正在执行或排队，请稍后再生成修复方案')

    if (finding.remediation?.kind === 'sysctl') {
      const group = (node.snapshot.findings || []).filter((f) => f.engine === 'config'
        && f.remediation?.kind === 'sysctl' && !f.acknowledged)
      const existing = findActivePlan(group.map((f) => f.id))
      if (existing) return this._response('该配置问题已有修复方案，请在修复记录中查看', { planId: existing.id })
      const settings = validateSysctlSettings(group.map((f) => ({
        key: f.remediation.setting, current: f.remediation.current, desired: f.remediation.desired,
      })))
      const plan = {
        id: newId('pl', 6),
        kind: 'sysctl',
        nodeId: node.id, nodeAlias: node.alias,
        findingId: finding.id, findingFingerprint: finding.fingerprint,
        findingIds: group.map((f) => f.id), findingFingerprints: group.map((f) => f.fingerprint),
        engine: 'config', cve: null, cves: [],
        title: `应用 ${settings.length} 项内核/网络参数加固`,
        findingTitle: finding.title,
        status: 'planned', unsupportedReason: null,
        changes: settings.map((s) => ({ name: s.key, from: s.current, to: s.desired })),
        settings, pins: [],
        commandPreview: 'sysctl -p /etc/sysctl.d/99-smart-audit-hardening.conf',
        impact: {
          restartHint: false,
          text: '参数会立即应用到当前运行内核，并写入 /etc/sysctl.d/99-smart-audit-hardening.conf 以便重启后保留；不会重启服务或主机。',
        },
        rollback: '可在修复记录中点击「回滚此配置」：插件会恢复原参数文件（不存在则移除本插件新增的文件），并将运行时数值恢复为加固前的值。',
        createdAt: nowIso(), expiresAt: new Date(Date.now() + 24 * 3600 * 1000).toISOString(),
        approvedAt: null, startedAt: null, finishedAt: null,
        outputTail: null, backupPath: null, error: null,
        verificationJobId: null, verificationNote: null, verifiedAt: null,
      }
      this.state.plans.unshift(plan)
      this._pruneHistory()
      await this.store.flush()
      return this._response('已生成系统加固方案；请核对参数变化、影响与回滚说明后，在界面中人工确认执行。', { planId: plan.id })
    }
    if (!isPackageRemediation(finding.remediation)) {
      throw userError(finding.remediation?.reason || '该发现项暂不支持自动生成可执行修复方案，请人工处理')
    }
    const manager = remediationManager(finding.remediation)
    if (!['apt', 'dnf', 'apk'].includes(manager)) {
      throw userError(`该发现项的软件包修复后端（${manager || '未知'}）尚未在此构建中接入，请先人工处理`)
    }
    const sourcePackage = finding.remediation.sourcePackage
    const group = (node.snapshot.findings || []).filter((f) => !f.acknowledged
      && f.engine === finding.engine
      && f.category === 'vulnerability'
      && isPackageRemediation(f.remediation)
      && remediationManager(f.remediation) === manager
      && (sourcePackage ? f.remediation.sourcePackage === sourcePackage : f.id === finding.id))
    const existing = findActivePlan(group.map((f) => f.id))
    if (existing) {
      return this._response('该发现项（或同源包的其他漏洞）已有修复方案，请在修复记录中查看', { planId: existing.id })
    }
    const targetPackages = validatePackageNames([...new Set(group.flatMap((f) => f.remediation.binaryPackages || []))])
    const sourceNames = group.map((f) => f.remediation.sourcePackage)
    const siblings = sameSourceBinaryPackages(node.snapshot.facts?.packages, sourceNames)
    const upgradeTargets = validatePackageNames([...new Set([...targetPackages, ...siblings])])
    const sim = manager === 'dnf'
      ? await simulateDnfUpgrade(node.alias, upgradeTargets)
      : manager === 'apk'
        ? await simulateApkUpgrade(node.alias, upgradeTargets)
        : await simulateUpgrade(node.alias, upgradeTargets)
    if (!sim.ok) throw userError(sim.error || '无法生成升级方案')
    const analysis = analyzeUpgradeSimulation(sim.simulation, upgradeTargets, { installedPackages: node.snapshot.facts?.packages })
    const planId = newId('pl', 6)
    const cves = [...new Set(group.map((f) => f.cve).filter(Boolean))]
    const beforePins = analysis.changes.map((c) => `${c.name} ${c.from}`).join('、')
    const newPackages = analysis.supported ? (analysis.newInstalls || []) : []
    const newPackagesNote = newPackages.length
      ? `；同时新增安装依赖：${newPackages.map((item) => `${item.name} ${item.to}`).join('、')}`
      : ''
    const dependencyChanges = analysis.dependencies || []
    const mainNames = analysis.changes.filter((c) => upgradeTargets.includes(c.name)).map((c) => c.name)
    const upgradeLabel = dependencyChanges.length || mainNames.length > 4
      ? `${mainNames.slice(0, 2).join('、')} 等 ${analysis.changes.length} 个软件包`
      : mainNames.join('、')
    const plan = {
      id: planId,
      kind: 'package',
      manager,
      nodeId: node.id, nodeAlias: node.alias,
      findingId: finding.id, findingFingerprint: finding.fingerprint, engine: finding.engine,
      findingIds: group.map((f) => f.id),
      findingFingerprints: group.map((f) => f.fingerprint),
      cve: finding.cve || null,
      cves,
      fixCount: group.length,
      title: analysis.supported
        ? group.length > 1
          ? `升级 ${upgradeLabel}（一并修复 ${group.length} 个漏洞）`
          : `升级 ${upgradeLabel}以修复 ${finding.cve || '安全问题'}`
        : `${group.length > 1 ? `${group.length} 个漏洞` : finding.cve || finding.title} 的修复方案`,
      findingTitle: finding.title,
      status: analysis.supported ? 'planned' : 'unsupported',
      unsupportedReason: analysis.supported ? null : analysis.reasons.join('；'),
      changes: analysis.supported ? analysis.changes : [],
      dependencyChanges: analysis.supported ? dependencyChanges : [],
      newPackages,
      pins: analysis.supported
        ? (manager === 'dnf' ? (() => { try { return analysis.changes.map(dnfSpecForChange) } catch { return [] } })() : analysis.changes.map((c) => `${c.name}=${c.to}`))
        : [],
      commandPreview: analysis.supported
        ? (manager === 'dnf' || manager === 'apk' ? commandPreviewForManager(manager, analysis.changes) : commandPreview(analysis.changes.map((c) => `${c.name}=${c.to}`)))
        : '',
      impact: analysis.supported ? upgradeImpact(analysis.changes.map((c) => c.name)) : null,
      rollback: `本版本不自动回滚软件包升级。升级前版本：${beforePins || '见软件包记录'}${newPackagesNote}；如软件源或软件包缓存仍提供旧版本，可由管理员按以下备份手工回退：/var/backups/smart-audit/${planId}/（含软件包数据库状态副本与升级日志）。`,
      createdAt: nowIso(),
      expiresAt: new Date(Date.now() + 24 * 3600 * 1000).toISOString(),
      approvedAt: null, startedAt: null, finishedAt: null,
      outputTail: null, backupPath: null, error: null,
      verificationJobId: null, verificationNote: null, verifiedAt: null,
    }
    this.state.plans.unshift(plan)
    this._pruneHistory()
    await this.store.flush()
    return this._response(analysis.supported
      ? (group.length > 1
        ? `已按源包生成聚合修复方案，将一并修复 ${group.length} 个漏洞；请在界面核对并人工确认执行。`
        : '已生成修复方案；请核对版本变化、影响和回滚说明后，在界面中人工确认执行。')
      : `已生成修复分析：${plan.unsupportedReason}`, { planId: plan.id })
  }

  async _planBatch(findingIds) {
    if (this.batchPlanning) throw userError('已有批量方案正在生成，请稍候')
    if (!Array.isArray(findingIds) || findingIds.length === 0) throw userError('请先选择至少一个可修复的发现项')
    if (findingIds.length > 500) throw userError('一次批量修复最多选择 500 项，请分批操作')
    const ids = [...new Set(findingIds)]
    if (ids.some((id) => typeof id !== 'string' || !id.startsWith('f_'))) throw userError('发现项 ID 无效')
    if (this.applyBusy || this.running || this.queue.length) throw userError('当前有任务正在执行或排队，请稍后再生成批量方案')
    if ((this.state.batches || []).some((batch) => batch.status === 'running')) throw userError('已有批量修复正在执行，请等待完成')
    const located = ids.map((id) => {
      const hit = this._findFinding(id)
      if (!hit) throw userError('有发现项已被新一次巡检替换，请刷新后重试')
      if (!hit.node.enabled) throw userError(`节点 ${hit.node.alias} 监控已暂停，请先恢复监控`)
      if (hit.finding.acknowledged) throw userError(`「${hit.finding.title}」已标记为已知晓，请先取消已知晓再选择`)
      if (!isAutoRemediation(hit.finding.remediation)) {
        throw userError(`「${hit.finding.title}」暂不支持批量自动修复，请人工处理`)
      }
      return hit
    })
    const groupKeys = new Set()
    const queue = []
    for (const { node, finding } of located) {
      const key = isSysctlRemediation(finding.remediation)
        ? `sysctl|${node.id}`
        : `${remediationManager(finding.remediation) || 'package'}|${node.id}|${finding.engine}|${finding.remediation.sourcePackage || finding.id}`
      if (groupKeys.has(key)) continue
      groupKeys.add(key)
      queue.push(finding)
    }
    if (queue.length > MAX_BATCH_ITEMS) {
      throw userError(`一次批量修复最多包含 ${MAX_BATCH_ITEMS} 个修复方案（同一源包或同节点的系统加固会自动合并），请分批操作`)
    }
    const initialIds = new Set(this.state.plans.map((plan) => plan.id))
    const planIds = []
    this.batchPlanning = true
    try {
      for (const finding of queue) {
        const result = await this._planRemediation(finding.id)
        const planId = result?.planId
        const plan = this.state.plans.find((item) => item.id === planId)
        if (!plan || plan.status !== 'planned') {
          throw userError(`「${finding.title}」无法加入批次：${plan?.unsupportedReason || '未生成可执行的待审批方案'}`)
        }
        const alreadyQueued = (this.state.batches || []).some((item) => ['planned', 'running', 'partial', 'stopped'].includes(item.status)
          && (item.items || []).some((entry) => entry.planId === plan.id && entry.status === 'pending'))
        if (alreadyQueued) throw userError(`「${finding.title}」已在另一个批量修复批次中，请先在修复记录中处理该批次`)
        if (!planIds.includes(plan.id)) planIds.push(plan.id)
      }
    } catch (error) {
      const created = new Set(planIds.filter((id) => !initialIds.has(id)))
      if (created.size) {
        this.state.plans = this.state.plans.filter((plan) => !created.has(plan.id))
        await this.store.flush().catch(() => {})
      }
      throw error
    } finally {
      this.batchPlanning = false
    }
    const batch = {
      id: newId('bt', 6),
      status: 'planned',
      createdAt: nowIso(), approvedAt: null, startedAt: null, finishedAt: null,
      currentItemId: null, error: null,
      items: planIds.map((planId) => {
        const plan = this.state.plans.find((item) => item.id === planId)
        return {
          id: newId('bi', 6), planId, nodeId: plan.nodeId, nodeAlias: plan.nodeAlias,
          title: plan.title, findingId: plan.findingId || null,
          status: 'pending', error: null, startedAt: null, finishedAt: null, verificationJobId: null,
        }
      }),
    }
    if (!Array.isArray(this.state.batches)) this.state.batches = []
    this.state.batches.unshift(batch)
    this._pruneHistory()
    await this.store.flush()
    return this._response(`已生成包含 ${batch.items.length} 个方案的批量修复批次；请核对顺序并整批确认后执行。`, { batchId: batch.id })
  }

  _smartSkipSummary(skipped) {
    const counts = new Map()
    for (const item of Array.isArray(skipped) ? skipped : []) {
      const reason = String(item?.reason || '其他原因')
      counts.set(reason, (counts.get(reason) || 0) + 1)
    }
    return [...counts.entries()].slice(0, 2)
      .map(([reason, count]) => `${count} 项 - ${reason.slice(0, 80)}`)
      .join('；')
  }

  /**
   * Smart aggregation: accept a messy multi-selection, group it into
   * executable plans by source package / sysctl node, skip anything that
   * cannot be auto-fixed (with reasons), and let the AI order the resulting
   * plan list. AI only ranks plans that already passed apt simulation /
   * sysctl validation; it never creates, edits or approves a plan.
   */
  async _smartBatch(findingIds) {
    if (this.batchPlanning) throw userError('已有批量方案正在生成，请稍候')
    if (!Array.isArray(findingIds) || findingIds.length === 0) throw userError('请先选择至少一个风险项')
    if (findingIds.length > 500) throw userError('一次智能聚合最多选择 500 项，请分批操作')
    const ids = [...new Set(findingIds)]
    if (ids.some((id) => typeof id !== 'string' || !id.startsWith('f_'))) throw userError('发现项 ID 无效')
    if (this.applyBusy || this.running || this.queue.length) throw userError('当前有任务正在执行或排队，请稍后再生成修复批次')
    if ((this.state.batches || []).some((batch) => batch.status === 'running')) throw userError('已有批量修复正在执行，请等待完成')

    const skipped = []
    const groups = new Map()
    for (const id of ids) {
      const located = this._findFinding(id)
      if (!located) {
        skipped.push({ findingId: id, title: id, reason: '发现项已不存在（可能已被新一次巡检替换）' })
        continue
      }
      const { node, finding } = located
      let reason = null
      if (!node.enabled) reason = '节点监控已暂停'
      else if (finding.acknowledged) reason = '已标记为已知晓'
      else if (!isAutoRemediation(finding.remediation)) reason = finding.remediation?.reason || '暂不支持自动修复，需人工处理'
      if (reason) {
        skipped.push({ findingId: id, title: finding.title, nodeAlias: node.alias, reason })
        continue
      }
      const key = isSysctlRemediation(finding.remediation)
        ? `sysctl|${node.id}`
        : `${remediationManager(finding.remediation) || 'package'}|${node.id}|${finding.engine}|${finding.remediation.sourcePackage || finding.id}`
      if (!groups.has(key)) groups.set(key, { key, node, representative: finding, members: [] })
      groups.get(key).members.push(finding)
    }
    if (groups.size === 0) {
      const why = this._smartSkipSummary(skipped)
      throw userError(`没有可自动修复的风险项可聚合${why ? `：${why}` : ''}`)
    }

    const severityRank = { critical: 0, high: 1, medium: 2, low: 3, unknown: 4, info: 5 }
    const severityName = (rank) => Object.keys(severityRank).find((name) => severityRank[name] === rank) || 'unknown'
    const rankedGroups = [...groups.values()].map((group, index) => {
      const members = group.members
      const minSeverity = members.reduce((min, f) => Math.min(min, severityRank[f.severity] ?? 9), 9)
      return {
        ...group,
        index,
        stats: {
          kev: members.some((f) => Boolean(f.kev)),
          severityRank: minSeverity,
          severity: severityName(minSeverity),
          maxEpss: members.reduce((max, f) => Math.max(max, Number(f.epss?.score || 0)), 0),
        },
      }
    }).sort((a, b) => (Number(b.stats.kev) - Number(a.stats.kev))
      || (a.stats.severityRank - b.stats.severityRank)
      || (b.stats.maxEpss - a.stats.maxEpss)
      || (a.index - b.index))
    const selectedGroups = rankedGroups.slice(0, MAX_BATCH_ITEMS)
    for (const rest of rankedGroups.slice(MAX_BATCH_ITEMS)) {
      skipped.push({
        findingId: rest.representative.id, title: rest.representative.title, nodeAlias: rest.node.alias,
        reason: `超出单批 ${MAX_BATCH_ITEMS} 个方案上限，已按风险优先保留前 ${MAX_BATCH_ITEMS} 组；请再次聚合剩余项`,
      })
    }

    const initialPlanIds = new Set(this.state.plans.map((plan) => plan.id))
    const entries = []
    this.batchPlanning = true
    try {
      for (const group of selectedGroups) {
        let plan = null
        try {
          const result = await this._planRemediation(group.representative.id)
          plan = this.state.plans.find((item) => item.id === result?.planId) || null
        } catch (error) {
          skipped.push({
            findingId: group.representative.id, title: group.representative.title, nodeAlias: group.node.alias,
            reason: String(error?.message || error).slice(0, 160),
          })
          continue
        }
        if (!plan || plan.status !== 'planned') {
          skipped.push({
            findingId: group.representative.id, title: group.representative.title, nodeAlias: group.node.alias,
            reason: plan?.unsupportedReason || '未生成可执行的待审批方案',
          })
          continue
        }
        const queued = (this.state.batches || []).some((batch) => ['planned', 'running', 'partial', 'stopped'].includes(batch.status)
          && (batch.items || []).some((item) => item.planId === plan.id && item.status === 'pending'))
        if (queued) {
          skipped.push({
            findingId: group.representative.id, title: group.representative.title, nodeAlias: group.node.alias,
            reason: '已加入另一个待审批批次',
          })
          continue
        }
        if (entries.some((entry) => entry.plan.id === plan.id)) continue
        entries.push({ plan, group })
      }
    } finally {
      this.batchPlanning = false
    }
    const rollbackNewPlans = async () => {
      this.state.plans = this.state.plans.filter((plan) => initialPlanIds.has(plan.id))
      await this.store.flush().catch(() => {})
    }
    if (entries.length === 0) {
      await rollbackNewPlans()
      const why = this._smartSkipSummary(skipped)
      throw userError(`没有生成可执行的待审批方案${why ? `：${why}` : ''}`)
    }

    let finalEntries = entries
    let ai = { used: false, summary: '', notes: [], reason: '' }
    const selection = getDefaultSelection(this.ctx)
    if (!selection || !getLlm(this.ctx)) {
      ai.reason = '当前没有可用的 DSH 默认模型'
    } else if (!isAiConsentValid(this.state.ai, selection)) {
      ai.reason = '尚未启用 AI 安全助手或未同意数据发送'
    } else {
      const nodeLabels = new Map()
      for (const entry of entries) {
        if (!nodeLabels.has(entry.plan.nodeId)) nodeLabels.set(entry.plan.nodeId, `节点${nodeLabels.size + 1}`)
      }
      const candidates = entries.map((entry, index) => ({
        index: index + 1,
        node: nodeLabels.get(entry.plan.nodeId),
        kind: entry.plan.kind === 'sysctl' ? 'sysctl' : 'package',
        manager: entry.plan.kind === 'sysctl' ? null : (entry.plan.manager || 'apt'),
        source: sanitizeAiText(entry.group.representative.remediation?.sourcePackage
          || (entry.plan.kind === 'sysctl' ? 'system-hardening' : 'package'), 80),
        planPackages: (entry.plan.changes || []).length,
        vulns: Array.isArray(entry.plan.findingIds) ? entry.plan.findingIds.length : 1,
        severity: entry.group.stats.severity,
        kev: entry.group.stats.kev,
        epss: Number(entry.group.stats.maxEpss.toFixed(3)),
        rebootHint: Boolean(entry.plan.impact?.restartHint),
      }))
      try {
        const advice = await adviseBatchOrderWithDshModel({ ctx: this.ctx, candidates })
        finalEntries = advice.advice.order.map((n) => entries[n - 1]).filter(Boolean)
        for (const entry of entries) if (!finalEntries.includes(entry)) finalEntries.push(entry)
        ai = {
          used: true,
          summary: advice.advice.summary,
          notes: advice.advice.notes,
          model: { provider: advice.selection.provider, model: advice.selection.model },
        }
      } catch (error) {
        ai.reason = `AI 排序失败：${String(error?.message || error).slice(0, 160)}`
      }
    }

    const batch = {
      id: newId('bt', 6),
      status: 'planned',
      source: 'smart',
      createdAt: nowIso(), approvedAt: null, startedAt: null, finishedAt: null,
      currentItemId: null, error: null,
      ai: {
        used: ai.used,
        summary: ai.summary || '',
        notes: ai.notes || [],
        ...(ai.model ? { model: ai.model } : {}),
        ...(!ai.used && ai.reason ? { reason: ai.reason.slice(0, 200) } : {}),
      },
      items: finalEntries.map((entry) => ({
        id: newId('bi', 6), planId: entry.plan.id, nodeId: entry.plan.nodeId, nodeAlias: entry.plan.nodeAlias,
        title: entry.plan.title, findingId: entry.plan.findingId || null,
        status: 'pending', error: null, startedAt: null, finishedAt: null, verificationJobId: null,
      })),
    }
    if (!Array.isArray(this.state.batches)) this.state.batches = []
    this.state.batches.unshift(batch)
    this._pruneHistory()
    await this.store.flush()
    const covered = new Set(finalEntries.flatMap((entry) => entry.plan.findingIds || []))
    const skippedSummary = this._smartSkipSummary(skipped)
    const notice = `已生成${ai.used ? ' AI 辅助' : ''}聚合修复批次：${batch.items.length} 个方案（覆盖 ${covered.size} 条风险）`
      + `${skipped.length ? `；已跳过 ${skipped.length} 项（${skippedSummary}）` : ''}。`
      + `${ai.used ? 'AI 仅建议执行顺序，仍需你核对后整批审批。' : '请核对顺序后整批审批。'}`
    return this._response(notice, { batchId: batch.id, skipped: skipped.slice(0, 40), ai: batch.ai })
  }

  _findBatch(batchId) {
    if (typeof batchId !== 'string' || !batchId.startsWith('bt_')) throw userError('批次 ID 无效')
    const batch = (this.state.batches || []).find((item) => item.id === batchId)
    if (!batch) throw userError('批量修复批次不存在')
    return batch
  }

  _batchHasRunning() {
    return (this.state.batches || []).some((batch) => batch.status === 'running')
  }

  _batchPendingIssue(batch) {
    for (let index = 0; index < (batch.items || []).length; index += 1) {
      const item = batch.items[index]
      if (item.status !== 'pending') continue
      const plan = this.state.plans.find((p) => p.id === item.planId)
      if (!plan) return `第 ${index + 1} 项方案不存在`
      if (plan.status === 'planned' && plan.expiresAt && new Date(plan.expiresAt).getTime() < Date.now()) {
        plan.status = 'expired'
        plan.error = '方案已超过 24 小时有效期，请重新生成'
        return `第 ${index + 1} 项方案已过期，请重新生成`
      }
      if (!['planned', 'applied', 'verified'].includes(plan.status)) {
        return `第 ${index + 1} 项方案状态为「${plan.status}」，不能继续批量执行`
      }
    }
    return null
  }

  async _approveBatch(batchId) {
    const batch = this._findBatch(batchId)
    if (batch.status !== 'planned') throw userError(`该批次当前状态为「${batch.status}」，不能开始`)
    if (this._batchHasRunning()) throw userError('已有批量修复正在执行，请等待完成')
    if (this.applyBusy || this._anyPendingJobs()) throw userError('当前有巡检或修复任务正在执行或排队，请等待完成后再开始批次')
    if (!batch.items?.length) throw userError('该批次没有可执行项')
    let issue = null
    for (let index = 0; index < batch.items.length; index += 1) {
      const plan = this.state.plans.find((p) => p.id === batch.items[index].planId)
      if (!plan) { issue = `第 ${index + 1} 项方案不存在`; break }
      if (plan.status === 'verified' && batch.items[index].status === 'pending') {
        batch.items[index].status = 'verified'
        batch.items[index].error = null
        batch.items[index].finishedAt = nowIso()
        continue
      }
      if (plan.status !== 'planned') { issue = `第 ${index + 1} 项方案状态为「${plan.status}」，不能批量执行`; break }
      if (plan.expiresAt && new Date(plan.expiresAt).getTime() < Date.now()) {
        plan.status = 'expired'
        plan.error = '方案已超过 24 小时有效期，请重新生成'
        issue = `第 ${index + 1} 项方案已过期，请重新生成`
        break
      }
    }
    if (issue) {
      batch.status = 'stopped'
      batch.error = issue
      batch.finishedAt = nowIso()
      await this.store.flush()
      throw userError(issue)
    }
    batch.status = 'running'
    batch.approvedAt = nowIso()
    batch.startedAt = nowIso()
    batch.finishedAt = null
    batch.error = null
    batch.currentItemId = null
    for (const item of batch.items) {
      if (item.status === 'pending') { item.error = null; item.startedAt = null; item.finishedAt = null }
    }
    await this.store.flush()
    this._startBatchRunner(batch.id)
    return this._response(`批量修复已开始，将按已选顺序逐项执行并等待复扫；共 ${batch.items.length} 项，任一项失败会停止后续项。`)
  }

  async _resumeBatch(batchId) {
    const batch = this._findBatch(batchId)
    if (!['stopped', 'partial'].includes(batch.status)) throw userError(`该批次当前状态为「${batch.status}」，不能继续`)
    if (!(batch.items || []).some((item) => item.status === 'pending')) throw userError('该批次没有剩余待执行项；失败项请重新生成方案')
    if (this._batchHasRunning()) throw userError('已有批量修复正在执行，请等待完成')
    if (this.applyBusy || this._anyPendingJobs()) throw userError('当前有巡检或修复任务正在执行或排队，请等待完成后再继续批次')
    const issue = this._batchPendingIssue(batch)
    if (issue) {
      batch.status = 'stopped'
      batch.error = issue
      batch.finishedAt = nowIso()
      await this.store.flush()
      throw userError(issue)
    }
    batch.status = 'running'
    batch.error = null
    batch.finishedAt = null
    batch.startedAt = batch.startedAt || nowIso()
    batch.currentItemId = null
    await this.store.flush()
    this._startBatchRunner(batch.id)
    return this._response('已继续批量修复；将跳过失败项，按顺序执行剩余待执行项，并在每项后等待复扫。')
  }

  _startBatchRunner(batchId) {
    if (this.batchRunner || this.disposed) return
    this.batchRunner = { batchId }
    void this._runBatchRunner(batchId)
      .catch((error) => console.error('[smart-audit] batch runner failed:', error))
      .finally(() => {
        if (this.batchRunner?.batchId === batchId) this.batchRunner = null
        if (!this.disposed) {
          const next = (this.state.batches || []).find((batch) => batch.status === 'running')
          if (next) this._startBatchRunner(next.id)
        }
      })
  }

  async _failBatchItem(batch, item, error) {
    item.status = 'failed'
    item.error = String(error || '执行失败').slice(0, 500)
    item.finishedAt = nowIso()
    batch.currentItemId = null
    const verified = batch.items.filter((entry) => entry.status === 'verified').length
    batch.status = verified > 0 ? 'partial' : 'stopped'
    batch.error = `第 ${batch.items.indexOf(item) + 1} 项「${item.title}」未完成：${item.error}`
    batch.finishedAt = nowIso()
    await this.store.flush()
  }

  async _finishBatch(batch) {
    const verified = batch.items.filter((item) => item.status === 'verified').length
    const failed = batch.items.filter((item) => item.status === 'failed')
    batch.currentItemId = null
    batch.status = failed.length === 0 && verified === batch.items.length
      ? 'completed'
      : verified > 0 ? 'partial' : 'stopped'
    batch.error = batch.status === 'completed'
      ? null
      : failed.length
        ? `未完成项：${failed.map((item) => item.title).join('、')}`
        : '存在未完成项'
    batch.finishedAt = nowIso()
    await this.store.flush()
  }

  async _runBatchRunner(batchId) {
    while (!this.disposed) {
      const batch = (this.state.batches || []).find((item) => item.id === batchId)
      if (!batch || batch.status !== 'running') return
      const item = batch.items.find((entry) => entry.status === 'pending')
      if (!item) {
        await this._finishBatch(batch)
        return
      }
      if (this.applyBusy || this.running || this.queue.length) {
        await sleepMs(1500)
        continue
      }
      let plan = this.state.plans.find((entry) => entry.id === item.planId)
      if (!plan) {
        await this._failBatchItem(batch, item, '修复方案不存在')
        return
      }
      if (plan.status === 'verified') {
        item.status = 'verified'
        item.error = null
        item.finishedAt = nowIso()
        batch.currentItemId = null
        await this.store.flush()
        continue
      }
      if (plan.status === 'planned') {
        item.status = 'running'
        item.error = null
        item.startedAt = nowIso()
        batch.currentItemId = item.id
        await this.store.flush()
        try {
          await this._approvePlan(plan.id, { batchId: batch.id })
        } catch (error) {
          await this._failBatchItem(batch, item, error?.message || String(error))
          return
        }
        plan = this.state.plans.find((entry) => entry.id === item.planId)
        if (!plan || ['failed', 'stale'].includes(plan.status)) {
          await this._failBatchItem(batch, item, plan?.error || '执行失败')
          return
        }
        item.status = 'verifying'
        item.verificationJobId = plan.verificationJobId || null
        await this.store.flush()
      } else if (['failed', 'stale', 'still_present', 'verification_failed', 'expired', 'unsupported', 'rolled_back'].includes(plan.status)) {
        await this._failBatchItem(batch, item, plan.error || plan.verificationNote || `方案状态：${plan.status}`)
        return
      } else {
        item.status = 'verifying'
        item.verificationJobId = plan.verificationJobId || item.verificationJobId || null
        await this.store.flush()
      }
      let outcome = null
      const deadline = Date.now() + 15 * 60 * 1000
      while (!this.disposed) {
        const current = this.state.plans.find((entry) => entry.id === item.planId)
        if (!current) { outcome = { ok: false, error: '修复方案不存在' }; break }
        if (current.status === 'verified') { outcome = { ok: true }; break }
        if (['failed', 'stale', 'still_present', 'verification_failed', 'expired', 'unsupported', 'rolled_back'].includes(current.status)) {
          outcome = { ok: false, error: current.error || current.verificationNote || `方案状态：${current.status}` }
          break
        }
        if (Date.now() > deadline) { outcome = { ok: false, error: '等待复扫超时，请检查任务记录' }; break }
        await sleepMs(1500)
      }
      if (this.disposed) return
      if (!outcome?.ok) {
        await this._failBatchItem(batch, item, outcome?.error || '批量修复被中断')
        return
      }
      item.status = 'verified'
      item.error = null
      item.finishedAt = nowIso()
      item.verificationJobId = this.state.plans.find((entry) => entry.id === item.planId)?.verificationJobId || item.verificationJobId || null
      batch.currentItemId = null
      await this.store.flush()
    }
  }

  async _recheckPlan(planId) {
    validatePlanId(planId)
    const plan = this.state.plans.find((p) => p.id === planId)
    if (!plan) throw userError('修复方案不存在')
    if (plan.status !== 'verification_failed') throw userError(`该方案当前状态为「${plan.status}」，不能重新复扫`)
    if (this._batchHasRunning()) throw userError('批量修复正在执行，请等待当前批次完成后再复扫')
    const node = this._getNode(plan.nodeId)
    if (!node.enabled) throw userError('节点监控已暂停，请先恢复监控')
    if (this.applyBusy) throw userError('正在执行修复，请稍后再试')
    if (this._nodeHasPendingJob(node.id)) throw userError('该节点已有任务在执行或排队')
    const job = this._enqueueJob(node, 'standard', 'verification', { verificationForPlanId: plan.id })
    plan.status = 'applied'
    plan.verificationJobId = job.id
    plan.verificationNote = '等待重新复扫确认漏洞是否关闭'
    await this.store.flush()
    this._drain()
    return this._response('已安排重新复扫；本次复扫只检测，不会修改节点')
  }

  async _rollbackPlan(planId) {
    validatePlanId(planId)
    const plan = this.state.plans.find((p) => p.id === planId)
    if (!plan) throw userError('修复方案不存在')
    if (plan.kind !== 'sysctl') throw userError('只有系统加固配置方案支持自动回滚；软件包升级请按回滚说明人工处理')
    if (!['verified', 'still_present'].includes(plan.status)) throw userError(`该方案当前状态为「${plan.status}」，不能回滚`)
    if (this._batchHasRunning()) throw userError('批量修复正在执行，请等待当前批次完成后再回滚配置')
    const node = this._getNode(plan.nodeId)
    if (!node.enabled) throw userError('节点监控已暂停，请先恢复监控')
    if (this.applyBusy || this._anyPendingJobs()) throw userError('当前有巡检或修复任务正在执行或排队，请等待完成后再回滚')
    this.applyBusy = true
    try {
      const result = await rollbackSysctlHardening(node.alias, plan)
      if (!result.ok) {
        plan.error = `配置回滚失败：${result.error || '未知错误'}`
        this.applyBusy = false
        await this.store.flush()
        return this._response('配置回滚失败，原配置可能尚未恢复，请检查节点 /etc/sysctl.d 与运行时参数。')
      }
      plan.status = 'rolled_back'
      plan.rolledBackAt = nowIso()
      plan.error = null
      plan.outputTail = result.outputTail || null
      plan.verificationNote = '配置已回滚到加固前数值；下一次巡检会重新检测到该配置项'
      this.applyBusy = false
      if (!this._nodeHasPendingJob(node.id)) {
        this._enqueueJob(node, 'standard', 'manual', {})
      }
      await this.store.flush()
      this._drain()
      return this._response('系统加固配置已回滚到原始参数，并已安排一次巡检刷新发现项。')
    } catch (error) {
      this.applyBusy = false
      plan.error = `配置回滚失败：${error?.message || String(error)}`
      await this.store.flush().catch(() => {})
      throw error
    }
  }

  async _approvePlan(planId, context = {}) {
    validatePlanId(planId)
    const plan = this.state.plans.find((p) => p.id === planId)
    if (!plan) throw userError('修复方案不存在')
    if (this._batchHasRunning()) {
      const activeBatch = (this.state.batches || []).find((batch) => batch.status === 'running')
      if (!activeBatch || context?.batchId !== activeBatch.id) {
        throw userError('批量修复正在执行，请等待当前批次完成')
      }
    }
    for (const batch of this.state.batches || []) {
      if (['planned', 'running', 'partial', 'stopped'].includes(batch.status)
        && context?.batchId !== batch.id
        && (batch.items || []).some((item) => item.planId === plan.id && ['pending', 'running', 'verifying'].includes(item.status))) {
        throw userError('该方案属于批量修复批次，请在「修复记录 → 批量修复」中整批确认执行')
      }
    }
    if (plan.status !== 'planned') throw userError(`该方案当前状态为「${plan.status}」，不能执行`)
    if (plan.expiresAt && new Date(plan.expiresAt).getTime() < Date.now()) {
      plan.status = 'expired'
      plan.error = '方案已超过 24 小时有效期，请重新生成'
      await this.store.flush()
      throw userError(plan.error)
    }
    const node = this._getNode(plan.nodeId)
    if (!node.enabled) throw userError('节点监控已暂停，请恢复监控后再执行修复')
    if (this.applyBusy || this._anyPendingJobs()) throw userError('当前有巡检或修复任务正在执行或排队，请等待完成后再执行修复')
    this.applyBusy = true
    let started = false
    try {
      if (plan.kind === 'sysctl') {
        const currentValues = await readSysctlValues(node.alias, (plan.settings || []).map((s) => s.key))
        if (!currentValues || (plan.settings || []).some((s) => String(currentValues[s.key] ?? '') !== String(s.current))) {
          plan.status = 'stale'
          plan.error = '节点 sysctl 参数与生成方案时不同，旧方案及回滚基线已失效，请重新生成方案'
          this.applyBusy = false
          await this.store.flush()
          throw userError(plan.error)
        }
        plan.status = 'applying'
        plan.approvedAt = nowIso()
        plan.startedAt = nowIso()
        plan.error = null
        await this.store.flush()
        started = true
        const result = await applySysctlHardening(node.alias, plan)
        plan.finishedAt = nowIso()
        plan.outputTail = result.outputTail || null
        plan.backupPath = result.backupPath || null
        if (!result.ok) {
          try { await rollbackSysctlHardening(node.alias, plan) } catch {}
          plan.status = 'failed'
          plan.error = result.error || '系统加固应用失败'
          this.applyBusy = false
          await this.store.flush()
          return this._response(`加固执行失败：${plan.error}。已尝试恢复原配置，请检查节点状态。`)
        }
        plan.status = 'applied'
        plan.error = null
        plan.verificationNote = '加固已执行，等待复扫确认'
        const job = this._enqueueJob(node, 'standard', 'verification', { verificationForPlanId: plan.id })
        plan.verificationJobId = job.id
        this.applyBusy = false
        await this.store.flush()
        this._drain()
        return this._response('系统加固参数已应用，正在安排复扫确认；需要时可在修复记录中回滚该配置。')
      }
      const manager = planPackageManager(plan)
      if (!['apt', 'dnf', 'apk'].includes(manager)) {
        throw userError(`该修复方案的软件包修复后端（${manager || '未知'}）暂不支持执行，请重新生成或人工处理`)
      }
      const targetPackages = validatePackageNames(plan.changes.map((c) => c.name))
      const sim = manager === 'dnf'
        ? await simulateDnfUpgrade(node.alias, targetPackages)
        : manager === 'apk'
          ? await simulateApkUpgrade(node.alias, targetPackages)
          : await simulateUpgrade(node.alias, targetPackages)
      if (!sim.ok) throw userError(sim.error || '执行前校验失败：无法模拟升级')
      const analysis = analyzeUpgradeSimulation(sim.simulation, targetPackages, { installedPackages: node.snapshot.facts?.packages })
      const sameChange = (a, b) => a.name === b.name && a.to === b.to && a.from === b.from
      const plannedNew = Array.isArray(plan.newPackages) ? plan.newPackages : []
      const simulatedNew = analysis.newInstalls || []
      const sameNewInstalls = plannedNew.length === simulatedNew.length
        && plannedNew.every((item) => simulatedNew.some((other) => other.name === item.name && other.to === item.to))
      const same = analysis.supported
        && analysis.changes.length === plan.changes.length
        && analysis.changes.every((c, i) => sameChange(c, plan.changes[i]))
        && sameNewInstalls
      if (!same) {
        plan.status = 'stale'
        plan.error = plannedNew.length !== simulatedNew.length
          ? '升级所需的新增依赖包与生成方案时不同（软件源可能已变化），旧方案已失效，请重新生成方案'
          : '软件源或已安装版本与生成方案时不同，旧方案已失效，请重新生成方案'
        await this.store.flush()
        throw userError(plan.error)
      }
      plan.status = 'applying'
      plan.approvedAt = nowIso()
      plan.startedAt = nowIso()
      await this.store.flush()
      started = true
      const result = manager === 'dnf' ? await applyDnfUpgrade(node.alias, plan) : manager === 'apk' ? await applyApkUpgrade(node.alias, plan) : await applyAptUpgrade(node.alias, plan)
      plan.finishedAt = nowIso()
      plan.outputTail = result.outputTail || null
      plan.backupPath = result.backupPath || null
      plan.restart = result.restart || null
      if (!result.ok) {
        plan.status = 'failed'
        plan.error = result.error || '软件包升级失败'
        this.applyBusy = false
        await this.store.flush()
        return this._response(`修复执行失败：${plan.error}。请检查节点软件包状态；不要直接重复执行旧方案。`)
      }
      plan.status = 'applied'
      plan.error = null
      plan.verificationNote = '升级已执行，等待复扫确认'
      const job = this._enqueueJob(node, 'standard', 'verification', { verificationForPlanId: plan.id })
      plan.verificationJobId = job.id
      this.applyBusy = false
      await this.store.flush()
      this._drain()
      return this._response('修复已执行，正在安排复扫确认漏洞是否关闭；本版本不会自动重启服务或主机。')
    } catch (error) {
      if (started && plan.status === 'applying') {
        plan.status = 'failed'
        plan.finishedAt = nowIso()
        plan.error = error?.message || String(error)
      }
      throw error
    } finally {
      this.applyBusy = false
    }
  }

  startScheduler() {
    if (this.schedulerTimer) return
    this.disposed = false
    this.schedulerTimer = setInterval(() => {
      void this._tick().catch((error) => console.error('[smart-audit] scheduler tick failed:', error))
    }, SCHEDULER_INTERVAL_MS)
    this.schedulerTimer.unref?.()
    queueMicrotask(() => {
      void this._tick()
        .catch((error) => console.error('[smart-audit] scheduler tick failed:', error))
        .finally(() => {
          if (!this.disposed && this.queue.length) this._drain()
        })
    })
  }

  async _tick() {
    if (this.disposed || this.applyBusy) return
    const now = new Date()
    let dirty = false
    for (const node of Object.values(this.state.nodes)) {
      if (!node.enabled || !node.schedule?.enabled) continue
      const schedule = node.schedule
      if (!schedule.nextRunAt) {
        schedule.nextRunAt = computeNextRun(schedule, now)
        dirty = true
        continue
      }
      const due = new Date(schedule.nextRunAt).getTime()
      if (!Number.isFinite(due) || due > now.getTime()) continue
      if (this._nodeHasPendingJob(node.id)) continue
      if (this.queue.length >= 6) break
      const job = this._enqueueJob(node, schedule.profile === 'full' ? 'full' : 'standard', 'schedule')
      schedule.lastRunAt = now.toISOString()
      schedule.lastJobId = job.id
      schedule.nextRunAt = computeNextRun(schedule, new Date(now.getTime() + 1000))
      dirty = true
    }
    if (dirty) {
      await this.store.flush()
      this._drain()
    }
  }

  dispose() {
    this.disposed = true
    if (this.schedulerTimer) {
      clearInterval(this.schedulerTimer)
      this.schedulerTimer = null
    }
    if (this.running?.controller) {
      try { this.running.controller.abort() } catch {}
    }
    for (const jobId of this.queue) {
      const job = this._findJob(jobId)
      if (job && job.status === 'queued') {
        job.status = 'failed'
        job.error = '插件已停用，排队任务未执行'
        job.finishedAt = nowIso()
      }
    }
    this.queue = []
    void this.store.flush().catch(() => {})
  }
}

export async function apply(ctx) {
  await migrateLegacyDataDir().catch(() => {})
  const service = new SmartAuditService({ ctx })
  await service.init()
  ctx.effect(() => ctx.connection.fetch.register({
    path: '/api/smart-audit/rpc',
    methods: ['POST'],
    requestBody: 'buffered',
    fetch: async (request) => {
      let body
      try {
        body = await request.json()
      } catch {
        return Response.json({ ok: false, error: '请求体不是有效的 JSON' }, { status: 400 })
      }
      try {
        const data = await service.handle(body)
        return Response.json({ ok: true, data })
      } catch (error) {
        const status = Number.isInteger(error?.status) ? error.status : 400
        const message = error?.message || String(error)
        if (status >= 500) console.error('[smart-audit] RPC error:', error)
        return Response.json({ ok: false, error: message }, { status })
      }
    },
  }), 'smart-audit/http')
  ctx.effect(() => {
    service.startScheduler()
    return () => service.dispose()
  }, 'smart-audit/scheduler')
}
