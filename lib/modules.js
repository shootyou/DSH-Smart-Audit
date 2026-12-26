/**
 * Per-node scan module policy and adaptive resolution.
 *
 * `facts` is always enabled because it is the discovery step itself. Every
 * other module defaults to `auto`: the control plane enables it only when the
 * node's read-only discovery facts show something relevant. Users can force a
 * module on or off per node.
 */
import { detectPlatform, SUPPORT_TIERS } from './platform.js'
import { resolveCoveragePolicy } from './policy-engine.js'

export const MODULE_DEFS = [
  { id: 'facts', labelKey: 'modules.facts', always: true },
  { id: 'login', labelKey: 'modules.login' },
  { id: 'web', labelKey: 'modules.web' },
  { id: 'baseline', labelKey: 'modules.baseline' },
  { id: 'vuln', labelKey: 'modules.vuln' },
  { id: 'config', labelKey: 'modules.config' },
  { id: 'malware', labelKey: 'modules.malware' },
]

export const MODULE_IDS = MODULE_DEFS.map((m) => m.id)
const VALID_MODES = new Set(['auto', 'on', 'off'])

export function defaultModules() {
  return Object.fromEntries(MODULE_DEFS.map((m) => [m.id, m.always ? 'on' : 'auto']))
}

export function normalizeModules(input) {
  const result = defaultModules()
  if (!input || typeof input !== 'object') return result
  for (const def of MODULE_DEFS) {
    if (def.always) continue
    const value = input[def.id]
    if (value === true) result[def.id] = 'on'
    else if (value === false) result[def.id] = 'off'
    else if (typeof value === 'string' && VALID_MODES.has(value)) result[def.id] = value
  }
  return result
}

/**
 * Resolve the effective module set from the node's read-only discovery facts.
 * Returns the enabled set, the reason each module was chosen, and the adaptive
 * signature/vulnerability packs derived from what was actually discovered.
 */
export function resolveModules(configured, facts, profile = 'standard', options = {}) {
  const policy = normalizeModules(configured)
  const discovery = facts?.discovery || {}
  const tools = facts?.tools || {}
  const platform = detectPlatform(facts?.os)
  const unsupportedDistro = platform.supportTier === SUPPORT_TIERS.unsupported
  const components = facts?.components || []
  const runtimes = facts?.runtimes || []
  const candidates = {
    facts: { ok: true, reason: '基础发现采集，始终启用' },
    login: {
      ok: !unsupportedDistro && Boolean(discovery.authLogs?.length || discovery.journalctl),
      reason: unsupportedDistro
        ? platform.supportReason
        : discovery.authLogs?.length || discovery.journalctl
          ? `发现 SSH 登录日志（${discovery.authLogs?.length || 'journald'}）`
          : '未发现 SSH 登录日志来源',
    },
    web: {
      ok: !unsupportedDistro && Boolean(discovery.webLogDirs?.length || discovery.runtimes?.length || discovery.javaRuntime
        || components.some((c) => c.ecosystem === 'Maven')),
      reason: unsupportedDistro
        ? platform.supportReason
        : discovery.webLogDirs?.length
          ? `发现 Web 日志目录（${discovery.webLogDirs.slice(0, 3).join('、')}）`
          : discovery.runtimes?.length || discovery.javaRuntime
            ? '发现 Web/Java 运行时'
            : '未发现 Web 服务或日志',
    },
    baseline: {
      ok: !unsupportedDistro && Boolean(tools.lynis?.installed),
      reason: unsupportedDistro
        ? platform.supportReason
        : tools.lynis?.installed ? '节点已安装 Lynis' : '节点未安装 Lynis',
    },
    vuln: {
      ok: !unsupportedDistro && (platform.capabilities.vuln || components.some((c) => c.ecosystem) || runtimes.length > 0),
      reason: unsupportedDistro
        ? platform.supportReason
        : platform.capabilities.vuln
          ? `${platform.vulnCoverage === 'update-only'
              ? '可用更新提示（该发行版暂无逐条安全公告源）'
              : `发行版漏洞引擎（${platform.id === 'debian' ? 'debsecan' : platform.id === 'ubuntu' ? 'OSV/USN' : platform.id === 'rhel' || platform.id === 'redhat' ? 'OSV/Red Hat' : platform.id === 'rocky' ? 'OSV/Rocky' : platform.id === 'almalinux' ? 'OSV/AlmaLinux' : platform.vulnEngine}）`}${components.some((c) => c.ecosystem) ? ' + 组件生态' : ''}`
          : components.some((c) => c.ecosystem) || runtimes.length
            ? `仅组件/运行时漏洞覆盖${platform.vulnReason ? `（${platform.vulnReason}）` : ''}`
            : platform.vulnReason || '当前发行版暂无系统包漏洞引擎',
    },
    config: {
      ok: !unsupportedDistro && Boolean(facts?.sysctl && typeof facts.sysctl === 'object'),
      reason: unsupportedDistro ? platform.supportReason : '内核/网络参数白名单检查',
    },
    malware: {
      ok: !unsupportedDistro && profile === 'full' && Boolean(tools.yara?.installed || tools.rkhunter?.installed),
      reason: unsupportedDistro
        ? platform.supportReason
        : profile !== 'full'
          ? '仅深度巡检运行 YARA / rkhunter'
          : tools.yara?.installed || tools.rkhunter?.installed
            ? `节点已安装 ${[tools.yara?.installed && 'yara', tools.rkhunter?.installed && 'rkhunter'].filter(Boolean).join('、')}`
            : '节点未安装 YARA / rkhunter',
    },
  }
  const enabled = new Set()
  const reasons = {}
  for (const def of MODULE_DEFS) {
    const mode = policy[def.id]
    const auto = Boolean(candidates[def.id]?.ok)
    const quickOnly = profile === 'quick' && !def.always
    const active = !quickOnly && (def.always || mode === 'on' || (mode === 'auto' && auto))
    reasons[def.id] = {
      mode,
      active,
      reason: quickOnly
        ? '快速巡检只采集基础信息'
        : def.always
        ? '基础发现采集，始终启用'
        : mode === 'off'
        ? '用户已关闭该模块（保留上次结果，不判断修复）'
        : mode === 'on'
          ? `用户已强制开启${auto ? '' : '（未发现明显前置条件，可能无结果）'}`
          : candidates[def.id]?.reason || '自动判断',
    }
    if (active) enabled.add(def.id)
  }
  const coverage = resolveCoveragePolicy(facts, {
    globalOverrides: options.globalPolicyOverrides,
    nodeOverrides: options.nodePolicyOverrides,
  })
  const ecosystems = coverage.ecosystems
  const signaturePacks = discovery.webLogDirs?.length || discovery.runtimes?.length || enabled.has('web')
    ? ['web-exploit-13-rules']
    : []
  const lifecycleProducts = [...new Set([
    ...(discovery.runtimes || []),
    ...runtimes.map((r) => r.productId).filter(Boolean),
  ])].sort()
  return {
    enabled,
    reasons,
    adaptive: {
      ecosystems, signaturePacks, lifecycleProducts,
      osEngine: platform.capabilities.vuln ? platform.vulnEngine : null,
      platform,
      componentTargets: coverage.componentTargets,
      unsupportedEcosystems: coverage.unsupportedEcosystems,
      detectedServices: coverage.detectedServices,
      coverage,
      discoveredWebLogDirs: discovery.webLogDirs || [],
      discoveredAuthLogs: discovery.authLogs || [],
    },
  }
}

export function moduleInfoView(resolved) {
  return {
    modules: Object.fromEntries(Object.entries(resolved.reasons)
      .map(([id, info]) => [id, { mode: info.mode, active: info.active, reason: info.reason }])),
    adaptive: resolved.adaptive,
  }
}
