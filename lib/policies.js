/**
 * Built-in policy library (0.4.0, WP8 S1 / WP9 N2).
 *
 * Stable policy IDs are part of the public data contract: history, known
 * acknowledgements and future compliance mappings (CIS/NIST/等保) reference
 * them. Changing a rule's wording or logic must keep the ID stable and bump
 * POLICY_LIBRARY_VERSION (or a policy's `version`).
 */
import { isSysctlRemediation, isPackageRemediation, remediationManager } from './remediation-schema.js'

export const POLICY_LIBRARY_VERSION = '1.0.0'
export const POLICY_LEVELS = ['required', 'recommended']
export const LEVEL_LABELS = { required: '必要', recommended: '建议' }

/**
 * Built-in policy definitions. `level` decides default enrolment:
 * - required: 默认纳入（新节点默认启用）
 * - recommended: 默认展示，可按节点关闭
 */
export const POLICY_DEFS = [
  {
    id: 'base.os-updates', version: 1, level: 'required', category: 'vulnerability',
    title: '发行版安全更新与可利用漏洞',
    description: '发行版安全公告/软件包漏洞（含 KEV/EPSS 标注）以及高危可修复的组件漏洞；修复沿用各发行版的审批与升级流程。',
    engines: ['osv', 'debsecan', 'rpm', 'suse', 'alpine', 'osv-components', 'lifecycle'],
    refs: [],
  },
  {
    id: 'base.component-cve', version: 1, level: 'required', category: 'vulnerability',
    title: '应用组件已知漏洞',
    description: '通过 OSV 匹配到的应用组件（Java/npm/PyPI/PHP/Go 等）已知漏洞；仅给出人工升级指引，不自动执行组件升级。',
    engines: ['osv-components'],
    refs: [],
  },
  {
    id: 'base.runtime-eol', version: 1, level: 'required', category: 'vulnerability',
    title: '运行时与系统生命周期风险',
    description: 'Apache/Nginx/Java 等运行时已 EOL 或接近 EOL，或操作系统版本不再受支持。',
    engines: ['lifecycle'],
    refs: [],
  },
  {
    id: 'base.sysctl', version: 1, level: 'required', category: 'configuration',
    title: '内核与网络基线参数（sysctl）',
    description: '偏离安全白名单的内核/网络参数；可通过人工审批后应用，并支持一键回滚。',
    engines: ['config'],
    refs: [],
  },
  {
    id: 'base.ssh-empty-password', version: 1, level: 'required', category: 'baseline',
    title: 'SSH 允许空密码登录',
    description: 'sshd 生效配置 PermitEmptyPasswords yes；只读提示与人工修改指引，不自动改 sshd。',
    engines: ['policy'], baselineKeys: ['ssh-empty-password'],
    refs: [],
  },
  {
    id: 'base.ssh-root-login', version: 1, level: 'required', category: 'baseline',
    title: 'SSH 允许 root 直接登录',
    description: 'sshd 生效配置 PermitRootLogin yes；建议改为 prohibit-password 或只允许受限跳板登录。只读提示与人工指引。',
    engines: ['policy'], baselineKeys: ['ssh-root-login'],
    refs: [],
  },
  {
    id: 'base.accounts-weak', version: 1, level: 'required', category: 'baseline',
    title: '弱口令/非 root 的 UID 0 账户',
    description: '检测空密码账户以及除 root 外拥有 UID 0 的账户；只读提示与人工指引。',
    engines: ['policy'], baselineKeys: ['accounts-weak'],
    refs: [],
  },
  {
    id: 'base.ssh-password-auth', version: 1, level: 'recommended', category: 'hardening',
    title: 'SSH 仍允许密码认证',
    description: 'sshd 生效配置 PasswordAuthentication yes；建议在确认密钥可用后关闭密码认证。属加固建议，可在节点关闭。',
    engines: ['policy'], baselineKeys: ['ssh-password-auth'],
    refs: [],
  },
  {
    id: 'base.ssh-x11-forwarding', version: 1, level: 'recommended', category: 'hardening',
    title: 'SSH 开启 X11 转发',
    description: 'sshd 生效配置 X11Forwarding yes；服务器通常不需要 X11 转发，建议关闭。属加固建议。',
    engines: ['policy'], baselineKeys: ['ssh-x11-forwarding'],
    refs: [],
  },
  {
    id: 'base.firewall', version: 1, level: 'recommended', category: 'hardening',
    title: '未检测到活动的主机防火墙',
    description: 'ufw 与 firewalld 均未处于活动状态（或状态未知）；建议启用主机防火墙并按最小暴露面配置规则。属加固建议。',
    engines: ['policy'], baselineKeys: ['firewall'],
    refs: [],
  },
  {
    id: 'base.exposed-services', version: 1, level: 'recommended', category: 'hardening',
    title: '公网监听的高风险/管理端口与服务',
    description: '数据库、缓存、管理面板等高风险服务监听在通配地址（0.0.0.0 / ::）；建议限制监听地址或通过防火墙仅放行可信来源。属加固建议。',
    engines: ['policy'], baselineKeys: ['exposed-services'],
    refs: [],
  },
  {
    id: 'comp.npm', version: 1, level: 'required', category: 'vulnerability', ecosystem: 'npm', ecosystemLabel: 'Node.js (npm)',
    title: 'Node.js / npm 组件漏洞', description: '由 package.json / package-lock.json 发现的 npm 组件，经 OSV 查询已知漏洞；仅提供人工升级指引。', engines: ['osv-components'], refs: [],
  },
  {
    id: 'comp.pypi', version: 1, level: 'required', category: 'vulnerability', ecosystem: 'PyPI', ecosystemLabel: 'Python (PyPI)',
    title: 'Python / PyPI 组件漏洞', description: '由 requirements.txt 等清单发现的 PyPI 组件，经 OSV 查询已知漏洞；仅提供人工升级指引。', engines: ['osv-components'], refs: [],
  },
  {
    id: 'comp.maven', version: 1, level: 'required', category: 'vulnerability', ecosystem: 'Maven', ecosystemLabel: 'Java (Maven)',
    title: 'Java / Maven 组件漏洞', description: '由 JAR/WAR 中的 Maven 坐标发现的 Java 库，经 OSV 查询已知漏洞；仅提供人工升级与重新构建指引。', engines: ['osv-components'], refs: [],
  },
  {
    id: 'comp.php', version: 1, level: 'required', category: 'vulnerability', ecosystem: 'Packagist', ecosystemLabel: 'PHP (Packagist)',
    title: 'PHP / Packagist 组件漏洞', description: '由 composer.lock 发现的 PHP 组件，经 OSV 查询已知漏洞；仅提供人工升级指引。', engines: ['osv-components'], refs: [],
  },
  {
    id: 'comp.go', version: 1, level: 'required', category: 'vulnerability', ecosystem: 'Go', ecosystemLabel: 'Go modules',
    title: 'Go 组件漏洞', description: '由 go.mod 发现的 Go 依赖模块，经 OSV 查询已知漏洞；仅提供人工升级指引。', engines: ['osv-components'], refs: [],
  },
  {
    id: 'comp.ruby', version: 1, level: 'required', category: 'vulnerability', ecosystem: 'RubyGems', ecosystemLabel: 'Ruby (RubyGems)',
    title: 'Ruby / RubyGems 组件漏洞', description: '由 Gemfile.lock 发现的 Ruby 组件，经 OSV 查询已知漏洞；仅提供人工升级指引。', engines: ['osv-components'], refs: [],
  },
  {
    id: 'comp.dotnet', version: 1, level: 'required', category: 'vulnerability', ecosystem: 'NuGet', ecosystemLabel: '.NET (NuGet)',
    title: '.NET / NuGet 组件漏洞', description: '由 *.deps.json 发现的 .NET 依赖包，经 OSV 查询已知漏洞；仅提供人工升级指引。', engines: ['osv-components'], refs: [],
  },
  {
    id: 'base.lynis', version: 1, level: 'recommended', category: 'baseline',
    title: 'Lynis 基线告警与加固建议',
    description: 'Lynis 的系统加固指数、警告与建议项；只读提示与人工处理，不自动修改系统配置。',
    engines: ['lynis'],
    refs: [],
  },
  {
    id: 'detect.login-anomaly', version: 1, level: 'required', category: 'attack',
    title: 'SSH 登录异常与暴力破解',
    description: 'SSH 失败登录来源、先失败后成功、异常地理来源等攻击证据；只读检测。',
    engines: ['login'],
    refs: [],
  },
  {
    id: 'detect.web-attack', version: 1, level: 'required', category: 'attack',
    title: 'Web/Java 攻击日志探测',
    description: '解析 Web 访问/错误日志中的框架漏洞探测、注入与路径穿越等攻击证据；只读检测，不执行主动攻击验证。',
    engines: ['web'],
    refs: [],
  },
  {
    id: 'detect.malware-yara', version: 1, level: 'required', category: 'malware',
    title: 'YARA webshell 检测',
    description: '按内置 YARA 规则检查应用目录中的 webshell；只读检测。',
    engines: ['yara'],
    refs: [],
  },
  {
    id: 'detect.malware-rkhunter', version: 1, level: 'required', category: 'malware',
    title: 'rkhunter 本地 rootkit 检查',
    description: '在深度巡检中运行 rkhunter 本地测试并列出警告；只读检测。',
    engines: ['rkhunter'],
    refs: [],
  },
]

export const POLICY_BY_ID = Object.freeze(Object.fromEntries(POLICY_DEFS.map((p) => [p.id, p])))

/** Map an engine + optional baseline key to a stable policy definition. */
export function policyForFinding(finding) {
  if (!finding || typeof finding !== 'object') return null
  if (typeof finding.policyId === 'string' && POLICY_BY_ID[finding.policyId]) return POLICY_BY_ID[finding.policyId]
  if (finding.engine === 'policy') {
    const key = String(finding.baselineKey || finding.fingerprint || '').split('|').slice(-2).join('|')
    if (finding.policyId && POLICY_BY_ID[finding.policyId]) return POLICY_BY_ID[finding.policyId]
    // Prefer explicit baselineKey match on engines list.
    const hit = POLICY_DEFS.find((p) => p.engines.includes('policy') && (p.baselineKeys || []).includes(key))
    if (hit) return hit
  }
  if (finding.engine === 'lifecycle') return POLICY_BY_ID['base.runtime-eol'] || POLICY_BY_ID['base.os-updates']
  if (finding.engine === 'osv-components') {
    const ecosystem = finding.component?.ecosystem
    const comp = POLICY_DEFS.find((p) => p.id.startsWith('comp.') && p.ecosystem && p.ecosystem === ecosystem)
    return comp || POLICY_BY_ID['base.component-cve']
  }
  if (finding.engine === 'config') return POLICY_BY_ID['base.sysctl']
  if (finding.engine === 'lynis') return POLICY_BY_ID['base.lynis']
  if (finding.engine === 'login') return POLICY_BY_ID['detect.login-anomaly']
  if (finding.engine === 'web') return POLICY_BY_ID['detect.web-attack']
  if (finding.engine === 'yara') return POLICY_BY_ID['detect.malware-yara']
  if (finding.engine === 'rkhunter') return POLICY_BY_ID['detect.malware-rkhunter']
  if (['osv', 'debsecan', 'rpm', 'suse', 'alpine'].includes(finding.engine)) return POLICY_BY_ID['base.os-updates']
  return null
}

/** Remediation class used in the standard schema (declarative, UI/AI friendly). */
export function remediationClassFor(finding) {
  const rem = finding?.remediation
  if (isSysctlRemediation(rem)) return 'auto-sysctl'
  if (isPackageRemediation(rem) && ['apt', 'dnf', 'zypper', 'apk'].includes(remediationManager(rem))) return `auto-${remediationManager(rem)}`
  return 'manual'
}

/**
 * Attach the standardized policy metadata to every finding. Idempotent.
 * Unknown engines keep their existing fields (policyId stays null) so new
 * engines never break the schema.
 */
export function annotateFindings(findings) {
  return (Array.isArray(findings) ? findings : []).map((finding) => {
    if (!finding || typeof finding !== 'object') return finding
    const def = policyForFinding(finding)
    const next = { ...finding }
    if (def) {
      next.policyId = def.id
      next.policyVersion = def.version
      next.level = def.level
      next.remediationClass = remediationClassFor(finding)
    } else {
      next.remediationClass = remediationClassFor(finding)
      if (next.policyId === undefined) next.policyId = null
    }
    return next
  })
}

export function defaultPolicyState() {
  return { version: POLICY_LIBRARY_VERSION, overrides: {} }
}

export function normalizePolicyState(input) {
  const base = defaultPolicyState()
  if (!input || typeof input !== 'object') return base
  const overrides = {}
  if (input.overrides && typeof input.overrides === 'object') {
    for (const [id, value] of Object.entries(input.overrides)) {
      if (!POLICY_BY_ID[id]) continue
      if (typeof value !== 'boolean' && !['auto', 'on', 'off'].includes(value)) continue
      overrides[id] = value
    }
  }
  return { version: POLICY_LIBRARY_VERSION, overrides }
}

/**
 * Whether a policy finding should be shown for a node given local overrides.
 * By default both required and recommended policies are shown (the roadmap:
 * required is the default baseline, recommended is visible but can be turned
 * off per node/global); `onlyRequired` restricts to the required defaults.
 */
export function policyEnabled(policyId, policyState, options = {}) {
  const def = POLICY_BY_ID[policyId]
  const level = def?.level || options.fallbackLevel || 'recommended'
  const override = policyState?.overrides?.[policyId]
  if (override === false || override === 'off') return false
  if (override === true || override === 'on') return true
  if (options.onlyRequired) return level === 'required'
  return true
}
