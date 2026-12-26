/**
 * Declarative coverage-policy engine (0.4.0, WP7 D2).
 *
 * Built-in policies are matched against read-only discovery facts; local
 * overrides (global then per-node) can only turn built-in policies on/off.
 * There is no remote policy subscription and no executable policy content.
 */
import { POLICY_DEFS, POLICY_BY_ID, POLICY_LIBRARY_VERSION, policyEnabled } from './policies.js'

/** Ecosystems we can actually query in OSV with the discovered version format. */
export const OSV_COMPONENT_ECOSYSTEMS = new Set(['npm', 'PyPI', 'Maven', 'Packagist', 'Go', 'RubyGems', 'NuGet'])

const SERVICE_CATALOG = [
  { id: 'nginx', label: 'Nginx', category: 'web', processes: ['nginx'], ports: [80, 443] },
  { id: 'apache', label: 'Apache HTTP Server', category: 'web', processes: ['apache2', 'httpd'], ports: [] },
  { id: 'java', label: 'Java 应用 / 应用服务器', category: 'runtime', processes: ['java', 'catalina'], ports: [8080, 8009] },
  { id: 'node', label: 'Node.js 应用', category: 'runtime', processes: ['node', 'nodejs'], ports: [] },
  { id: 'python', label: 'Python 应用', category: 'runtime', processes: ['python', 'python3', 'gunicorn', 'uvicorn'], ports: [] },
  { id: 'php-fpm', label: 'PHP-FPM', category: 'runtime', processes: ['php-fpm'], ports: [] },
  { id: 'postgresql', label: 'PostgreSQL', category: 'database', processes: ['postgres'], ports: [5432] },
  { id: 'mysql', label: 'MySQL / MariaDB', category: 'database', processes: ['mysqld', 'mariadbd'], ports: [3306] },
  { id: 'redis', label: 'Redis', category: 'cache', processes: ['redis-server', 'redis'], ports: [6379] },
  { id: 'mongodb', label: 'MongoDB', category: 'database', processes: ['mongod'], ports: [27017] },
  { id: 'rabbitmq', label: 'RabbitMQ', category: 'mq', processes: ['beam.smp', 'rabbitmq-server'], ports: [5672, 15672] },
  { id: 'kafka', label: 'Kafka', category: 'mq', processes: ['kafka'], ports: [9092] },
  { id: 'elasticsearch', label: 'Elasticsearch / OpenSearch', category: 'search', processes: ['elasticsearch', 'opensearch'], ports: [9200, 9300] },
  { id: 'memcached', label: 'Memcached', category: 'cache', processes: ['memcached'], ports: [11211] },
  { id: 'docker', label: 'Docker 运行时', category: 'container', processes: ['dockerd', 'containerd'], ports: [2375, 2376] },
  { id: 'podman', label: 'Podman 运行时', category: 'container', processes: ['podman'], ports: [] },
  { id: 'sshd', label: 'OpenSSH Server', category: 'remote', processes: ['sshd'], ports: [22] },
]

function normaliseProc(name) {
  return String(name || '').toLowerCase().replace(/[^a-z0-9_.-]/g, '')
}

function matchService(entry) {
  const proc = normaliseProc(entry?.process)
  const port = Number(entry?.port)
  const generic = new Set(['java', 'beam.smp'])
  // Specific process names first (Apache on :80 must not be classified as Nginx).
  if (proc && !generic.has(proc)) {
    for (const svc of SERVICE_CATALOG) {
      if (svc.processes.includes(proc) || svc.processes.some((p) => proc.startsWith(`${p}-`) || proc.startsWith(`${p}.`))) return svc
    }
  }
  if (Number.isInteger(port)) {
    for (const svc of SERVICE_CATALOG) {
      if (svc.ports.includes(port)) return svc
    }
  }
  return null
}

/**
 * Identify deployed services from already collected listening ports.
 * Never connects to the services; purely maps process names/ports.
 */
export function detectServices(facts) {
  const found = new Map()
  for (const entry of Array.isArray(facts?.ports) ? facts.ports : []) {
    if (!entry || typeof entry !== 'object') continue
    const svc = matchService(entry)
    if (!svc) continue
    if (!found.has(svc.id)) {
      found.set(svc.id, { id: svc.id, label: svc.label, category: svc.category, ports: [], processes: [], evidence: [] })
    }
    const item = found.get(svc.id)
    const port = Number(entry.port)
    if (Number.isInteger(port) && !item.ports.includes(port)) item.ports.push(port)
    const proc = String(entry.process || '').trim()
    if (proc && !item.processes.includes(proc)) item.processes.push(proc)
    const addr = String(entry.address || '').trim()
    if (entry.port !== undefined) {
      const text = `${entry.protocol || 'tcp'} ${addr}:${port}${proc ? ` (${proc})` : ''}`
      if (!item.evidence.includes(text) && item.evidence.length < 4) item.evidence.push(text)
    }
  }
  return [...found.values()].sort((a, b) => a.id.localeCompare(b.id))
}

export function componentPolicyDef(ecosystem) {
  return POLICY_DEFS.find((p) => p.id.startsWith('comp.') && p.ecosystem === ecosystem) || null
}

export function componentPolicyIdFor(ecosystem) {
  return componentPolicyDef(ecosystem)?.id || null
}

/**
 * Derive today's component coverage from discovery facts and built-in
 * policies plus local overrides.
 */
export function resolveCoveragePolicy(facts, options = {}) {
  const globalOverrides = options.globalOverrides && typeof options.globalOverrides === 'object' ? options.globalOverrides : {}
  const nodeOverrides = options.nodeOverrides && typeof options.nodeOverrides === 'object' ? options.nodeOverrides : {}
  const overrides = { ...globalOverrides, ...nodeOverrides }
  const policyState = { overrides }
  const components = Array.isArray(facts?.components) ? facts.components : []
  const discovered = new Map()
  for (const comp of components) {
    if (!comp || typeof comp !== 'object' || !comp.ecosystem) continue
    if (!discovered.has(comp.ecosystem)) discovered.set(comp.ecosystem, [])
    discovered.get(comp.ecosystem).push(comp)
  }
  const componentTargets = []
  const unsupportedEcosystems = []
  for (const [ecosystem, list] of [...discovered.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const def = componentPolicyDef(ecosystem)
    if (!def || !OSV_COMPONENT_ECOSYSTEMS.has(ecosystem)) {
      unsupportedEcosystems.push({
        ecosystem,
        count: list.length,
        reason: '当前版本未接入该生态的漏洞数据源（仅在组件清单中展示，不推断 CVE）',
      })
      continue
    }
    const enabled = policyEnabled(def.id, policyState)
    componentTargets.push({
      policyId: def.id,
      ecosystem,
      ecosystemLabel: def.ecosystemLabel || ecosystem,
      title: def.title,
      level: def.level,
      enabled,
      count: list.length,
      sources: [...new Set(list.map((c) => c.source).filter(Boolean))].slice(0, 6),
      sample: [...new Set(list.map((c) => `${c.name}@${c.version}`))].slice(0, 5),
      coverage: enabled ? 'osv' : 'disabled',
      reason: enabled ? '' : '本地策略已关闭该生态的漏洞覆盖',
    })
  }
  const ecosystems = componentTargets.filter((t) => t.enabled).map((t) => t.ecosystem)
  const detectedServices = detectServices(facts)
  const policies = POLICY_DEFS.map((def) => ({
    id: def.id, title: def.title, version: def.version, level: def.level, category: def.category,
    enabled: policyEnabled(def.id, policyState),
    overridden: Object.hasOwn(overrides, def.id),
    source: Object.hasOwn(overrides, def.id) ? 'override' : 'builtin',
    description: def.description,
  }))
  const gaps = []
  for (const item of unsupportedEcosystems) gaps.push(`${item.ecosystem}：${item.reason}（${item.count} 个组件）`)
  for (const t of componentTargets) if (!t.enabled) gaps.push(`${t.ecosystem}：${t.reason}（${t.count} 个组件）`)
  return {
    version: POLICY_LIBRARY_VERSION,
    overrides: { ...overrides },
    componentTargets,
    ecosystems,
    unsupportedEcosystems,
    detectedServices,
    policies,
    gaps,
    componentCount: components.length,
  }
}
