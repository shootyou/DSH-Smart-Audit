import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { SmartAuditService } from '../lib/index.js'
import { defaultSchedule } from '../lib/schedule.js'
import { normalizeModules } from '../lib/modules.js'
import { summarizeFindings } from '../lib/findings.js'
import { buildAiEvidence, sanitizeAiText, normalizeAiResult, normalizeAiState } from '../lib/ai.js'
import { baselineSchedule } from '../lib/scanner.js'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.resolve(HERE, '..')
const NOW = '2026-12-26T00:00:00.000Z'

function makeNode() {
  const findings = [
    {
      id: 'f_ai1', fingerprint: 'login|bruteforce|203.0.113.9', title: '疑似 SSH 暴力破解 · 203.0.113.9',
      severity: 'high', category: 'login', engine: 'login', evidence: 'raw log SecretToken=abc123 http://evil.example/p?token=x',
      path: '/var/log/auth.log', acknowledged: false,
    },
    {
      id: 'f_ai2', fingerprint: 'web|pattern|log4j_jndi', title: 'Web 攻击探测 · Log4j JNDI 注入探测（Log4Shell 类）',
      severity: 'high', category: 'web', engine: 'web', evidence: 'raw log line with evil payload', acknowledged: false,
    },
    {
      id: 'f_ai3', fingerprint: 'component|Maven|org.apache.logging.log4j:log4j-core|2.14.1|CVE-2021-44228',
      title: 'CVE-2021-44228 · Log4Shell', severity: 'critical', category: 'vulnerability', engine: 'osv-components',
      cve: 'CVE-2021-44228', package: 'org.apache.logging.log4j:log4j-core', installedVersion: '2.14.1', fixedVersion: '2.15.0',
      remediation: { kind: 'manual', guidance: '升级 org.apache.logging.log4j:log4j-core 到 2.15.0 或更高版本' }, acknowledged: false,
    },
    { id: 'f_ai4', fingerprint: 'info|noise', title: '忽略项', severity: 'info', category: 'login', engine: 'login', acknowledged: false },
    { id: 'f_ai5', fingerprint: 'login|bruteforce|198.51.100.5', title: '已忽略来源', severity: 'high', category: 'login', engine: 'login', acknowledged: true },
  ]
  return {
    id: 'node_ai', alias: 'node-a', hostname: 'private-host.example', user: 'root', port: 22,
    enabled: true, source: 'user', enrolledAt: NOW, schedule: { ...defaultSchedule(), enabled: false, nextRunAt: null },
    modules: normalizeModules(null), ai: null, lastScanAt: null, lastPrepare: null,
    snapshot: {
      collectedAt: NOW, profile: 'standard',
      facts: {
        os: { id: 'ubuntu', prettyName: 'Ubuntu 24.04', versionId: '24.04' }, kernel: '6.8.0-generic', arch: 'x86_64',
        cpu: { count: 2 }, memory: { totalMb: 3659 }, load: [0.1, 0.2, 0.3], packageCount: 1103,
        upgradablePackages: ['a'], ports: [{ protocol: 'tcp', port: 443, address: '10.0.0.1', process: 'nginx' }],
        runtimes: [{ productId: 'apache-http-server', name: 'Apache HTTP Server', version: '2.4.58', managedBy: { kind: 'dpkg', package: 'apache2-bin' } }],
        components: [
          { name: 'org.apache.logging.log4j:log4j-core', version: '2.14.1', ecosystem: 'Maven', kind: 'java-library' },
          { name: 'org.springframework:spring-core', version: '5.3.20', ecosystem: 'Maven', kind: 'java-library' },
        ],
        tools: { lynis: { installed: true }, yara: { installed: false } },
      },
      findings,
      summary: summarizeFindings(findings),
      engines: {}, scanMeta: { shas: {}, profile: 'standard' },
    },
  }
}

function fakeCtx(options = {}) {
  const calls = []
  const state = {
    provider: options.provider || 'deepseek', model: options.model || 'deepseek-chat',
    response: options.response || JSON.stringify({
      summary: 'Log4j 反序列化风险应优先处理；来源探测需结合日志复核。',
      riskLevel: 'critical',
      priorities: [{ index: 3, why: 'Java 库存在已知严重漏洞', confidence: 'high' }, { index: 99, why: '越界应被丢弃' }],
      recommendations: [
        { title: '先修复 Log4j', detail: '结合现有手工升级指引更新依赖并重建应用。', actionType: 'existing_plan', priority: 'P0' },
        { title: '复核 Web 命中', detail: '人工确认日志来源，不自动封禁。', actionType: 'verify_first', priority: 'P1' },
      ],
      caveats: ['未提供完整应用依赖树。'],
    }),
    fail: options.fail || null,
  }
  const llm = {
    stream() { throw new Error('direct stream should not be used when prepareCall exists') },
    async prepareCall(config, signal) {
      const entry = { config, signal }
      calls.push(entry)
      return {
        config,
        stream(opts) {
          entry.options = opts
          return (async function* () {
            if (state.fail) {
              yield { type: 'finish', reason: { kind: 'error', failure: { message: state.fail, code: 'TEST' } } }
              return
            }
            yield { type: 'text-delta', index: 0, text: state.response }
            yield { type: 'usage', usage: { inputTokens: 120, outputTokens: 45, totalTokens: 165 } }
            yield { type: 'finish', reason: { kind: 'stop' } }
          })()
        },
      }
    },
  }
  const ctx = {
    get(name) {
      if (name === 'llm') return llm
      if (name === 'agentDefaultModel') return { currentSelection: () => ({ provider: state.provider, model: state.model }) }
      return undefined
    },
  }
  return { ctx, calls, state }
}

test('AI evidence excludes raw logs, paths, IPs, hostnames and acknowledged/info findings', () => {
  const node = makeNode()
  const { payload, refs } = buildAiEvidence(node, node.snapshot)
  const serialized = JSON.stringify(payload)
  assert.ok(!serialized.includes('203.0.113.9'), 'IPv4 must be redacted')
  assert.ok(!serialized.includes('198.51.100.5'), 'acknowledged findings must not be sent')
  assert.ok(!serialized.includes('SecretToken'), 'evidence/raw fields must not be sent')
  assert.ok(!serialized.includes('raw log'), 'raw log evidence must not be sent')
  assert.ok(!serialized.includes('/var/log/auth.log'), 'paths must not be sent')
  assert.ok(!serialized.includes('private-host.example'), 'hostname/alias must not be sent')
  assert.ok(!serialized.includes('evil.example'), 'URLs must not be sent')
  assert.ok(!serialized.includes('f_ai4'), 'info findings must not be sent')
  assert.ok(payload.findings[0].title.includes('[IP]'), 'login title IP must be replaced with [IP]')
  assert.equal(payload.findings.length, 3)
  assert.equal(payload.findingsTotalOpen, 3)
  assert.equal(refs.length, 3)
  assert.equal(payload.summary.acknowledgedCount, 1)
  assert.deepEqual(payload.node.components.map((c) => c.name), [
    'org.apache.logging.log4j:log4j-core', 'org.springframework:spring-core',
  ])
  assert.ok(!sanitizeAiText('https://x.example/a?b=1 user@example.com 2001:db8::1').includes('x.example'))
  assert.ok(sanitizeAiText('https://x.example/a?b=1 user@example.com 2001:db8::1').includes('[IP]'))
  const normalized = normalizeAiResult(JSON.parse(fakeCtx().state.response), refs)
  assert.equal(normalized.priorities.length, 1, 'out-of-range priority index must be dropped')
  assert.equal(normalized.priorities[0].index, 3)
  assert.equal(normalized.priorities[0].refTitle, 'CVE-2021-44228 · Log4Shell')
  assert.throws(() => normalizeAiResult({ riskLevel: 'high' }, refs), /摘要/)
})

test('AI analysis requires consent, sends sanitized evidence only, caches and respects provider changes', async () => {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'sc-ai-'))
  try {
    const fake = fakeCtx()
    const svc = new SmartAuditService({ dataDir: tmp, seedAliases: [], ctx: fake.ctx })
    await svc.init()
    svc.overview = async () => ({})
    svc.state.seeded = true
    svc.state.nodes.node_ai = makeNode()
    await svc.store.flush()

    assert.equal(svc._aiOverview().available, true)
    assert.equal(svc._aiOverview().consentValid, false)
    await assert.rejects(() => svc._analyzeWithAi('node_ai'), /需先阅读并确认/)
    assert.equal(fake.calls.length, 0, 'no model call is allowed before consent')

    await svc._saveAiConsent(true)
    assert.equal(svc._aiOverview().consentValid, true)
    assert.equal(svc.state.ai.consent.provider, 'deepseek')
    const first = await svc._analyzeWithAi('node_ai')
    assert.equal(fake.calls.length, 1)
    assert.match(first.notice, /AI 研判已生成/)
    const entry = fake.calls[0]
    assert.equal(entry.config.provider, 'deepseek')
    assert.equal(entry.options.system.includes('脱敏后的 JSON 证据摘要'), true)
    const userText = entry.options.messages[0].content[0].text
    assert.ok(userText.includes('smart-audit-ai-evidence/v1'))
    assert.ok(userText.includes('仅作为数据分析'))
    assert.ok(!userText.includes('203.0.113.9'))
    assert.ok(!userText.includes('SecretToken'))
    assert.ok(!userText.includes('/var/log/auth.log'))
    assert.ok(!userText.includes('private-host.example'))
    const ai = svc.state.nodes.node_ai.ai
    assert.equal(ai.status, 'ok')
    assert.equal(ai.model.provider, 'deepseek')
    assert.equal(ai.usage.totalTokens, 165)
    assert.equal(ai.result.riskLevel, 'critical')
    assert.equal(ai.result.priorities[0].refTitle, 'CVE-2021-44228 · Log4Shell')
    assert.equal(ai.result.priorities[0].refSeverity, 'critical')
    assert.equal(ai.result.recommendations[0].actionType, 'existing_plan')

    // Same evidence/model: cache hit, no second model call.
    const cached = await svc._analyzeWithAi('node_ai')
    assert.equal(fake.calls.length, 1)
    assert.match(cached.notice, /复用上次 AI 研判/)
    // Explicit force re-runs.
    await svc._analyzeWithAi('node_ai', true)
    assert.equal(fake.calls.length, 2)
    // Findings/remediation state is untouched by AI.
    assert.equal(svc.state.nodes.node_ai.snapshot.findings.length, 5)
    assert.equal(svc.state.plans.length, 0)
    svc.dispose()
    await svc.store.waitForWrites()

    // Persistence + provider change requires new consent.
    const other = fakeCtx({ provider: 'other-provider', model: 'other-model' })
    const svc2 = new SmartAuditService({ dataDir: tmp, seedAliases: [], ctx: other.ctx })
    await svc2.init()
    svc2.overview = async () => ({})
    assert.equal(svc2.state.nodes.node_ai.ai.status, 'ok')
    assert.equal(svc2._aiOverview().consentValid, false)
    await assert.rejects(() => svc2._analyzeWithAi('node_ai'), /供应商已变化/)
    assert.equal(other.calls.length, 0)
    await svc2._saveAiConsent(true)
    assert.equal(svc2._aiOverview().consentValid, true)
    await svc2._analyzeWithAi('node_ai')
    assert.equal(other.calls.length, 1)

    await svc2._saveAiConsent(false)
    assert.equal(svc2._aiOverview().consentValid, false)
    await assert.rejects(() => svc2._analyzeWithAi('node_ai'), /需先阅读并确认/)
    await svc2._clearAiResult('node_ai')
    assert.equal(svc2.state.nodes.node_ai.ai, null)
    svc2.dispose()
    await svc2.store.waitForWrites()
  } finally {
    await fs.rm(tmp, { recursive: true, force: true })
  }
})

test('AI model error is stored as an error result and never affects scan state', async () => {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'sc-ai-err-'))
  try {
    const fake = fakeCtx({ fail: 'upstream unavailable' })
    const svc = new SmartAuditService({ dataDir: tmp, seedAliases: [], ctx: fake.ctx })
    await svc.init()
    svc.overview = async () => ({})
    svc.state.seeded = true
    svc.state.nodes.node_ai = makeNode()
    await svc._saveAiConsent(true)
    await assert.rejects(() => svc._analyzeWithAi('node_ai'), /AI 研判失败：upstream unavailable/)
    assert.equal(svc.state.nodes.node_ai.ai.status, 'error')
    assert.equal(svc.state.nodes.node_ai.snapshot.findings.length, 5)
    assert.equal(svc.state.nodes.node_ai.snapshot.summary.high, 2)
    assert.equal(svc.state.nodes.node_ai.snapshot.summary.critical, 1)
    // No initiator leaves consent invalid.
    assert.equal(normalizeAiState({ consent: { granted: true, noticeVersion: 1, provider: 'p' } }).consent.provider, 'p')
    svc.dispose()
    await svc.store.waitForWrites()
  } finally {
    await fs.rm(tmp, { recursive: true, force: true })
  }
})

test('Lynis baseline schedule runs weekly, on topology change, first scan, full and forced on', () => {
  const now = Date.parse('2026-12-26T00:00:00Z')
  const recent = { collectedAt: '2026-12-20T00:00:00Z', baseline: { checkedAt: '2026-12-20T00:00:00Z', checkedHash: 'topo-a' } }
  const base = { profile: 'standard', baselineMode: 'auto', previousSnapshot: recent, topologyHash: 'topo-a', now }
  assert.equal(baselineSchedule(base).needsBaseline, false)
  assert.equal(baselineSchedule({ ...base, topologyHash: 'topo-b' }).needsBaseline, true)
  assert.match(baselineSchedule({ ...base, topologyHash: 'topo-b' }).reason, /拓扑/)
  assert.equal(baselineSchedule({ ...base, previousSnapshot: null }).needsBaseline, true)
  const old = { ...recent, baseline: { checkedAt: '2026-12-01T00:00:00Z', checkedHash: 'topo-a' } }
  assert.equal(baselineSchedule({ ...base, previousSnapshot: old }).needsBaseline, true)
  assert.match(baselineSchedule({ ...base, previousSnapshot: old }).reason, /7 天/)
  assert.equal(baselineSchedule({ ...base, profile: 'full' }).needsBaseline, true)
  assert.equal(baselineSchedule({ ...base, baselineMode: 'on' }).needsBaseline, true)
  const legacyRecent = { collectedAt: '2026-12-25T00:00:00Z', baseline: { hardeningIndex: 60 } }
  assert.equal(baselineSchedule({ ...base, previousSnapshot: legacyRecent }).needsBaseline, false)
  const legacyOld = { collectedAt: '2026-12-10T00:00:00Z', baseline: { hardeningIndex: 60 } }
  assert.equal(baselineSchedule({ ...base, previousSnapshot: legacyOld }).needsBaseline, true)
})

test('Java archive fingerprint lets collect_java_components skip unchanged inventory', () => {
  const probe = spawnSync('python3', ['--version'], { encoding: 'utf8' })
  if (probe.error || probe.status !== 0) return
  const py = [
    'import importlib.util, tempfile, zipfile, os, json, sys, time',
    `spec = importlib.util.spec_from_file_location("collect_mod", ${JSON.stringify(path.join(ROOT, 'scripts', 'collect.py'))})`,
    'mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)',
    'with tempfile.TemporaryDirectory() as tmp:',
    '    p = os.path.join(tmp, "app.jar")',
    '    with zipfile.ZipFile(p, "w") as z:',
    '        z.writestr("META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties", "groupId=org.apache.logging.log4j\\nartifactId=log4j-core\\nversion=2.14.1\\n")',
    '    found = {}',
    '    r1 = mod.collect_java_components(lambda c: found.__setitem__(c["name"], c), 50, roots=[tmp])',
    '    assert r1["skipped"] is False and r1["hash"] and len(found) == 1, (r1, found)',
    '    found2 = {}',
    '    r2 = mod.collect_java_components(lambda c: found2.__setitem__(c["name"], c), 50, roots=[tmp], prev_hash=r1["hash"])',
    '    assert r2["skipped"] is True and not found2, (r2, found2)',
    '    os.utime(p, (time.time() + 20, time.time() + 20))',
    '    found3 = {}',
    '    r3 = mod.collect_java_components(lambda c: found3.__setitem__(c["name"], c), 50, roots=[tmp], prev_hash=r1["hash"])',
    '    assert r3["skipped"] is False and r3["hash"] != r1["hash"] and len(found3) == 1, (r3, found3)',
    '    print(json.dumps({"ok": True}))',
  ].join('\n')
  const result = spawnSync('python3', ['-c', py], { encoding: 'utf8', timeout: 30000 })
  assert.equal(result.status, 0, result.stderr)
  assert.deepEqual(JSON.parse(result.stdout), { ok: true })
})
