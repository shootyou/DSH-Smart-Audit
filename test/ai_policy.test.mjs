import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'

import {
  buildPolicySuggestionEvidence, buildPolicySuggestionPrompt, normalizePolicyDraft,
} from '../lib/ai.js'
import { resolveCoveragePolicy } from '../lib/policy-engine.js'
import { detectPlatform, platformSummary } from '../lib/platform.js'
import { resolveModules } from '../lib/modules.js'
import { SmartAuditService } from '../lib/index.js'
import { normalizeModules } from '../lib/modules.js'
import { defaultSchedule } from '../lib/schedule.js'

function fakeCtx(response) {
  const state = { response, fail: null }
  const calls = []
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
      if (name === 'agentDefaultModel') return { currentSelection: () => ({ provider: 'deepseek', model: 'deepseek-chat' }) }
      return undefined
    },
  }
  return { ctx, calls, state }
}

const facts = {
  os: { id: 'ubuntu', versionId: '24.04', prettyName: 'Ubuntu 24.04 LTS' },
  hostname: 'server-secret-host',
  components: [
    { name: 'symfony/http-foundation', version: '7.1.0', ecosystem: 'Packagist', kind: 'php-package', path: '/opt/secret-app/vendor/symfony/http-foundation', source: 'composer.lock' },
    { name: 'mystery-tool', version: '0.1.0', ecosystem: null, kind: 'application', path: '/usr/local/bin/mystery', source: 'installed binary' },
  ],
  ports: [
    { protocol: 'tcp', address: '10.20.30.40', port: 9001, process: 'mysteryd' },
    { protocol: 'tcp', address: '0.0.0.0', port: 6379, process: 'redis-server' },
  ],
  accounts: { authorizedKeys: 3 },
  sshd: { effective: { permitemptypasswords: 'yes' } },
  runtimes: [],
}
facts.coverage = resolveCoveragePolicy({ ...facts, components: [{ ...facts.components[0], source: 'composer.lock' }] })
facts.coverage.detectedServices = resolveCoveragePolicy(facts).detectedServices
facts.coverage.gaps = [...resolveCoveragePolicy(facts).gaps, 'internal note /opt/secret-app/vendor']

test('policy suggestion evidence is allowlisted and redacts paths, hosts, addresses and secrets', () => {
  const payload = buildPolicySuggestionEvidence({ facts, policyCoverage: facts.coverage, platform: platformSummary(detectPlatform(facts.os)) })
  const serialized = JSON.stringify(payload)
  for (const leaked of ['server-secret-host', '10.20.30.40', '/opt/secret-app', '/usr/local/bin/mystery', 'authorizedKeys', 'permitemptypasswords']) {
    assert.equal(serialized.includes(leaked), false, `leaked ${leaked}`)
  }
  assert.ok(serialized.includes('symfony/http-foundation'))
  assert.ok(serialized.includes('redis'))
  assert.ok(payload.allowedPolicyIds.includes('comp.php'))
  assert.ok(payload.allowedPolicyIds.includes('base.firewall'))
  assert.ok(!payload.allowedPolicyIds.includes('detect.web-attack'), 'attack detection policies are not toggle targets for drafts')
  assert.ok(payload.builtinPolicies.some((p) => p.id === 'comp.go' && p.level === 'required'))
  assert.equal(payload.schema, 'smart-audit-ai-policy/v1')
  assert.equal(payload.node.os.prettyName, undefined, 'pretty name is not needed')
  const { system, user } = buildPolicySuggestionPrompt(payload)
  assert.match(system, /只能引用 allowedPolicyIds/)
  assert.match(system, /不可信/)
  assert.ok(user.includes('smart-audit-ai-policy/v1'))
})

test('normalizePolicyDraft only accepts existing policy IDs and boolean toggles, capped and deduplicated', () => {
  const allowed = ['comp.php', 'comp.go', 'base.firewall']
  const draft = normalizePolicyDraft({
    summary: ' 可以关闭 PHP 覆盖并启用防火墙建议。 ',
    classifications: [
      { component: 'mystery-tool', version: '0.1.0', suggestedEcosystem: 'Go', product: 'Go 二进制', confidence: 'medium', reason: '端口与版本线索' },
      { component: '' },
      { component: 'x'.repeat(300), confidence: 'certain', reason: 'r'.repeat(500) },
    ],
    policyChanges: [
      { policyId: 'comp.php', enabled: false, reason: '未使用 PHP' },
      { policyId: 'comp.php', enabled: true, reason: 'duplicate' },
      { policyId: 'made.up', enabled: true },
      { policyId: 'comp.go', enabled: 'yes' },
      { policyId: 'base.firewall', enabled: true, reason: '建议启用' },
      { policyId: 'base.firewall', enabled: false },
    ],
    notes: ['note1', { text: 'note2' }, '', 'n'.repeat(500)],
  }, allowed)
  assert.equal(draft.summary, '可以关闭 PHP 覆盖并启用防火墙建议。')
  assert.equal(draft.classifications.length, 2)
  assert.equal(draft.classifications[0].confidence, 'medium')
  assert.equal(draft.classifications[1].confidence, 'low')
  assert.ok(draft.classifications[1].component.length <= 160)
  assert.deepEqual(draft.policyChanges, [
    { policyId: 'comp.php', enabled: false, reason: '未使用 PHP' },
    { policyId: 'base.firewall', enabled: true, reason: '建议启用' },
  ])
  assert.equal(draft.notes.length, 3)
  assert.deepEqual(draft.notes.slice(0, 2), ['note1', 'note2'])
  assert.ok(draft.notes[2].startsWith('nnnn') && draft.notes[2].length <= 200)
  assert.throws(() => normalizePolicyDraft(null, allowed), /格式不符合要求/)
  assert.throws(() => normalizePolicyDraft({ policyChanges: [] }, allowed), /摘要/)
  for (let i = 0; i < 20; i += 1) {
    const capped = normalizePolicyDraft({ summary: 's', classifications: Array.from({ length: 20 }, (_, j) => ({ component: `c${j}` })), policyChanges: allowed.map((id) => ({ policyId: id, enabled: true })), notes: Array.from({ length: 10 }, (_, j) => `n${j}`) }, allowed)
    assert.ok(capped.classifications.length <= 8)
    assert.ok(capped.policyChanges.length <= 6)
    assert.ok(capped.notes.length <= 4)
  }
})

test('policy draft flow: consent required, draft is advisory until explicit apply, apply records override and schedules rescan', async () => {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'sc-ai-policy-'))
  try {
    const response = JSON.stringify({
      summary: '已识别 PHP 组件，另有一个未归类进程可参考归类建议。',
      classifications: [{ component: 'mystery-tool', version: '0.1.0', suggestedEcosystem: 'Go', product: 'Go 编译的守护进程', confidence: 'low', reason: '目录与端口线索' }],
      policyChanges: [{ policyId: 'comp.php', enabled: false, reason: '当前站点不使用 PHP' }, { policyId: 'base.firewall', enabled: true, reason: '建议保留防火墙检查' }],
      notes: ['归类仅为建议，不改变组件清单'],
    })
    const fake = fakeCtx(response)
    const svc = new SmartAuditService({ dataDir: tmp, seedAliases: [], ctx: fake.ctx })
    await svc.init()
    svc.overview = async () => ({})
    svc._drain = () => {}
    svc.state.seeded = true
    svc.state.nodes.node_ai = {
      id: 'node_ai', alias: 'node-b', hostname: 'jp.example', user: 'root', port: 22, enabled: true, source: 'user',
      enrolledAt: new Date().toISOString(), schedule: { ...defaultSchedule(), nextRunAt: null }, modules: normalizeModules(null),
      policyOverrides: {}, ai: null, aiPolicyDraft: null,
      snapshot: {
        collectedAt: new Date().toISOString(), facts, findings: [], summary: {},
        policyCoverage: facts.coverage, platform: platformSummary(detectPlatform(facts.os)),
      },
    }
    await svc.store.flush()

    await assert.rejects(() => svc._suggestPolicyDraft('node_ai'), /需先阅读并确认/)
    assert.equal(fake.calls.length, 0)

    await svc._saveAiConsent(true)
    const res = await svc._suggestPolicyDraft('node_ai')
    assert.equal(fake.calls.length, 1)
    assert.equal(res.draft.status, 'pending')
    assert.equal(res.draft.policyChanges.length, 2)
    assert.equal(svc.state.nodes.node_ai.aiPolicyDraft.status, 'pending')
    assert.deepEqual(svc.state.nodes.node_ai.policyOverrides, {}, 'draft must not alter overrides before explicit apply')
    assert.equal(svc.state.jobs.length, 0)
    const promptText = fake.calls[0].options.messages[0].content[0].text
    assert.equal(promptText.includes('server-secret-host'), false)
    assert.equal(promptText.includes('/opt/secret-app'), false)
    assert.equal(promptText.includes('10.20.30.40'), false)
    assert.ok(promptText.includes('"allowedPolicyIds"'))
    assert.equal(fake.calls[0].options.purpose, 'smart-audit-ai-policy-draft')

    // Wrong draft id is rejected; nothing changes.
    await assert.rejects(() => svc._applyPolicyDraft('node_ai', 'pd_wrong'), /草稿已更新/)
    assert.deepEqual(svc.state.nodes.node_ai.policyOverrides, {})

    const applied = await svc._applyPolicyDraft('node_ai', res.draft.id)
    assert.deepEqual(svc.state.nodes.node_ai.policyOverrides, { 'comp.php': false, 'base.firewall': true })
    assert.equal(svc.state.nodes.node_ai.aiPolicyDraft.status, 'applied')
    assert.ok(svc.state.nodes.node_ai.aiPolicyDraft.appliedAt)
    assert.match(applied.notice, /已应用 2 项策略变更/)
    assert.equal(svc.state.jobs.length, 1)
    assert.equal(svc.state.jobs[0].nodeId, 'node_ai')
    assert.equal(svc.state.jobs[0].status, 'queued')

    // Applied overrides feed module resolution: Packagist is no longer queried.
    const resolved = resolveModules(svc.state.nodes.node_ai.modules, facts, 'standard', { nodePolicyOverrides: svc.state.nodes.node_ai.policyOverrides })
    assert.equal(resolved.adaptive.ecosystems.includes('Packagist'), false)
    assert.equal(resolved.adaptive.coverage.policies.find((p) => p.id === 'comp.php').enabled, false)

    // A fresh draft can be dismissed without changing overrides.
    fake.state.response = JSON.stringify({ summary: '没有额外建议。', classifications: [], policyChanges: [{ policyId: 'comp.go', enabled: false, reason: '测试' }], notes: [] })
    const second = await svc._suggestPolicyDraft('node_ai')
    assert.equal(second.draft.status, 'pending')
    await svc._dismissPolicyDraft('node_ai')
    assert.equal(svc.state.nodes.node_ai.aiPolicyDraft, null)
    assert.equal(svc.state.nodes.node_ai.policyOverrides['comp.go'], undefined)

    // Model failures never leave a draft behind.
    fake.state.fail = '测试模型不可用'
    await assert.rejects(() => svc._suggestPolicyDraft('node_ai'), /AI 扩展建议生成失败/)
    assert.equal(svc.state.nodes.node_ai.aiPolicyDraft, null)
  } finally {
    await fs.rm(tmp, { recursive: true, force: true })
  }
})
