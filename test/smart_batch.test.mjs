import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { SmartAuditService } from '../lib/index.js'
import { defaultSchedule } from '../lib/schedule.js'
import { summarizeFindings } from '../lib/findings.js'
import {
  AI_NOTICE_VERSION, adviseBatchOrderWithDshModel, normalizeBatchAdvice,
} from '../lib/ai.js'

function fakeCtx(reply) {
  const calls = []
  const llm = {
    stream() { throw new Error('direct stream should not be used when prepareCall exists') },
    async prepareCall(config, signal) {
      const call = { config, signal, options: null }
      calls.push(call)
      return {
        config,
        stream(opts) {
          call.options = opts
          return (async function* () {
            yield { type: 'text-delta', index: 0, text: typeof reply === 'function' ? reply(call) : reply }
            yield { type: 'usage', usage: { inputTokens: 10, outputTokens: 5, totalTokens: 15 } }
            yield { type: 'finish', reason: { kind: 'stop' } }
          })()
        },
      }
    },
  }
  const ctx = {
    get(name) {
      if (name === 'llm') return llm
      if (name === 'agentDefaultModel') {
        return { currentSelection: () => ({ provider: 'p', model: 'm', reasoningEffort: 'medium' }) }
      }
      return undefined
    },
  }
  return { ctx, calls }
}

function makeFindings() {
  const finding = (id, extra) => ({
    id, fingerprint: `fp_${id}`, title: `Risk ${id}`, severity: 'medium',
    category: 'vulnerability', engine: 'osv', nodeEnabled: true, isNew: true,
    remediation: { kind: 'apt', sourcePackage: 'alpha', binaryPackages: ['pkg'] },
    ...extra,
  })
  return [
    finding('f_a', { severity: 'high', kev: { dateAdded: '2026-01-01' }, epss: { score: 0.2 }, remediation: { kind: 'apt', sourcePackage: 'alpha', binaryPackages: ['pkg-a'] } }),
    finding('f_b', { severity: 'critical', remediation: { kind: 'apt', sourcePackage: 'beta', binaryPackages: ['pkg-b'] } }),
    finding('f_manual', { remediation: { kind: 'manual', reason: '仅支持人工升级' } }),
    finding('f_ack', { acknowledged: true, remediation: { kind: 'apt', sourcePackage: 'gamma', binaryPackages: ['pkg-g'] } }),
  ]
}

async function makeService(options = {}) {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'sc-smart-'))
  const svc = new SmartAuditService({ dataDir: tmp, seedAliases: [], ...(options.ctx ? { ctx: options.ctx } : {}) })
  await svc.init()
  svc.overview = async () => ({ nodes: [], plans: [], jobs: [], batches: [], totals: {} })
  svc.state.seeded = true
  const findings = options.findings || makeFindings()
  svc.state.nodes.node_smart = {
    id: 'node_smart', alias: 'node-a', hostname: 'secret-host.example', user: 'root', port: 22,
    enabled: true, source: 'user', enrolledAt: new Date().toISOString(),
    schedule: { ...defaultSchedule(), enabled: false, nextRunAt: null },
    snapshot: { collectedAt: new Date().toISOString(), findings, summary: summarizeFindings(findings) },
    lastScanAt: null, lastPrepare: null,
  }
  let counter = 0
  svc._planRemediation = async (findingId) => {
    const finding = findings.find((f) => f.id === findingId)
    counter += 1
    const planId = `pl_smart_${counter}`
    svc.state.plans.unshift({
      id: planId, kind: finding.remediation.kind, nodeId: 'node_smart', nodeAlias: 'node-a',
      title: `Plan ${findingId}`, status: 'planned', expiresAt: new Date(Date.now() + 3600_000).toISOString(),
      createdAt: new Date(Date.now() + counter).toISOString(), findingId, findingIds: [findingId],
      changes: [{ name: `pkg-${findingId}`, from: '1', to: '2' }],
      impact: { restartHint: findingId === 'f_b' },
    })
    return { planId }
  }
  const cleanup = async () => {
    svc.dispose()
    await svc.store.waitForWrites()
    await fs.rm(tmp, { recursive: true, force: true })
  }
  return { svc, cleanup }
}

test('normalizeBatchAdvice keeps a complete permutation and caps notes', () => {
  const advice = normalizeBatchAdvice({
    summary: '先处理被在野利用的风险，再做需要重启的升级。',
    order: [2, 2, 99, 1],
    notes: ['a', 'b', 'c', 'd', 'e'],
  }, 3)
  assert.equal(advice.summary, '先处理被在野利用的风险，再做需要重启的升级。')
  assert.deepEqual(advice.order, [2, 1, 3])
  assert.equal(advice.notes.length, 3)
  assert.throws(() => normalizeBatchAdvice({ order: [1] }, 1), /摘要/)
  assert.throws(() => normalizeBatchAdvice(null, 1), /格式/)
})

test('adviseBatchOrderWithDshModel returns the AI order and sends only sanitized candidates', async () => {
  const candidates = [
    { index: 1, node: '节点1', kind: 'apt', source: 'alpha', planPackages: 2, vulns: 5, severity: 'high', kev: true, epss: 0.2, rebootHint: false },
    { index: 2, node: '节点1', kind: 'apt', source: 'beta', planPackages: 1, vulns: 1, severity: 'critical', kev: false, epss: 0, rebootHint: true },
  ]
  const fake = fakeCtx(JSON.stringify({ summary: '先处理 alpha，再安排需要重启的 beta。', order: [1, 2], notes: ['alpha 需复扫'] }))
  const out = await adviseBatchOrderWithDshModel({ ctx: fake.ctx, candidates })
  assert.deepEqual(out.advice.order, [1, 2])
  assert.equal(out.advice.summary, '先处理 alpha，再安排需要重启的 beta。')
  assert.equal(out.advice.notes[0], 'alpha 需复扫')
  assert.equal(fake.calls.length, 1)
  const prompt = fake.calls[0].options.messages[0].content[0].text
  assert.ok(prompt.includes('"source":"alpha"'))
  assert.ok(!prompt.includes('node-a'))
})

test('smart batch groups mixed selections, skips unfixable items and falls back to deterministic order without AI', async () => {
  const { svc, cleanup } = await makeService()
  try {
    const res = await svc._smartBatch(['f_a', 'f_b', 'f_manual', 'f_ack'])
    assert.equal(svc.state.batches.length, 1)
    const batch = svc.state.batches[0]
    assert.equal(batch.source, 'smart')
    assert.equal(batch.status, 'planned')
    assert.equal(batch.ai.used, false)
    assert.ok(batch.ai.reason.includes('默认模型'))
    assert.equal(batch.items.length, 2)
    // deterministic risk order: KEV first (alpha), then critical (beta)
    assert.deepEqual(batch.items.map((item) => item.findingId), ['f_a', 'f_b'])
    assert.equal(res.skipped.length, 2)
    assert.ok(res.skipped.some((s) => s.findingId === 'f_manual' && s.reason.includes('人工')))
    assert.ok(res.skipped.some((s) => s.findingId === 'f_ack' && s.reason.includes('已知晓')))
    assert.ok(res.notice.includes('跳过 2 项'))
    assert.ok(res.notice.includes('2 个方案'))
  } finally {
    await cleanup()
  }
})

test('smart batch uses AI ordering when consent is valid, never sends node aliases and falls back if AI fails', async () => {
  const fake = fakeCtx(JSON.stringify({
    summary: '先升 beta，再升 alpha。',
    order: [2, 1],
    notes: ['beta 可能需要重启服务'],
  }))
  const { svc, cleanup } = await makeService({ ctx: fake.ctx })
  try {
    svc.state.ai = {
      version: 1,
      consent: {
        granted: true, grantedAt: new Date().toISOString(), revokedAt: null,
        noticeVersion: AI_NOTICE_VERSION, provider: 'p', model: 'm',
      },
    }
    const res = await svc._smartBatch(['f_a', 'f_b', 'f_manual'])
    const batch = svc.state.batches[0]
    assert.equal(batch.ai.used, true)
    assert.equal(batch.ai.summary, '先升 beta，再升 alpha。')
    assert.deepEqual(batch.ai.notes, ['beta 可能需要重启服务'])
    assert.equal(batch.ai.model.provider, 'p')
    // deterministic input order is [f_a, f_b]; AI returns [2, 1]
    assert.deepEqual(batch.items.map((item) => item.findingId), ['f_b', 'f_a'])
    assert.ok(res.notice.includes('AI 辅助'))
    assert.equal(fake.calls.length, 1)
    const prompt = fake.calls[0].options.messages[0].content[0].text
    assert.ok(prompt.includes('"index":2'))
    assert.ok(prompt.includes('"source":"alpha"'))
    assert.ok(!prompt.includes('node-a'))
    assert.ok(!prompt.includes('secret-host'))
    assert.ok(!prompt.includes('Risk f_manual'))
  } finally {
    await cleanup()
  }

  // AI failure falls back to deterministic order but still creates the batch.
  const badFake = fakeCtx('抱歉，这不是 JSON')
  const second = await makeService({ ctx: badFake.ctx })
  try {
    second.svc.state.ai = {
      version: 1,
      consent: {
        granted: true, grantedAt: new Date().toISOString(), revokedAt: null,
        noticeVersion: AI_NOTICE_VERSION, provider: 'p', model: 'm',
      },
    }
    const res = await second.svc._smartBatch(['f_a', 'f_b'])
    const batch = second.svc.state.batches[0]
    assert.equal(batch.ai.used, false)
    assert.ok(batch.ai.reason.includes('AI 排序失败'))
    assert.deepEqual(batch.items.map((item) => item.findingId), ['f_a', 'f_b'])
    assert.equal(badFake.calls.length, 2, 'malformed AI advice is retried once')
    assert.ok(res.notice.includes('2 个方案'))
  } finally {
    await second.cleanup()
  }
})
