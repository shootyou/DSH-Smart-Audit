import test from 'node:test'
import assert from 'node:assert/strict'
import { parseAiJson, analyzeWithDshModel, AI_MAX_TOKENS } from '../lib/ai.js'

const refs = [{ id: 'f1', title: 'T1', severity: 'high', cve: 'CVE-1' }]
const payload = { node: { os: 'linux' }, findings: [{ index: 1, title: 'T1' }] }
const valid = JSON.stringify({
  summary: '总体研判。',
  riskLevel: 'high',
  priorities: [{ index: 1, why: '原因', confidence: 'high' }],
  recommendations: [{ title: '建议', detail: '细节', actionType: 'manual_guidance', priority: 'P1' }],
  caveats: ['注意'],
})

function fakeCtx(responses) {
  const calls = []
  const queue = [...responses]
  const llm = {
    stream() { throw new Error('direct stream should not be used when prepareCall exists') },
    async prepareCall(config, signal) {
      const call = { config, signal, options: null }
      calls.push(call)
      return {
        config,
        stream(opts) {
          call.options = opts
          const item = queue.length > 1 ? queue.shift() : queue[0]
          return (async function* () {
            yield { type: 'text-delta', index: 0, text: item.text }
            yield { type: 'usage', usage: { inputTokens: 10, outputTokens: 5, totalTokens: 15 } }
            yield { type: 'finish', reason: { kind: item.finish || 'stop' } }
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

test('parseAiJson tolerates prose, fences, raw newlines and trailing commas', () => {
  const text = [
    '说明文字：下面才是 JSON。',
    '```json',
    '{"summary":"第一行',
    '第二行","riskLevel":"high","priorities":[{"index":1,"why":"原因",},],"caveats":["a",',
    '"b",],}',
    '```',
    '结束',
  ].join('\n')
  const parsed = parseAiJson(text)
  assert.equal(parsed.summary, '第一行\n第二行')
  assert.equal(parsed.riskLevel, 'high')
  assert.equal(parsed.priorities.length, 1)
  assert.deepEqual(parsed.caveats, ['a', 'b'])
})

test('parseAiJson salvages JSON cut off by the output limit (mid-string and mid-key)', () => {
  const cutMidDetail = valid.slice(0, valid.indexOf('细节') + 1)
  const parsed = parseAiJson(cutMidDetail)
  assert.equal(parsed.summary, '总体研判。')
  assert.equal(parsed.priorities.length, 1)
  assert.equal(parsed.recommendations.length, 1)
  assert.equal(parsed.recommendations[0].title, '建议')
  assert.equal(parsed.recommendations[0].detail, '细')

  const cutMidKey = valid.slice(0, valid.indexOf('"caveats"') + 4)
  const parsed2 = parseAiJson(cutMidKey)
  assert.equal(parsed2.summary, '总体研判。')
  assert.equal(parsed2.recommendations.length, 1)
  assert.equal(parsed2.caveats, undefined)
})

test('parseAiJson rejects replies that contain no salvageable JSON object', () => {
  assert.throws(() => parseAiJson('完全不是 JSON'), /不是有效 JSON/)
  assert.throws(() => parseAiJson('{"summary":'), /不是有效 JSON/)
})

test('AI calls get an ample token budget and retry once after malformed output', async () => {
  assert.ok(AI_MAX_TOKENS >= 4096, 'reasoning plus JSON must fit in the token budget')
  const fake = fakeCtx([{ text: '抱歉，我会给出建议' }, { text: valid }])
  const out = await analyzeWithDshModel({ ctx: fake.ctx, payload, refs })
  assert.equal(fake.calls.length, 2, 'one retry on malformed JSON')
  assert.equal(fake.calls[0].config.maxTokens, AI_MAX_TOKENS)
  assert.equal(fake.calls[0].config.reasoningEffort, 'medium')
  assert.equal(fake.calls[0].options.maxTokens, AI_MAX_TOKENS)
  assert.ok(fake.calls[1].options.messages[0].content[0].text.includes('JSON'))
  assert.equal(out.result.summary, '总体研判。')
  assert.equal(out.usage.totalTokens, 15)
})

test('a truncated reply that can be repaired is returned without another model call', async () => {
  const cutMidDetail = valid.slice(0, valid.indexOf('细节') + 1)
  const fake = fakeCtx([{ text: cutMidDetail, finish: 'max-tokens' }])
  const out = await analyzeWithDshModel({ ctx: fake.ctx, payload, refs })
  assert.equal(fake.calls.length, 1)
  assert.equal(out.result.summary, '总体研判。')
  assert.equal(out.result.recommendations.length, 1)
  assert.equal(out.result.recommendations[0].detail, '细')
})

test('unusable truncated replies are retried once and then reported as truncation', async () => {
  const fake = fakeCtx([{ text: '{"summary":', finish: 'max-tokens' }])
  await assert.rejects(
    analyzeWithDshModel({ ctx: fake.ctx, payload, refs }),
    /模型输出被截断/,
  )
  assert.equal(fake.calls.length, 2)
})
