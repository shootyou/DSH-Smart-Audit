import test from 'node:test'
import assert from 'node:assert/strict'
import { evaluateOsLifecycle, resetLifecycleCache, osLifecycleProductId } from '../lib/lifecycle.js'

function futureDate(days) {
  const d = new Date(Date.now() + days * 86_400_000)
  return d.toISOString().slice(0, 10)
}

test('OS lifecycle product mapping covers the supported distribution families', () => {
  assert.equal(osLifecycleProductId({ id: 'ubuntu' }), 'ubuntu')
  assert.equal(osLifecycleProductId({ id: 'rocky' }), 'rocky-linux')
  assert.equal(osLifecycleProductId({ id: 'almalinux' }), 'almalinux')
  assert.equal(osLifecycleProductId({ id: 'opensuse-leap' }), 'opensuse-leap')
  assert.equal(osLifecycleProductId({ id: 'alpine' }), 'alpine')
  assert.equal(osLifecycleProductId({ id: 'openeuler' }), null)
})

test('evaluateOsLifecycle reports EOL and near-EOL releases and never breaks on network errors', async () => {
  resetLifecycleCache()
  const originalFetch = globalThis.fetch
  const cycles = [
    { cycle: '24.04', eol: futureDate(700), latest: '24.04.4' },
    { cycle: '20.04', eol: '2025-05-31', latest: '20.04.6' },
  ]
  globalThis.fetch = async (url) => {
    if (String(url).includes('/ubuntu.json')) return { ok: true, status: 200, json: async () => cycles }
    if (String(url).includes('/debian.json')) {
      return { ok: true, status: 200, json: async () => [{ cycle: '13', eol: futureDate(30), latest: '13.1' }] }
    }
    return { ok: false, status: 500, json: async () => ({}) }
  }
  try {
    const supported = await evaluateOsLifecycle({ id: 'ubuntu', versionId: '24.04', prettyName: 'Ubuntu 24.04 LTS' })
    assert.equal(supported.info.productId, 'ubuntu')
    assert.equal(supported.info.cycle, '24.04')
    assert.deepEqual(supported.findings, [])

    const eol = await evaluateOsLifecycle({ id: 'ubuntu', versionId: '20.04', prettyName: 'Ubuntu 20.04 LTS' })
    assert.equal(eol.findings.length, 1)
    assert.equal(eol.findings[0].engine, 'lifecycle')
    assert.equal(eol.findings[0].severity, 'high')
    assert.equal(eol.findings[0].remediation.kind, 'manual')
    assert.ok(eol.findings[0].title.includes('已停止维护'))
    assert.ok(eol.findings[0].fingerprint.includes('|eol'))

    resetLifecycleCache()
    const soon = await evaluateOsLifecycle({ id: 'debian', versionId: '13', prettyName: 'Debian 13' })
    assert.equal(soon.findings.length, 1)
    assert.equal(soon.findings[0].severity, 'medium')
    assert.ok(soon.findings[0].fingerprint.includes('|eol-soon'))
    assert.ok(soon.findings[0].title.includes('即将停止维护'))

    resetLifecycleCache()
    const failed = await evaluateOsLifecycle({ id: 'rocky', versionId: '9.4', prettyName: 'Rocky Linux 9' })
    assert.deepEqual(failed.findings, [])
    assert.ok(failed.info.errors.length > 0)
  } finally {
    globalThis.fetch = originalFetch
    resetLifecycleCache()
  }
})
