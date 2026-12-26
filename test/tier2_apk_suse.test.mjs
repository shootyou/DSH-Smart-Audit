import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

import { compareApkVersions, scanAlpineDistro, scanSuseUpdates, alpineEcosystemFor, buildUpdateOnlyFindings } from '../lib/vuln.js'
import { parseApkSimulation, analyzeUpgradeSimulation, commandPreviewForManager } from '../lib/remediation.js'

const HERE = path.dirname(fileURLToPath(import.meta.url))

test('apk version comparison handles revisions, numeric and suffix order', () => {
  const gt = (a, b) => assert.ok(compareApkVersions(a, b) > 0, `${a} > ${b}`)
  const lt = (a, b) => assert.ok(compareApkVersions(a, b) < 0, `${a} < ${b}`)
  const eq = (a, b) => assert.equal(compareApkVersions(a, b), 0, `${a} == ${b}`)
  gt('3.3.2-r1', '3.3.2-r0')
  gt('3.3.10-r0', '3.3.2-r0')
  lt('1.2.3-r0', '1.2.10-r0')
  lt('1.0_rc1-r0', '1.0-r0')
  lt('1.0_beta1-r0', '1.0_rc1-r0')
  lt('1.0_alpha1-r0', '1.0_beta1-r0')
  gt('1.0_p1-r0', '1.0-r0')
  gt('1.0_p1-r0', '1.0_rc3-r0')
  eq('1.0-r0', '1.0')
  assert.equal(alpineEcosystemFor({ id: 'alpine', versionId: '3.22.0' }), 'Alpine:v3.22')
  assert.equal(alpineEcosystemFor({ id: 'ubuntu', versionId: '24.04' }), null)
})

test('apk simulation parser feeds the same safety rules as apt/dnf', () => {
  const sim = parseApkSimulation([
    '(1/3) Upgrading openssl (3.3.2-r0 -> 3.3.2-r1)',
    '(2/3) Upgrading libssl3 (3.3.2-r0 -> 3.3.2-r1)',
    '(3/3) Installing libnew (1.0-r0)',
  ].join('\n'))
  assert.deepEqual(sim.installs[0], { name: 'openssl', from: '3.3.2-r0', to: '3.3.2-r1', arch: '', action: 'upgrade' })
  assert.equal(sim.installs[2].from, null)
  const analysis = analyzeUpgradeSimulation(sim, ['openssl'])
  assert.equal(analysis.supported, false)
  assert.ok(analysis.reasons.some((r) => r.includes('新增安装')))
  assert.equal(analysis.changes.length, 2)
  assert.deepEqual(analysis.dependencies, [{ name: 'libssl3', from: '3.3.2-r0', to: '3.3.2-r1' }])

  const okSim = parseApkSimulation([
    '(1/2) Upgrading openssl (3.3.2-r0 -> 3.3.2-r1)',
    '(2/2) Upgrading libssl3 (3.3.2-r0 -> 3.3.2-r1)',
  ].join('\n'))
  const ok = analyzeUpgradeSimulation(okSim, ['openssl'])
  assert.equal(ok.supported, true)
  assert.equal(ok.changes.length, 2)

  const removed = parseApkSimulation([
    '(1/2) Upgrading openssl (3.3.2-r0 -> 3.3.2-r1)',
    '(2/2) Purging oldpkg (1.0-r0)',
  ].join('\n'))
  assert.deepEqual(removed.removals, ['oldpkg'])
  assert.equal(analyzeUpgradeSimulation(removed, ['openssl']).supported, false)

  const downgraded = parseApkSimulation('(1/1) Downgrading openssl (3.3.2-r1 -> 3.3.2-r0)\n')
  assert.ok(downgraded.errors.some((e) => e.includes('降级')))

  const errored = parseApkSimulation('ERROR: unable to select packages:\n  openssl (no such package)\n')
  assert.equal(errored.errors.length, 1)

  assert.match(commandPreviewForManager('apk', [{ name: 'openssl', to: '3.3.2-r1' }]), /^apk upgrade --no-progress openssl$/)
})

test('scanAlpineDistro queries OSV Alpine and builds apk remediation findings', async () => {
  const originalFetch = globalThis.fetch
  const calls = []
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), body: JSON.parse(init.body) })
    return {
      ok: true, status: 200,
      json: async () => ({
        vulns: [{
          id: 'ALPINE-CVE-2026-0001', aliases: ['CVE-2026-0001'], summary: 'test openssl issue',
          severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
          affected: [{ package: { name: 'alpine-test-openssl', ecosystem: 'Alpine:v3.22' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '3.3.2-r1' }] }] }],
          references: [{ type: 'ADVISORY', url: 'https://security.alpinelinux.org/ALPINE-CVE-2026-0001' }],
        }],
      }),
    }
  }
  try {
    const pkgs = [{ name: 'alpine-test-openssl', version: '3.3.2-r0', source: 'alpine-test-openssl', sourceVersion: '3.3.2-r0' }]
    const res = await scanAlpineDistro({ id: 'alpine', versionId: '3.22.0', prettyName: 'Alpine Linux v3.22' }, pkgs, {
      upgradable: [{ name: 'alpine-test-openssl', candidateVersion: '3.3.2-r1' }],
    })
    assert.equal(res.ok, true)
    assert.equal(res.engine, 'alpine')
    assert.equal(res.ecosystem, 'Alpine:v3.22')
    assert.equal(res.findings.length, 1)
    const f = res.findings[0]
    assert.equal(f.engine, 'alpine')
    assert.equal(f.cve, 'CVE-2026-0001')
    assert.equal(f.fixedVersion, '3.3.2-r1')
    assert.equal(f.severity, 'critical')
    assert.deepEqual(f.remediation, { kind: 'package', manager: 'apk', sourcePackage: 'alpine-test-openssl', binaryPackages: ['alpine-test-openssl'], fixedVersion: '3.3.2-r1' })
    assert.equal(calls[0].body.package.ecosystem, 'Alpine:v3.22')
    assert.equal(calls[0].body.version, '3.3.2-r0')
  } finally {
    globalThis.fetch = originalFetch
  }
})

test('Tier 2 update-only coverage: SUSE is read-only manual guidance; generic fallback is honest', async () => {
  const pkgs = [
    { name: 'openssl-3', version: '3.1.4-150600.1.2', source: 'openssl-3', sourceVersion: '3.1.4-150600.1.2' },
    { name: 'libopenssl3', version: '3.1.4-150600.1.2', source: 'openssl-3', sourceVersion: '3.1.4-150600.1.2' },
  ]
  const res = await scanSuseUpdates({ id: 'opensuse-leap', versionId: '15.6', prettyName: 'openSUSE Leap 15.6' }, pkgs, {
    upgradable: [
      { name: 'openssl-3', candidateVersion: '3.1.4-150600.1.5' },
      { name: 'libopenssl3', candidateVersion: '3.1.4-150600.1.5' },
    ],
  })
  assert.equal(res.ok, true)
  assert.equal(res.updateOnly, true)
  assert.equal(res.findings.length, 1)
  const f = res.findings[0]
  assert.equal(f.engine, 'suse')
  assert.equal(f.severity, 'unknown')
  assert.equal(f.remediation.kind, 'manual')
  assert.match(f.remediation.reason, /只读巡检与可用更新提示/)
  assert.deepEqual(f.remediation.binaryPackages, undefined)
  assert.match(f.detail, /SUSE\/openSUSE 在 0.4.0 为 Tier 2 只读覆盖/)
  assert.match(f.fingerprint, /^suse-update\|opensuse-leap\|openssl-3\|/)

  const generic = buildUpdateOnlyFindings({ id: 'alpine', versionId: '3.22.0' }, pkgs, {
    engine: 'alpine', manager: 'apk', perPackage: true,
    upgradable: [{ name: 'openssl-3', candidateVersion: '3.1.4-150600.1.5' }], compareVersions: compareApkVersions,
  })
  assert.equal(generic.length, 1)
  assert.equal(generic[0].remediation.kind, 'package')
  assert.equal(generic[0].remediation.manager, 'apk')
})

test('collect.py apk helpers parse inventory-style versions and upgradable output', () => {
  const script = [
    'import importlib.util, json',
    `spec = importlib.util.spec_from_file_location("collect", ${JSON.stringify(path.join(HERE, '..', 'scripts', 'collect.py'))})`,
    'mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)',
    'samples = ["openssl-3.3.2-r0", "musl-1.2.5-r1", "py3-cryptography-42.0.5-r0", "bad-token"]',
    'parsed = [mod.parse_apk_pkg(x) for x in samples]',
    'out = "\\n".join(["Installed:  Available:", "openssl-3.3.2-r0 < 3.3.2-r1", "musl-1.2.5-r0          1.2.5-r1", "bad-line"])',
    'print(json.dumps({"parsed": parsed, "up": mod.parse_apk_version(out)}, ensure_ascii=False))',
  ].join('\n')
  const raw = execFileSync('python3', ['-c', script], { encoding: 'utf8' })
  const out = JSON.parse(raw)
  assert.deepEqual(out.parsed.slice(0, 3), [
    ['openssl', '3.3.2-r0'], ['musl', '1.2.5-r1'], ['py3-cryptography', '42.0.5-r0'],
  ])
  assert.equal(out.parsed[3][0], null)
  assert.deepEqual(out.up.map((x) => [x.name, x.candidateVersion]), [['musl', '1.2.5-r1'], ['openssl', '3.3.2-r1']])
})
