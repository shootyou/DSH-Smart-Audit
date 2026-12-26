import test from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import {
  parseDnfTransaction, dnfSpecForChange, analyzeUpgradeSimulation, upgradeImpact, RESTART_CHECK_SCRIPT, prepareNodeDependencies,
} from '../lib/remediation.js'
import {
  compareRpmVersions, pickFixedVersion, rpmEcosystemsFor, isRpmSecurityAdvisory, rpmAdvisoryApplicability, scanRpmDistro,
} from '../lib/vuln.js'

const HERE = path.dirname(fileURLToPath(import.meta.url))

test('rpmvercmp handles epoch, release, tilde, caret and alphanumeric segments', () => {
  const gt = (a, b) => assert.ok(compareRpmVersions(a, b) > 0, `${a} > ${b}`)
  const lt = (a, b) => assert.ok(compareRpmVersions(a, b) < 0, `${a} < ${b}`)
  const eq = (a, b) => assert.equal(compareRpmVersions(a, b), 0, `${a} == ${b}`)
  eq('1.0-1.el9', '0:1.0-1.el9')
  gt('2:1.0-1.el9', '1:1.0-1.el9')
  gt('1:3.0.7-28.el9', '3.0.7-28.el9')
  gt('3.0.7-28.el9_4', '3.0.7-28.el9')
  gt('3.0.7-28.el9.1', '3.0.7-28.el9')
  gt('1.0-2.el9', '1.0-1.el9')
  lt('1.0~rc1-1.el9', '1.0-1.el9')
  gt('1.0^git1-1.el9', '1.0-1.el9')
  lt('1.0^git1-1.el9', '1.0.1-1.el9')
  gt('2.0a-1.el9', '2.0-1.el9')
  lt('1.2.3-1.el9', '1.10-1.el9')
  lt('1.0-28.el9', '1.0-29.el9_4')
  gt('1.0-10.el9', '1.0-9.el9')
  gt('1.0-3.el9_4', '1.0-3.el9_2')
  eq('1.0-0.1.el9', '1.0-00.1.el9')
})

test('dnf4 transaction parser maps upgrade rows to installed versions and preserves arch', () => {
  const installed = new Map([
    ['openssl', { evr: '3.0.7-28.el9', arch: 'x86_64' }],
    ['openssl-libs', { evr: '3.0.7-28.el9', arch: 'x86_64' }],
  ])
  const text = [
    'Package          Architecture    Version                   Repository    Size',
    '================ ============== ========================= ============= ========',
    'Upgrading:',
    ' openssl          x86_64         1:3.0.7-28.el9_4          baseos        1.2 M',
    ' openssl-libs     x86_64         1:3.0.7-28.el9_4          baseos        2.1 M',
    '',
    'Transaction Summary',
    '================================================================================',
    'Upgrade  2 Packages',
    '',
    'Total download size: 3.3 M',
    'Operation aborted.',
  ].join('\n')
  const sim = parseDnfTransaction(text, installed)
  assert.equal(sim.installs.length, 2)
  assert.deepEqual(sim.installs[0], { name: 'openssl', arch: 'x86_64', from: '3.0.7-28.el9', to: '1:3.0.7-28.el9_4', action: 'upgrade' })
  const analysis = analyzeUpgradeSimulation(sim, ['openssl'])
  assert.equal(analysis.supported, true)
  assert.equal(analysis.changes.length, 2)
  assert.deepEqual(analysis.dependencies, [{ name: 'openssl-libs', from: '3.0.7-28.el9', to: '1:3.0.7-28.el9_4' }])
  assert.equal(dnfSpecForChange(analysis.changes[0]), 'openssl-1:3.0.7-28.el9_4.x86_64')
  assert.throws(() => dnfSpecForChange({ name: 'openssl;rm', to: '1:3', arch: 'x86_64' }))
  assert.throws(() => dnfSpecForChange({ name: 'openssl', to: '1:3', arch: 'evil;arch' }))
})

test('dnf5 table layout is parsed too', () => {
  const installed = new Map([['openssl', { evr: '3.0.7-28.el9' }]])
  const sim = parseDnfTransaction([
    'Upgrading:',
    ' openssl   1:3.0.7-28.el9_4   x86_64   baseos   1.2 MiB',
  ].join('\n'), installed)
  assert.deepEqual(sim.installs, [{ name: 'openssl', arch: 'x86_64', from: '3.0.7-28.el9', to: '1:3.0.7-28.el9_4', action: 'upgrade' }])
})

test('dnf simulation rejects new installs, removals/obsoletes and surfaces errors', () => {
  const installed = new Map([['openssl', { evr: '3.0.7-28.el9' }]])
  const newDep = parseDnfTransaction([
    'Installing dependencies:',
    ' libnew    x86_64   1.0-1.el9   baseos   10 k',
    'Upgrading:',
    ' openssl   x86_64   1:3.0.7-28.el9_4   baseos   1.2 M',
  ].join('\n'), installed)
  const analysis = analyzeUpgradeSimulation(newDep, ['openssl'])
  assert.equal(analysis.supported, false)
  assert.ok(analysis.reasons.some((r) => r.includes('新增安装')))

  const removed = parseDnfTransaction([
    'Upgrading:',
    ' openssl   x86_64   1:3.0.7-28.el9_4   baseos   1.2 M',
    'Obsoleting:',
    ' oldpkg    x86_64   0.9-1.el9   baseos   10 k',
  ].join('\n'), installed)
  const removedAnalysis = analyzeUpgradeSimulation(removed, ['openssl'])
  assert.equal(removedAnalysis.supported, false)
  assert.ok(removedAnalysis.reasons.some((r) => r.includes('卸载')))
  assert.deepEqual(removed.removals, ['oldpkg'])

  const err = parseDnfTransaction('Error: No match for argument: not-a-package\nUnable to find a match\n', installed)
  assert.ok(err.errors.length >= 2)
  assert.ok(upgradeImpact(['kernel-core']).restartHint)
  assert.ok(upgradeImpact(['glibc']).restartHint)
  assert.match(RESTART_CHECK_SCRIPT, /needs-restarting -r/)
  assert.match(RESTART_CHECK_SCRIPT, /dnf -q needs-restarting -r/)
})

test('RPM advisories are filtered and applicability uses installed EVR', () => {
  assert.deepEqual(rpmEcosystemsFor({ id: 'rocky', versionId: '9.4' }).map((x) => x.ecosystem), ['Rocky Linux:9'])
  assert.deepEqual(rpmEcosystemsFor({ id: 'almalinux', versionId: '10.0' }).map((x) => x.ecosystem), ['AlmaLinux:10'])
  assert.deepEqual(rpmEcosystemsFor({ id: 'rhel', versionId: '9.5' }).map((x) => x.ecosystem), ['Red Hat:enterprise_linux:9::baseos', 'Red Hat:enterprise_linux:9::appstream'])
  assert.equal(isRpmSecurityAdvisory({ id: 'RHSA-2022:6224' }), true)
  assert.equal(isRpmSecurityAdvisory({ id: 'RLSA-2022:7288' }), true)
  assert.equal(isRpmSecurityAdvisory({ id: 'ALSA-2022:6224' }), true)
  assert.equal(isRpmSecurityAdvisory({ id: 'RHBA-2025:20537' }), false)
  assert.equal(isRpmSecurityAdvisory({ id: 'OSV-1', aliases: ['CVE-2026-12345'] }), true)

  const rockyVuln = {
    id: 'RLSA-2022:7288',
    affected: [{ package: { name: 'openssl', ecosystem: 'Rocky Linux:9' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1:3.0.1-43.el9_0' }] }] }],
  }
  assert.deepEqual(rpmAdvisoryApplicability(rockyVuln, 'Rocky Linux:9', 'openssl', '3.0.1-41.el9'), { affected: true, fixedVersion: '1:3.0.1-43.el9_0', unfixed: false })
  assert.equal(rpmAdvisoryApplicability(rockyVuln, 'Rocky Linux:9', 'openssl', '1:3.0.1-43.el9_0').affected, false)
  assert.equal(rpmAdvisoryApplicability(rockyVuln, 'Rocky Linux:9', 'openssl', '1:3.0.1-50.el9_1').affected, false)
  assert.equal(rpmAdvisoryApplicability(rockyVuln, 'Rocky Linux:9', 'openssl-libs', '3.0.1-41.el9').affected, false)
  assert.equal(rpmAdvisoryApplicability(rockyVuln, 'Rocky Linux:8', 'openssl', '3.0.1-41.el9').affected, false)
  assert.equal(rpmAdvisoryApplicability(rockyVuln, 'Red Hat:enterprise_linux:9::baseos', 'openssl', '3.0.1-41.el9').affected, false)

  const unfixed = {
    id: 'RHSA-2026:9999',
    affected: [{ package: { name: 'openssl', ecosystem: 'Red Hat:enterprise_linux:9::baseos' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] }],
  }
  const status = rpmAdvisoryApplicability(unfixed, 'Red Hat:enterprise_linux:9::baseos', 'openssl', '1:3.0.7-28.el9')
  assert.equal(status.affected, false)
  assert.equal(status.unfixed, true)

  const fixed = pickFixedVersion({
    affected: [{ package: { name: 'openssl', ecosystem: 'Rocky Linux:9' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1:3.0.1-43.el9_0' }, { fixed: '1:3.0.1-47.el9_1' }] }] }],
  }, 'Rocky Linux:9', '3.0.1-41.el9', { rpmStyle: true, packageName: 'openssl' })
  assert.equal(fixed.fixedVersion, '1:3.0.1-43.el9_0')
})

test('scanRpmDistro queries Rocky Alma/Red Hat OSV and builds dnf remediation findings', async () => {
  const originalFetch = globalThis.fetch
  const calls = []
  const vuln = {
    id: 'RLSA-2026:0001',
    summary: 'Important: test-rpm security update',
    severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
    references: [{ type: 'ADVISORY', url: 'https://example.invalid/RLSA-2026-0001' }],
    affected: [{
      package: { name: 'test-rpm', ecosystem: 'Rocky Linux:9' },
      ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.0-1.el9' }] }],
    }],
  }
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), body: init?.body ? JSON.parse(init.body) : null })
    return { ok: true, status: 200, json: async () => ({ vulns: [vuln] }) }
  }
  try {
    const pkgs = [{ name: 'test-rpm', version: '1.0-1.el9', arch: 'x86_64', source: 'test-rpm', sourceVersion: '1.0-1.el9' }]
    const result = await scanRpmDistro({ id: 'rocky', versionId: '9.4' }, pkgs, {
      upgradable: [{ name: 'test-rpm', candidateVersion: '2.0-1.el9' }],
    })
    assert.equal(result.ok, true)
    assert.equal(result.engine, 'rpm')
    assert.equal(result.findings.length, 1)
    const finding = result.findings[0]
    assert.equal(finding.engine, 'rpm')
    assert.equal(finding.cve, null)
    assert.equal(finding.advisoryId, 'RLSA-2026:0001')
    assert.equal(finding.severity, 'critical')
    assert.equal(finding.fixedVersion, '2.0-1.el9')
    assert.deepEqual(finding.remediation, { kind: 'package', manager: 'dnf', sourcePackage: 'test-rpm', binaryPackages: ['test-rpm'], fixedVersion: '2.0-1.el9' })
    assert.equal(calls[0].body.package.ecosystem, 'Rocky Linux:9')
    assert.equal(calls[0].body.version, '1.0-1.el9')
  } finally {
    globalThis.fetch = originalFetch
  }
})

test('scanRpmDistro falls back to available updates for distros without OSV advisory data', async () => {
  const originalFetch = globalThis.fetch
  let fetched = 0
  globalThis.fetch = async () => { fetched += 1; throw new Error('should not be called') }
  try {
    const pkgs = [
      { name: 'openssl', version: '1.1.1k-1.fc43', source: 'openssl', sourceVersion: '1.1.1k-1.fc43', arch: 'x86_64' },
      { name: 'openssl-libs', version: '1.1.1k-1.fc43', source: 'openssl', sourceVersion: '1.1.1k-1.fc43', arch: 'x86_64' },
    ]
    const result = await scanRpmDistro({ id: 'fedora', versionId: '43' }, pkgs, {
      upgradable: [
        { name: 'openssl', candidateVersion: '1.1.1k-2.fc43' },
        { name: 'openssl-libs', candidateVersion: '1.1.1k-2.fc43' },
      ],
    })
    assert.equal(fetched, 0)
    assert.equal(result.ok, true)
    assert.equal(result.noAdvisorySource, true)
    assert.equal(result.findings.length, 1, 'upgradable binaries sharing a source are grouped')
    const finding = result.findings[0]
    assert.equal(finding.severity, 'unknown')
    assert.match(finding.title, /可用的发行版更新 · openssl/)
    assert.deepEqual(finding.remediation.binaryPackages, ['openssl', 'openssl-libs'])
    assert.equal(finding.remediation.manager, 'dnf')
  } finally {
    globalThis.fetch = originalFetch
  }
})

test('collect.py dnf helper parses dnf check-update lines', () => {
  const script = [
    'import importlib.util, json, sys',
    `spec = importlib.util.spec_from_file_location("collect", ${JSON.stringify(path.join(HERE, '..', 'scripts', 'collect.py'))})`,
    'mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)',
    'out = "\\n".join(["openssl.x86_64 1:3.0.7-28.el9_4 baseos", "kernel-core.aarch64 5.14.0-427.el9 baseos", "", "Obsoleting Packages", "oldpkg.x86_64 1.0-1.el9 appstream", "Security: kernel-5.14.0-427.el9 is an update"])',
    'print(json.dumps(mod.parse_dnf_check_update(out), ensure_ascii=False))',
  ].join('\n')
  const raw = execFileSync('python3', ['-c', script], { encoding: 'utf8' })
  const parsed = JSON.parse(raw)
  assert.deepEqual(parsed.map((x) => x.name), ['kernel-core', 'openssl'])
  assert.equal(parsed.find((x) => x.name === 'openssl').candidateVersion, '1:3.0.7-28.el9_4')
  assert.equal(parsed.find((x) => x.name === 'kernel-core').arch, 'aarch64')
})
