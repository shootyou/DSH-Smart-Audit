import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'

import { detectPlatform, parseOsRelease, probeHostPlatform, platformSummary, SUPPORT_TIERS } from '../lib/platform.js'
import {
  remediationKind, remediationManager, isPackageRemediation, isSysctlRemediation, isAutoRemediation,
  normalizeFindingRemediation, normalizePlanRecord, remediationGroupKey,
} from '../lib/remediation-schema.js'
import { redactText, clipText, opaqueNodeLabel } from '../lib/redact.js'
import { sanitizeAiText } from '../lib/ai.js'
import { summarizeFindings } from '../lib/findings.js'
import { SmartAuditService } from '../lib/index.js'
import { defaultSchedule } from '../lib/schedule.js'

test('os-release parsing and platform classification follow the 0.4.0 support matrix', () => {
  const ubuntu = parseOsRelease('ID=ubuntu\nVERSION_ID="24.04"\nID_LIKE=debian\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\nVERSION_CODENAME=noble\n')
  assert.equal(ubuntu.id, 'ubuntu')
  assert.equal(ubuntu.versionId, '24.04')
  assert.equal(ubuntu.codename, 'noble')

  const cases = [
    [{ id: 'ubuntu', versionId: '22.04' }, SUPPORT_TIERS.tier1, 'apt', 'osv-usn', true],
    [{ id: 'ubuntu', versionId: '24.04' }, SUPPORT_TIERS.tier1, 'apt', 'osv-usn', true],
    [{ id: 'ubuntu', versionId: '26.04' }, SUPPORT_TIERS.tier1, 'apt', 'osv-usn', true],
    [{ id: 'ubuntu', versionId: '20.04' }, SUPPORT_TIERS.unsupported, 'apt', 'osv-usn', false],
    [{ id: 'debian', versionId: '12' }, SUPPORT_TIERS.tier1, 'apt', 'debsecan', true],
    [{ id: 'debian', versionId: '13' }, SUPPORT_TIERS.tier1, 'apt', 'debsecan', true],
    [{ id: 'debian', versionId: '11' }, SUPPORT_TIERS.unsupported, 'apt', 'debsecan', false],
    [{ id: 'rocky', versionId: '9.4' }, SUPPORT_TIERS.tier1, 'dnf', 'rpm', true],
    [{ id: 'almalinux', versionId: '10.0' }, SUPPORT_TIERS.tier1, 'dnf', 'rpm', true],
    [{ id: 'rhel', versionId: '8.10' }, SUPPORT_TIERS.tier2, 'dnf', 'rpm', true],
    [{ id: 'centos', versionId: '7', name: 'CentOS Linux' }, SUPPORT_TIERS.unsupported, 'dnf', 'rpm', false],
    [{ id: 'centos', versionId: '9', name: 'CentOS Stream' }, SUPPORT_TIERS.tier2, 'dnf', 'rpm', true],
    [{ id: 'fedora', versionId: '43' }, SUPPORT_TIERS.tier2, 'dnf', 'rpm', true],
    [{ id: 'opensuse-leap', versionId: '15.6', name: 'openSUSE Leap' }, SUPPORT_TIERS.tier2, 'zypper', 'suse', true],
    [{ id: 'sles', versionId: '15.6' }, SUPPORT_TIERS.tier2, 'zypper', 'suse', true],
    [{ id: 'alpine', versionId: '3.22.0' }, SUPPORT_TIERS.tier2, 'apk', 'alpine', true],
    [{ id: 'openeuler', versionId: '22.03' }, SUPPORT_TIERS.tier2, 'dnf', 'rpm', true],
    [{ id: 'anolis', versionId: '23' }, SUPPORT_TIERS.tier2, 'dnf', 'rpm', true],
    [{ id: 'uos', versionId: '20' }, SUPPORT_TIERS.tier2, 'apt', null, false],
    [{ id: 'arch', versionId: '' }, SUPPORT_TIERS.unsupported, 'pacman', null, false],
    [{ id: 'unknown-distro', versionId: '1' }, SUPPORT_TIERS.unsupported, null, null, false],
  ]
  for (const [osFacts, tier, manager, vulnEngine, implemented] of cases) {
    const platform = detectPlatform(osFacts)
    assert.equal(platform.supportTier, tier, `${osFacts.id} ${osFacts.versionId} tier`)
    assert.equal(platform.manager, manager, `${osFacts.id} ${osFacts.versionId} manager`)
    assert.equal(platform.vulnEngine, vulnEngine, `${osFacts.id} ${osFacts.versionId} vulnEngine`)
    assert.equal(platform.vulnEngineImplemented, implemented, `${osFacts.id} ${osFacts.versionId} implemented`)
    if (tier === SUPPORT_TIERS.unsupported) assert.ok(platform.supportReason, 'unsupported platforms explain why')
    else assert.equal(platform.supportReason, '')
    if (tier === SUPPORT_TIERS.tier1) assert.deepEqual(platform.limitations, [])
  }

  // Debian-family derivatives are not silently promoted to Tier 1.
  const mint = detectPlatform({ id: 'linuxmint', like: 'ubuntu debian', versionId: '22' })
  assert.equal(mint.family, 'debian')
  assert.equal(mint.supportTier, SUPPORT_TIERS.unsupported)
  assert.match(mint.supportReason, /不在 0.4.0 支持/)

  // Remediation capability stays honest until backends land.
  const apt = detectPlatform({ id: 'ubuntu', versionId: '24.04' })
  assert.equal(apt.capabilities.packageRemediation, true)
  assert.equal(apt.capabilities.sysctlRemediation, true)
  const rpm = detectPlatform({ id: 'rocky', versionId: '9.4' })
  assert.equal(rpm.capabilities.packageRemediation, true)
  assert.equal(rpm.vulnCoverage, 'advisory')
  assert.equal(rpm.remediation.packageReason, '')
  const fedora = detectPlatform({ id: 'fedora', versionId: '43' })
  assert.equal(fedora.vulnCoverage, 'update-only')
  const alpine = detectPlatform({ id: 'alpine', versionId: '3.22.0' })
  assert.equal(alpine.capabilities.packageRemediation, true)
  assert.equal(alpine.vulnCoverage, 'advisory')
  assert.equal(alpine.vulnEngine, 'alpine')
  const suse = detectPlatform({ id: 'opensuse-leap', versionId: '15.6', name: 'openSUSE Leap' })
  assert.equal(suse.capabilities.vuln, true)
  assert.equal(suse.capabilities.packageRemediation, false)
  assert.equal(suse.vulnCoverage, 'update-only')
  assert.ok(suse.limitations.some((l) => /只读/.test(l)))
})

test('platform summary is public-safe and exposes tier reasons', () => {
  const summary = platformSummary(detectPlatform({ id: 'alpine', versionId: '3.22.0', prettyName: 'Alpine Linux v3.22' }))
  assert.equal(summary.supportTier, 'tier2')
  assert.equal(summary.manager, 'apk')
  assert.ok(summary.limitations.some((item) => /OpenRC/.test(item)))
  assert.equal(JSON.stringify(summary).includes('node-a'), false)
})

test('host preflight rejects non-Linux targets and unreachable targets explicitly', async () => {
  const linuxRunner = async () => ({ code: 0, stdout: 'kernel=Linux\nID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n', stderr: '' })
  const linux = await probeHostPlatform('host', { runSsh: linuxRunner })
  assert.equal(linux.ok, true)
  assert.equal(linux.supported, true)
  assert.equal(linux.platform.manager, 'apt')
  assert.equal(linux.platform.id, 'debian')

  const windows = await probeHostPlatform('win', { runSsh: async () => ({ code: 0, stdout: 'kernel=Windows_NT\n', stderr: '' }) })
  assert.equal(windows.ok, true)
  assert.equal(windows.supported, false)
  assert.match(windows.reason, /仅支持 Linux 服务器节点/)
  assert.match(windows.reason, /Windows_NT/)

  const oldUbuntu = await probeHostPlatform('old', { runSsh: async () => ({ code: 0, stdout: 'kernel=Linux\nID=ubuntu\nVERSION_ID="20.04"\n', stderr: '' }) })
  assert.equal(oldUbuntu.ok, true)
  assert.equal(oldUbuntu.supported, false)
  assert.match(oldUbuntu.reason, /不在 0.4.0 支持矩阵/)

  const unreachable = await probeHostPlatform('offline', { runSsh: async () => ({ code: 255, stdout: '', stderr: 'ssh: connect to host offline port 22: Connection refused' }) })
  assert.equal(unreachable.ok, false)
  assert.equal(unreachable.supported, false)
  assert.ok(unreachable.error)
})

test('neutral remediation schema accepts legacy apt records and normalizes them', () => {
  const legacyFinding = { fingerprint: 'fp1', category: 'vulnerability', remediation: { kind: 'apt', sourcePackage: 'openssl' } }
  const normalized = normalizeFindingRemediation(legacyFinding)
  assert.deepEqual(normalized.remediation, { kind: 'package', manager: 'apt', sourcePackage: 'openssl' })
  assert.equal(legacyFinding.remediation.kind, 'apt', 'input object is not mutated')

  const newRem = { kind: 'package', manager: 'dnf', sourcePackage: 'openssl' }
  assert.equal(remediationKind(newRem), 'package')
  assert.equal(remediationManager(newRem), 'dnf')
  assert.equal(isPackageRemediation(newRem), true)
  assert.equal(isAutoRemediation(newRem), true)
  assert.equal(isAutoRemediation({ kind: 'manual' }), false)
  assert.equal(isAutoRemediation({ kind: 'sysctl', setting: 'kernel.kptr_restrict' }), true)
  assert.equal(isSysctlRemediation({ kind: 'sysctl' }), true)
  assert.equal(remediationManager({ kind: 'package', manager: 'pacman' }), null, 'unimplemented managers do not become auto-fixable')

  const plan = normalizePlanRecord({ id: 'pl_1', kind: 'apt', changes: [] })
  assert.equal(plan.kind, 'package')
  assert.equal(plan.manager, 'apt')

  const a = { engine: 'osv', nodeId: 'n1', remediation: { kind: 'apt', sourcePackage: 'openssl' } }
  const b = { engine: 'osv', nodeId: 'n1', remediation: { kind: 'package', manager: 'apt', sourcePackage: 'openssl' } }
  assert.equal(remediationGroupKey(a), remediationGroupKey(b))

  for (const f of [legacyFinding, { ...legacyFinding, remediation: normalized.remediation }]) {
    const summary = summarizeFindings([{ ...f, severity: 'high', title: 'x', engine: 'osv' }])
    assert.equal(summary.actionable, 1)
  }
})

test('central redaction removes URLs, credentials, paths, emails and IPs; clips safely', () => {
  const dirty = [
    'Open https://admin:secret@example.com/path?token=abc123 now',
    'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature123',
    'password=hunter2 API_KEY=sk-live-123456',
    'login admin@example.com from 192.168.10.20 and 2001:db8::1',
    'tampered /var/log/auth.log or /etc/ssh/sshd_config',
    'JWT eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig12345678',
  ].join(' | ')
  const out = redactText(dirty, 500)
  for (const leaked of ['example.com', 'admin:secret', 'abc123', 'hunter2', 'sk-live', '192.168.10.20', '2001:db8::1', '/var/log/auth.log', '/etc/ssh/sshd_config', 'eyJhbGci', 'signature123']) {
    assert.equal(out.includes(leaked), false, `leaked ${leaked}: ${out}`)
  }
  for (const placeholder of ['[URL]', '[SECRET]', '[EMAIL]', '[IP]', '[PATH]', '[TOKEN]']) assert.ok(out.includes(placeholder), placeholder)

  assert.equal(redactText('CVE-2026-1234 affects openssl 3.0.11 on Ubuntu 24.04'), 'CVE-2026-1234 affects openssl 3.0.11 on Ubuntu 24.04')
  assert.equal(clipText('abcdefgh', 5), 'abcd…')
  assert.equal(sanitizeAiText('https://x.example/a?b=1 user@example.com 10.0.0.1'), '[URL] [EMAIL] [IP]')
  assert.equal(opaqueNodeLabel(0), '节点1')
})

test('service migrates legacy apt findings/plans and keeps default-enroll empty unless configured', async () => {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'sc-platform-'))
  try {
    const candidates = [
      { alias: 'node-a', hostname: 'us.example', user: 'root', port: 22 },
      { alias: 'win-box', hostname: 'win.example', user: 'admin', port: 22 },
    ]
    const probe = async (alias) => (alias === 'win-box'
      ? { ok: true, supported: false, reason: '仅支持 Linux 服务器节点（检测到 Windows_NT；Windows/macOS/BSD 暂不支持）' }
      : { ok: true, supported: true, platform: detectPlatform({ id: 'ubuntu', versionId: '24.04' }) })

    const first = new SmartAuditService({ dataDir: tmp })
    first.getCandidates = async () => candidates
    first.probeHost = probe
    await first.init()
    assert.equal(Object.keys(first.state.nodes).length, 0, 'fresh public default must not auto-enroll any host')
    assert.equal(first.state.seeded, true)
    assert.deepEqual(first.state.settings.defaultEnrollAliases, [])

    // Legacy records prepared as if coming from 0.4.0-alpha.11.
    first.state.nodes.old = {
      id: 'old', alias: 'node-a', hostname: 'us.example', user: 'root', port: 22, enabled: true, source: 'seed',
      enrolledAt: new Date().toISOString(), schedule: { ...defaultSchedule(), nextRunAt: null }, modules: null,
      snapshot: {
        facts: { os: { id: 'ubuntu', versionId: '24.04' } },
        findings: [{ fingerprint: 'fp_old', engine: 'osv', category: 'vulnerability', severity: 'high', title: 'x', remediation: { kind: 'apt', sourcePackage: 'openssl' } }],
      },
    }
    first.state.plans.push({ id: 'pl_legacy', kind: 'apt', status: 'verified', nodeId: 'old', changes: [] })
    first.state.seeded = true
    await first.store.flush()

    const second = new SmartAuditService({ dataDir: tmp })
    second.getCandidates = async () => candidates
    second.probeHost = probe
    await second.init()
    assert.equal(second.state.nodes.old.snapshot.findings[0].remediation.kind, 'package')
    assert.equal(second.state.nodes.old.snapshot.findings[0].remediation.manager, 'apt')
    assert.equal(second.state.plans.find((p) => p.id === 'pl_legacy').kind, 'package')
    assert.equal(second.state.plans.find((p) => p.id === 'pl_legacy').manager, 'apt')
    assert.equal(second.state.meta.remediationSchema, 2)

    // Explicit local configuration is still supported; unsupported hosts are skipped by preflight.
    second.state.settings.defaultEnrollAliases = ['node-a', 'win-box']
    second.state.seeded = false
    await second.store.flush()
    const third = new SmartAuditService({ dataDir: tmp })
    third.getCandidates = async () => candidates
    third.probeHost = probe
    await third.init()
    assert.ok(third.state.nodes.old, 'existing node stays')
    assert.ok(!Object.values(third.state.nodes).some((n) => n.alias === 'win-box'), 'Windows candidate is skipped')
  } finally {
    await fs.rm(tmp, { recursive: true, force: true })
  }
})

test('settings.save validates default-enroll aliases and manual enroll preflight rejects Windows', async () => {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'sc-enroll-'))
  try {
    const svc = new SmartAuditService({ dataDir: tmp, seedAliases: [] })
    svc.getCandidates = async () => [{ alias: 'win-box', hostname: 'win.example', user: 'admin', port: 22 }]
    svc.probeHost = async () => ({ ok: true, supported: false, reason: '仅支持 Linux 服务器节点（检测到 Windows_NT）' })
    await svc.init()

    const saved = await svc.handle({ action: 'settings.save', defaultEnrollAliases: ['node-b', 'node-b'] })
    assert.match(saved.notice, /已保存设置/)
    assert.deepEqual(svc.state.settings.defaultEnrollAliases, ['node-b'])
    assert.deepEqual([...(await svc.overview()).settings.defaultEnrollAliases], ['node-b'])
    await assert.rejects(() => svc.handle({ action: 'settings.save', defaultEnrollAliases: ['bad alias;rm'] }), /格式无效/)
    await assert.rejects(() => svc.handle({ action: 'settings.save', defaultEnrollAliases: 'node-b' }), /字符串数组/)

    await assert.rejects(() => svc.handle({ action: 'nodes.enroll', alias: 'win-box' }), /仅支持 Linux 服务器节点/)
    assert.equal(Object.keys(svc.state.nodes).length, 0)
    assert.equal((await svc.overview()).settings.defaultEnrollAliases[0], 'node-b', 'settings persisted after rejected enroll')
  } finally {
    await fs.rm(tmp, { recursive: true, force: true })
  }
})
