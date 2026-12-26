import test from 'node:test'
import assert from 'node:assert/strict'

import { POLICY_DEFS, POLICY_BY_ID, POLICY_LEVELS, annotateFindings, policyEnabled } from '../lib/policies.js'
import { evaluateBaselinePolicies } from '../lib/baseline.js'

test('policy library has stable unique IDs and valid levels', () => {
  const ids = POLICY_DEFS.map((p) => p.id)
  assert.equal(new Set(ids).size, ids.length)
  for (const def of POLICY_DEFS) {
    assert.ok(def.id.startsWith('base.') || def.id.startsWith('detect.') || def.id.startsWith('comp.'), def.id)
    assert.ok(POLICY_LEVELS.includes(def.level), def.id)
    assert.ok(Array.isArray(def.engines) && def.engines.length > 0, def.id)
    assert.ok(Array.isArray(def.refs), 'refs placeholder kept for future CIS/NIST/等保 mapping')
    assert.ok(POLICY_BY_ID[def.id])
  }
  for (const id of ['base.os-updates', 'base.component-cve', 'base.sysctl', 'base.ssh-empty-password', 'base.firewall', 'base.lynis']) {
    assert.ok(POLICY_BY_ID[id], id)
  }
})

test('annotateFindings attaches policyId, level and remediationClass to every engine', () => {
  const findings = [
    { engine: 'osv', category: 'vulnerability', remediation: { kind: 'apt', sourcePackage: 'openssl' } },
    { engine: 'rpm', category: 'vulnerability', remediation: { kind: 'package', manager: 'dnf', sourcePackage: 'openssl' } },
    { engine: 'debsecan', category: 'vulnerability', remediation: { kind: 'package', manager: 'apt', sourcePackage: 'curl' } },
    { engine: 'osv-components', category: 'vulnerability', remediation: { kind: 'manual' } },
    { engine: 'lifecycle', category: 'vulnerability', remediation: { kind: 'manual' } },
    { engine: 'config', category: 'configuration', remediation: { kind: 'sysctl', setting: 'kernel.kptr_restrict' } },
    { engine: 'lynis', category: 'baseline', remediation: { kind: 'manual' } },
    { engine: 'lynis', category: 'hardening', severity: 'info', remediation: { kind: 'manual' } },
    { engine: 'login', category: 'login', remediation: { kind: 'manual' } },
    { engine: 'web', category: 'web', remediation: { kind: 'manual' } },
    { engine: 'yara', category: 'malware', remediation: { kind: 'manual' } },
    { engine: 'rkhunter', category: 'rootkit', remediation: { kind: 'manual' } },
    { engine: 'mystery-engine', category: 'other' },
  ]
  const out = annotateFindings(findings)
  const expected = [
    ['base.os-updates', 'required', 'auto-apt'],
    ['base.os-updates', 'required', 'auto-dnf'],
    ['base.os-updates', 'required', 'auto-apt'],
    ['base.component-cve', 'required', 'manual'],
    ['base.runtime-eol', 'required', 'manual'],
    ['base.sysctl', 'required', 'auto-sysctl'],
    ['base.lynis', 'recommended', 'manual'],
    ['base.lynis', 'recommended', 'manual'],
    ['detect.login-anomaly', 'required', 'manual'],
    ['detect.web-attack', 'required', 'manual'],
    ['detect.malware-yara', 'required', 'manual'],
    ['detect.malware-rkhunter', 'required', 'manual'],
    [null, undefined, 'manual'],
  ]
  out.forEach((finding, i) => {
    assert.equal(finding.policyId, expected[i][0], `finding ${i} policyId`)
    if (expected[i][1]) assert.equal(finding.level, expected[i][1], `finding ${i} level`)
    assert.equal(finding.remediationClass, expected[i][2], `finding ${i} remediationClass`)
  })
  // Component findings are mapped to the ecosystem-specific comp.* policy.
  const php = annotateFindings([{ engine: 'osv-components', component: { ecosystem: 'Packagist' }, remediation: { kind: 'manual' } }])[0]
  assert.equal(php.policyId, 'comp.php')
  assert.equal(php.level, 'required')
  const go = annotateFindings([{ engine: 'osv-components', component: { ecosystem: 'Go' }, remediation: { kind: 'manual' } }])[0]
  assert.equal(go.policyId, 'comp.go')
  const dotnet = annotateFindings([{ engine: 'osv-components', component: { ecosystem: 'NuGet' }, remediation: { kind: 'manual' } }])[0]
  assert.equal(dotnet.policyId, 'comp.dotnet')
  // Idempotent and input not mutated.
  assert.deepEqual(annotateFindings(out), out)
  assert.equal(findings[0].policyId, undefined)
})

const badFacts = {
  sshd: {
    effective: {
      permitemptypasswords: 'yes',
      permitrootlogin: 'yes',
      passwordauthentication: 'yes',
      x11forwarding: 'yes',
    },
  },
  accounts: {
    uidZeroAccounts: 2,
    emptyPasswordAccounts: ['emptyuser'],
    uidZeroNonRootAccounts: ['toor'],
  },
  firewall: { ufw: 'inactive', firewalld: 'not-installed' },
  ports: [
    { protocol: 'tcp', address: '0.0.0.0', port: 6379, process: 'redis-server' },
    { protocol: 'tcp', address: '127.0.0.1', port: 3306, process: 'mysqld' },
    { protocol: 'tcp', address: '0.0.0.0', port: 80, process: 'nginx' },
    { protocol: 'udp', address: '0.0.0.0', port: 6379, process: 'redis-server' },
    { protocol: 'tcp', address: '::', port: 9200, process: 'java' },
  ],
}

test('baseline policy pack reports required and recommended findings from facts only', () => {
  const findings = evaluateBaselinePolicies(badFacts)
  const byFp = new Map(findings.map((f) => [f.fingerprint, f]))
  for (const fp of [
    'policy|ssh|empty-password', 'policy|ssh|root-login', 'policy|ssh|password-auth', 'policy|ssh|x11-forwarding',
    'policy|accounts|empty-password', 'policy|accounts|nonroot-uid0', 'policy|firewall',
    'policy|exposed|6379|redis-server', 'policy|exposed|9200|java',
  ]) assert.ok(byFp.has(fp), fp)
  assert.equal(findings.length, 9)
  assert.equal(byFp.get('policy|ssh|empty-password').policyId, 'base.ssh-empty-password')
  assert.equal(byFp.get('policy|ssh|empty-password').level, 'required')
  assert.equal(byFp.get('policy|ssh|password-auth').level, 'recommended')
  assert.equal(byFp.get('policy|firewall').level, 'recommended')
  assert.equal(byFp.get('policy|exposed|6379|redis-server').policyId, 'base.exposed-services')
  assert.match(byFp.get('policy|exposed|6379|redis-server').evidence, /0\.0\.0\.0:6379/)
  assert.equal(byFp.get('policy|exposed|6379|redis-server').remediation.kind, 'manual')
  assert.equal(byFp.get('policy|exposed|6379|redis-server').remediationClass, 'manual')
  assert.equal(findings.some((f) => f.fingerprint.includes('3306')), false, 'loopback-only database is fine')
  assert.equal(findings.some((f) => f.fingerprint.includes('|80|')), false, 'normal web port is not flagged')

  // Every policy finding maps to a documented policy ID and carries no SSH auto-remediation.
  for (const f of findings) {
    assert.ok(POLICY_BY_ID[f.policyId], f.policyId)
    assert.equal(f.engine, 'policy')
    assert.notEqual(f.remediation.kind, 'package')
    assert.notEqual(f.remediation.kind, 'sysctl')
  }
})

test('baseline findings stay silent when facts are missing or the node is hardened', () => {
  assert.deepEqual(evaluateBaselinePolicies({}), [])
  assert.deepEqual(evaluateBaselinePolicies({ sshd: { effective: {} } }), [])
  const goodFacts = {
    sshd: { effective: { permitemptypasswords: 'no', permitrootlogin: 'prohibit-password', passwordauthentication: 'no', x11forwarding: 'no' } },
    accounts: { uidZeroAccounts: 1, emptyPasswordAccounts: [], uidZeroNonRootAccounts: [] },
    firewall: { ufw: 'active', firewalld: 'not-installed' },
    ports: [{ protocol: 'tcp', address: '127.0.0.1', port: 6379, process: 'redis-server' }],
  }
  assert.deepEqual(evaluateBaselinePolicies(goodFacts), [])
})

test('policy overrides can close recommended or required items without touching wording', () => {
  assert.equal(policyEnabled('base.firewall', null), true)
  assert.equal(policyEnabled('base.firewall', { overrides: { 'base.firewall': false } }), false)
  assert.equal(policyEnabled('base.firewall', { overrides: { 'base.firewall': 'off' } }), false)
  assert.equal(policyEnabled('base.firewall', { overrides: { 'base.firewall': 'on' } }), true)
  assert.equal(policyEnabled('base.firewall', null, { onlyRequired: true }), false)
  assert.equal(policyEnabled('base.sysctl', null, { onlyRequired: true }), true)
  assert.equal(policyEnabled('unknown.policy', null), true)
})
