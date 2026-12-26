import test from 'node:test'
import assert from 'node:assert/strict'
import { analyzeUpgradeSimulation, parseAptSimulation } from '../lib/remediation.js'

const installed = [
  { name: 'linux-generic' }, { name: 'linux-image-generic' }, { name: 'linux-headers-generic' },
  { name: 'linux-headers-6.8.0-138' }, { name: 'linux-headers-6.8.0-138-generic' },
  { name: 'linux-image-6.8.0-138-generic' }, { name: 'linux-modules-6.8.0-138-generic' },
  { name: 'linux-modules-extra-6.8.0-138-generic' }, { name: 'linux-libc-dev' }, { name: 'linux-tools-common' },
  { name: 'openssl' },
]

const kernelSim = parseAptSimulation([
  'Inst linux-modules-6.8.0-163-generic (6.8.0-163.163 Ubuntu:24.04/noble-updates [amd64])',
  'Inst linux-image-6.8.0-163-generic (6.8.0-163.163 Ubuntu:24.04/noble-updates [amd64])',
  'Inst linux-modules-extra-6.8.0-163-generic (6.8.0-163.163 Ubuntu:24.04/noble-updates [amd64])',
  'Inst linux-generic [6.8.0-138.138] (6.8.0-163.163 Ubuntu:24.04/noble-updates [amd64]) []',
  'Inst linux-image-generic [6.8.0-138.138] (6.8.0-163.163 Ubuntu:24.04/noble-updates [amd64]) []',
  'Inst linux-headers-6.8.0-163 (6.8.0-163.163 Ubuntu:24.04/noble-updates [all]) []',
  'Inst linux-headers-6.8.0-163-generic (6.8.0-163.163 Ubuntu:24.04/noble-updates [amd64]) []',
  'Inst linux-headers-generic [6.8.0-138.138] (6.8.0-163.163 Ubuntu:24.04/noble-updates [amd64])',
  'Inst linux-libc-dev [6.8.0-138.138] (6.8.0-163.163 Ubuntu:24.04/noble-updates [amd64])',
  'Inst linux-tools-common [6.8.0-138.138] (6.8.0-163.163 Ubuntu:24.04/noble-updates [all])',
].join('\n'))

test('kernel meta upgrade may install versioned ABI companion packages as dependencies', () => {
  const targets = ['linux-generic', 'linux-image-generic', 'linux-headers-generic']
  const result = analyzeUpgradeSimulation(kernelSim, targets, { installedPackages: installed })
  assert.equal(result.supported, true, result.reasons.join('；'))
  assert.deepEqual(result.reasons, [])
  assert.equal(result.changes.length, 5)
  assert.ok(result.changes.every((c) => c.from && c.to))
  assert.deepEqual(result.newInstalls.map((x) => x.name).sort(), [
    'linux-headers-6.8.0-163', 'linux-headers-6.8.0-163-generic', 'linux-image-6.8.0-163-generic',
    'linux-modules-6.8.0-163-generic', 'linux-modules-extra-6.8.0-163-generic',
  ])
  assert.ok(result.newInstalls.every((x) => x.to === '6.8.0-163.163'))
  assert.ok(result.newInstalls.every((x) => !x.from))
  // New packages are installation-only and must not be mixed into pinned in-place upgrades.
  assert.ok(!result.changes.some((c) => result.newInstalls.some((n) => n.name === c.name)))
})

test('unrelated new packages, removals and oversized new-dependency sets stay blocked', () => {
  const unrelated = parseAptSimulation([
    'Inst linux-generic [6.8.0-138.138] (6.8.0-163.163 Ubuntu:24.04/noble-updates [amd64]) []',
    'Inst totally-unrelated-tool (1.0-1 [amd64])',
  ].join('\n'))
  const bad = analyzeUpgradeSimulation(unrelated, ['linux-generic'], { installedPackages: installed })
  assert.equal(bad.supported, false)
  assert.ok(bad.reasons.some((r) => r.includes('关联不明确') && r.includes('totally-unrelated-tool')))
  assert.deepEqual(bad.newInstalls, [])

  const removed = parseAptSimulation([
    'Inst linux-generic [6.8.0-138.138] (6.8.0-163.163 Ubuntu:24.04/noble-updates [amd64]) []',
    'Remv linux-image-6.8.0-138-generic [6.8.0-138.138]',
  ].join('\n'))
  const withRemoval = analyzeUpgradeSimulation(removed, ['linux-generic'], { installedPackages: installed })
  assert.equal(withRemoval.supported, false)
  assert.ok(withRemoval.reasons.some((r) => r.includes('卸载')))

  const many = parseAptSimulation([
    'Inst linux-generic [6.8.0-138.138] (6.8.0-163.163 Ubuntu:24.04/noble-updates [amd64]) []',
    ...Array.from({ length: 21 }, (_, i) => `Inst linux-modules-extra-6.8.0-163-g${i} (6.8.0-163.163 Ubuntu:24.04/noble-updates [amd64])`),
  ].join('\n'))
  const tooMany = analyzeUpgradeSimulation(many, ['linux-generic'], { installedPackages: installed })
  assert.equal(tooMany.supported, false)
  assert.ok(tooMany.reasons.some((r) => r.includes('上限 20')))
})
