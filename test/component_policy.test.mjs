import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

import { resolveCoveragePolicy, detectServices, OSV_COMPONENT_ECOSYSTEMS } from '../lib/policy-engine.js'
import { resolveModules } from '../lib/modules.js'

const HERE = path.dirname(fileURLToPath(import.meta.url))

const facts = {
  os: { id: 'ubuntu', versionId: '24.04' },
  components: [
    { name: 'express', version: '4.18.2', ecosystem: 'npm', kind: 'npm-package', source: 'package-lock.json' },
    { name: 'symfony/http-foundation', version: '7.1.0', ecosystem: 'Packagist', kind: 'php-package', source: 'composer.lock' },
    { name: 'github.com/gin-gonic/gin', version: 'v1.10.0', ecosystem: 'Go', kind: 'go-module', source: 'go.mod' },
    { name: 'rack', version: '3.1.0', ecosystem: 'RubyGems', kind: 'ruby-gem', source: 'Gemfile.lock' },
    { name: 'mystery-lib', version: '1.0.0', ecosystem: 'UnknownEco', kind: 'other', source: 'custom.json' },
  ],
  ports: [
    { protocol: 'tcp', address: '0.0.0.0', port: 6379, process: 'redis-server' },
    { protocol: 'tcp', address: '0.0.0.0', port: 80, process: 'apache2' },
    { protocol: 'tcp', address: '127.0.0.1', port: 8080, process: 'java' },
    { protocol: 'tcp', address: '0.0.0.0', port: 22, process: 'sshd' },
    { protocol: 'tcp', address: '0.0.0.0', port: 9092, process: 'java' },
  ],
  runtimes: [],
  discovery: { ecosystems: ['npm', 'Packagist', 'Go', 'RubyGems', 'UnknownEco'], authLogs: [], webLogDirs: [], runtimes: [] },
}

test('coverage policy matches discovered ecosystems and detects deployed services from facts only', () => {
  assert.ok(OSV_COMPONENT_ECOSYSTEMS.has('Packagist'))
  assert.ok(OSV_COMPONENT_ECOSYSTEMS.has('Go'))
  const coverage = resolveCoveragePolicy(facts)
  assert.deepEqual(coverage.ecosystems.sort(), ['Go', 'Packagist', 'RubyGems', 'npm'])
  const targets = new Map(coverage.componentTargets.map((t) => [t.ecosystem, t]))
  assert.equal(targets.get('Packagist').policyId, 'comp.php')
  assert.equal(targets.get('Go').policyId, 'comp.go')
  assert.equal(targets.get('RubyGems').policyId, 'comp.ruby')
  assert.equal(targets.get('Packagist').coverage, 'osv')
  assert.ok(targets.get('Packagist').sample[0].includes('symfony'))
  assert.equal(coverage.unsupportedEcosystems.length, 1)
  assert.equal(coverage.unsupportedEcosystems[0].ecosystem, 'UnknownEco')
  assert.ok(coverage.gaps.some((g) => g.includes('UnknownEco')))
  assert.ok(coverage.gaps.some((g) => g.includes('当前版本未接入')), 'unsupported ecosystems are reported as gaps, never guessed')

  const services = new Map(coverage.detectedServices.map((s) => [s.id, s]))
  assert.ok(services.has('redis'))
  assert.ok(services.has('apache'), 'apache2 on :80 must not be misclassified as nginx')
  assert.ok(!services.has('nginx'))
  assert.ok(services.has('java'))
  assert.ok(services.has('kafka'), 'generic java process on :9092 is identified via its port')
  assert.ok(services.has('sshd'))
  assert.ok(services.get('redis').evidence.some((e) => e.includes('6379')))

  const direct = detectServices({ ports: [{ protocol: 'tcp', address: '0.0.0.0', port: 5432, process: 'postgres' }] })
  assert.equal(direct[0].id, 'postgresql')
})

test('local policy overrides disable component coverage and baseline policies per node', () => {
  const coverage = resolveCoveragePolicy(facts, {
    globalOverrides: { 'comp.npm': false, 'base.firewall': 'off' },
    nodeOverrides: { 'comp.php': false, 'base.firewall': 'on' },
  })
  assert.deepEqual(coverage.ecosystems.sort(), ['Go', 'RubyGems'])
  const php = coverage.componentTargets.find((t) => t.ecosystem === 'Packagist')
  assert.equal(php.enabled, false)
  assert.equal(php.coverage, 'disabled')
  assert.ok(coverage.gaps.some((g) => g.includes('Packagist') && g.includes('已关闭')))
  const overrides = Object.fromEntries(coverage.policies.map((p) => [p.id, p]))
  assert.equal(overrides['comp.npm'].enabled, false)
  assert.equal(overrides['comp.php'].enabled, false)
  assert.equal(overrides['comp.go'].enabled, true)
  assert.equal(overrides['base.firewall'].enabled, true, 'node override wins over global')
  assert.equal(overrides['base.firewall'].overridden, true)

  // resolveModules consumes the same coverage policy.
  const resolved = resolveModules(null, facts, 'standard', {
    globalPolicyOverrides: { 'comp.npm': false },
    nodePolicyOverrides: {},
  })
  assert.deepEqual(resolved.adaptive.ecosystems.sort(), ['Go', 'Packagist', 'RubyGems'])
  assert.equal(resolved.adaptive.coverage.componentTargets.find((t) => t.policyId === 'comp.npm').enabled, false)
  assert.ok(resolved.adaptive.detectedServices.some((s) => s.id === 'redis'))
  assert.ok(resolved.enabled.has('vuln'))
})

test('collect.py discovers npm/PyPI plus PHP, Go, Ruby and .NET manifests within bounded roots', async () => {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'sc-components-'))
  try {
    const app = path.join(tmp, 'app')
    await fs.mkdir(app, { recursive: true })
    await fs.mkdir(path.join(tmp, 'php'), { recursive: true })
    await fs.mkdir(path.join(tmp, 'go'), { recursive: true })
    await fs.mkdir(path.join(tmp, 'ruby'), { recursive: true })
    await fs.mkdir(path.join(tmp, 'dotnet'), { recursive: true })
    await fs.writeFile(path.join(app, 'package.json'), JSON.stringify({ name: 'demo-web', version: '2.3.4', dependencies: { express: '4.18.2' } }))
    await fs.writeFile(path.join(app, 'requirements.txt'), 'requests==2.31.0\n# comment\nflask>=2.0\n')
    await fs.writeFile(path.join(tmp, 'php', 'composer.lock'), JSON.stringify({
      packages: [{ name: 'symfony/http-foundation', version: 'v7.1.0' }, { name: 'monolog/monolog', version: '3.5.0' }],
      'packages-dev': [{ name: 'phpunit/phpunit', version: '11.0.1' }],
    }))
    await fs.writeFile(path.join(tmp, 'go', 'go.mod'), [
      'module example.com/demo', '', 'go 1.22', '', 'require (',
      '    github.com/gin-gonic/gin v1.10.0',
      '    golang.org/x/net v0.25.0 // indirect',
      ')', '', 'require github.com/stretchr/testify v1.9.0', '',
    ].join('\n'))
    await fs.writeFile(path.join(tmp, 'ruby', 'Gemfile.lock'), [
      'GEM', '  remote: https://rubygems.org/', '  specs:',
      '    rack (3.1.0)', '    sinatra (4.0.0)', '      rack (>= 3.0)',
      '', 'PLATFORMS', '  ruby', '', 'DEPENDENCIES', '  sinatra',
    ].join('\n'))
    await fs.writeFile(path.join(tmp, 'dotnet', 'MyApp.deps.json'), JSON.stringify({
      runtimeTarget: { name: '.NETCoreApp,Version=v8.0', signature: '' },
      libraries: { 'Newtonsoft.Json/13.0.3': { type: 'package' }, 'MyApp/1.0.0': { type: 'project' } },
    }))
    const script = [
      'import importlib.util, json, os, sys',
      `spec = importlib.util.spec_from_file_location("collect", ${JSON.stringify(path.join(HERE, '..', 'scripts', 'collect.py'))})`,
      'mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)',
      'os.environ["SMART_AUDIT_COMPONENT_ROOTS"] = sys.argv[1]',
      'comps, inv = mod.collect_components()',
      'disc = mod.collect_discovery([], comps, [])',
      'print(json.dumps({"components": [{"name": c["name"], "version": c["version"], "ecosystem": c["ecosystem"], "source": c["source"]} for c in comps], "manifestSources": disc["manifestSources"]}, ensure_ascii=False))',
    ].join('\n')
    const raw = execFileSync('python3', ['-c', script, tmp], { encoding: 'utf8', timeout: 30_000 })
    const out = JSON.parse(raw)
    const keys = new Set(out.components.map((c) => `${c.ecosystem}|${c.name}|${c.version}`))
    for (const expected of [
      'npm|demo-web|2.3.4', 'PyPI|requests|2.31.0',
      'Packagist|symfony/http-foundation|7.1.0', 'Packagist|monolog/monolog|3.5.0', 'Packagist|phpunit/phpunit|11.0.1',
      'Go|github.com/gin-gonic/gin|v1.10.0', 'Go|golang.org/x/net|v0.25.0', 'Go|github.com/stretchr/testify|v1.9.0',
      'RubyGems|rack|3.1.0', 'RubyGems|sinatra|4.0.0',
      'NuGet|Newtonsoft.Json|13.0.3', 'NuGet|MyApp|1.0.0',
    ]) assert.ok(keys.has(expected), `missing component ${expected}; got ${[...keys].join(', ')}`)
    assert.ok(out.manifestSources.includes('composer.lock'))
    assert.ok(out.manifestSources.includes('go.mod'))
    assert.ok(out.manifestSources.includes('Gemfile.lock'))
    assert.ok(out.manifestSources.includes('MyApp.deps.json'))

    // Discovered components feed the coverage policy: supported ecosystems get OSV targets, others stay visible with gaps.
    const coverage = resolveCoveragePolicy({ components: out.components, ports: [] })
    assert.ok(coverage.componentTargets.some((t) => t.ecosystem === 'Packagist' && t.count === 3))
    assert.ok(coverage.componentTargets.some((t) => t.ecosystem === 'Go' && t.count === 3))
    assert.ok(coverage.componentTargets.some((t) => t.ecosystem === 'NuGet' && t.count === 2))
  } finally {
    await fs.rm(tmp, { recursive: true, force: true })
  }
})
