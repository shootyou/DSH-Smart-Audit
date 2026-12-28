import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..')
const read = (rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8')

test('plugin metadata has a localized title, concise description and single-image detail document', () => {
  const pkg = JSON.parse(read('package.json'))
  assert.equal(pkg.version, '0.4.6')
  assert.equal(pkg.name, 'dsh-smart-audit')
  assert.ok(pkg.engines.dsh.includes('^0.3.0-rc.4'))
  assert.ok(pkg.engines.dsh.includes('^0.4.0-rc.1'))
  assert.deepEqual(pkg.contentPolicy, { class: 'dual-use' })
  assert.ok(pkg.files.includes('DISCLOSURE'))
  assert.ok(read('DISCLOSURE').trim().length > 200)
  const patch = read('cordis.patch.yml')
  assert.match(patch, /id: smart-audit/)
  assert.match(patch, /name: 'dsh-smart-audit'/)
  assert.ok(pkg.files.includes('docs'))
  assert.ok(pkg.files.includes('locale'))
  assert.ok(pkg.files.includes('README.en.md'))
  assert.ok(!pkg.files.includes('CHANGELOG.md'))
  assert.ok(!pkg.files.includes('ROADMAP.md'))
  for (const locale of ['zh', 'en']) {
    const meta = JSON.parse(read(`locale/${locale}.json`)).meta
    assert.ok(meta.title && meta.title.length <= 40, `${locale} title short`)
    assert.ok(meta.description && meta.description.length >= 80, `${locale} description meaningful`)
    assert.ok(meta.detail && /^docs\/[A-Za-z0-9_.-]+\.md$/.test(meta.detail), `${locale} detail path`)
    const doc = read(meta.detail).trim()
    const lines = doc.split(/\r?\n/).filter(Boolean)
    assert.equal(lines.length, 1, `${locale} detail is only one image line`)
    const match = lines[0].match(/^!\[([^\]]+)\]\(([^)]+)\)$/)
    assert.ok(match, `${locale} detail image markdown`)
    assert.match(match[1], /DSH/)
    const imagePath = path.join(ROOT, path.dirname(meta.detail), match[2])
    assert.ok(fs.existsSync(imagePath), `${locale} image exists`)
    assert.ok(fs.statSync(imagePath).size < 1024 * 1024, `${locale} image <= 1 MiB`)
  }
  assert.match(JSON.parse(read('locale/zh.json')).meta.title, /DSH/)
  assert.match(JSON.parse(read('locale/en.json')).meta.title, /DSH/)
})

test('feature illustration is self-contained, text-free and sized for the detail page', () => {
  const svg = read('docs/preview.svg')
  assert.match(svg, /<svg[^>]*width="640"[^>]*height="300"[^>]*viewBox="0 0 640 300"/)
  for (const forbidden of ['<text', '<script', '<style', '<foreignObject', '<image', 'event', 'onclick', 'href="http']) {
    assert.ok(!svg.includes(forbidden), `preview.svg must not contain ${forbidden}`)
  }
  const png = fs.readFileSync(path.join(ROOT, 'docs', 'screenshots', 'home-demo.png'))
  assert.deepEqual([...png.subarray(0, 8)], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
  assert.ok(png.length < 5 * 1024 * 1024)
})

test('public-facing copy contains no internal host aliases or development milestones', () => {
  const pkg = JSON.parse(read('package.json'))
  const localeTexts = ['zh', 'en'].map((l) => read(`locale/${l}.json`)).join('\n')
  const readme = read('README.md')
  const readmeEn = read('README.en.md')
  const detail = read('docs/DETAIL.md') + read('docs/DETAIL.zh.md')
  for (const text of [localeTexts, readme, readmeEn, detail]) {
    assert.ok(!/(?:node-a|node-b)|\/Users\/|@hotmail\.com/i.test(text))
    assert.ok(!/\b0\.4\.0-alpha\.\d+/.test(text))
    assert.ok(!/ROADMAP\.md/.test(text))
  }
  // Storefront screenshots manifest must stay inside the repository and exist.
  const shots = JSON.parse(read('screenshots.json'))
  assert.ok(Array.isArray(shots) && shots.length >= 1 && shots.length <= 8)
  for (const rel of shots) {
    assert.ok(typeof rel === 'string' && !rel.startsWith('/') && !rel.includes('..'))
    assert.ok(fs.existsSync(path.join(ROOT, rel)), `screenshot exists: ${rel}`)
  }
  const storeIcon = fs.readFileSync(path.join(ROOT, 'assets', 'icon-180.png'))
  assert.deepEqual([...storeIcon.subarray(0, 8)], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
  assert.ok(pkg.files.includes('screenshots.json') && pkg.files.includes('assets'))
  assert.match(readme, /docs\/screenshots\/home-demo\.png/)
  assert.match(readmeEn, /docs\/screenshots\/home-demo\.png/)
  assert.match(readme, /^\*\*简体中文\*\* \| \[English\]\(README\.en\.md\)$/m)
  assert.match(readmeEn, /^\[简体中文\]\(README\.md\) \| \*\*English\*\*$/m)
  const listingStatement = '本项目授权 [DSH Plugin](https://dsh-plugin.org/) 收录本仓库，并在该站展示插件信息。'
  assert.ok(readme.includes(listingStatement), 'README includes DSH Plugin listing authorization')
  assert.ok(readmeEn.includes(listingStatement), 'English README includes DSH Plugin listing authorization')
  assert.match(readme, /演示数据/)
  assert.match(readmeEn, /demo data/i)
  assert.ok(!/release summary|发布总结|内部测试|实测/.test(readme))
})
