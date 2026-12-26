import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { migrateLegacyDataDir, resolveDataDir } from '../lib/store.js'

test('legacy data directory migrates once to smart-audit without losing state', async () => {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'sc-rename-'))
  const prev = { home: process.env.DSH_HOME, data: process.env.SMART_AUDIT_DATA_DIR, legacy: process.env.SERVER_CTRL_DATA_DIR }
  delete process.env.SMART_AUDIT_DATA_DIR
  delete process.env.SERVER_CTRL_DATA_DIR
  process.env.DSH_HOME = tmp
  try {
    assert.equal(resolveDataDir(), path.join(tmp, 'smart-audit'))
    await fs.mkdir(path.join(tmp, 'server-ctrl'), { recursive: true })
    const fixture = { version: 1, seeded: true, nodes: { node_a: { id: 'node_a', alias: 'demo' } }, plans: [{ id: 'pl_keep' }], acknowledgements: [{ id: 'ack_keep' }] }
    await fs.writeFile(path.join(tmp, 'server-ctrl', 'state.json'), JSON.stringify(fixture))
    assert.equal(await migrateLegacyDataDir(), true)
    assert.equal(await migrateLegacyDataDir(), false)
    const migrated = JSON.parse(await fs.readFile(path.join(tmp, 'smart-audit', 'state.json'), 'utf8'))
    assert.equal(migrated.nodes.node_a.alias, 'demo')
    assert.equal(migrated.plans[0].id, 'pl_keep')
    assert.equal(migrated.acknowledgements[0].id, 'ack_keep')
    await assert.rejects(fs.access(path.join(tmp, 'server-ctrl')), (error) => error.code === 'ENOENT')
  } finally {
    if (prev.home === undefined) delete process.env.DSH_HOME; else process.env.DSH_HOME = prev.home
    if (prev.data === undefined) delete process.env.SMART_AUDIT_DATA_DIR; else process.env.SMART_AUDIT_DATA_DIR = prev.data
    if (prev.legacy === undefined) delete process.env.SERVER_CTRL_DATA_DIR; else process.env.SERVER_CTRL_DATA_DIR = prev.legacy
    await fs.rm(tmp, { recursive: true, force: true })
  }
})

test('new env var wins and legacy env vars remain accepted as fallbacks', () => {
  const prev = { data: process.env.SMART_AUDIT_DATA_DIR, legacy: process.env.SERVER_CTRL_DATA_DIR }
  try {
    delete process.env.SMART_AUDIT_DATA_DIR
    process.env.SERVER_CTRL_DATA_DIR = '/tmp/legacy-env-dir'
    assert.equal(resolveDataDir(), '/tmp/legacy-env-dir')
    process.env.SMART_AUDIT_DATA_DIR = '/tmp/new-env-dir'
    assert.equal(resolveDataDir(), '/tmp/new-env-dir')
  } finally {
    if (prev.data === undefined) delete process.env.SMART_AUDIT_DATA_DIR; else process.env.SMART_AUDIT_DATA_DIR = prev.data
    if (prev.legacy === undefined) delete process.env.SERVER_CTRL_DATA_DIR; else process.env.SERVER_CTRL_DATA_DIR = prev.legacy
  }
})
