import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'

import { SmartAuditService } from '../lib/index.js'

test('overview returns the full retained job history so the UI can paginate beyond 30', async () => {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'sc-jobs-page-'))
  try {
    const svc = new SmartAuditService({ dataDir: tmp, seedAliases: [] })
    await svc.init()
    svc._drain = () => {}
    const base = Date.now() - 100_000
    svc.state.jobs = Array.from({ length: 45 }, (_, i) => ({
      id: `job_page_${i}`, nodeId: 'node_1', nodeAlias: 'node-1', status: 'completed', profile: 'standard', trigger: 'manual',
      createdAt: new Date(base + i * 1000).toISOString(), startedAt: new Date(base + i * 1000).toISOString(),
      finishedAt: new Date(base + i * 1000 + 500).toISOString(), steps: [],
    }))
    const view = await svc.overview()
    assert.equal(view.jobs.length, 45)
    assert.equal(view.jobs[0].id, 'job_page_0')
    assert.equal(view.jobs[44].id, 'job_page_44')
  } finally {
    await fs.rm(tmp, { recursive: true, force: true })
  }
})
