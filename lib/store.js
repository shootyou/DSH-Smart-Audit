import fs from 'node:fs/promises'
import path from 'node:path'
import os from 'node:os'

export function resolveDataDir() {
  if (process.env.SMART_AUDIT_DATA_DIR) return path.resolve(process.env.SMART_AUDIT_DATA_DIR)
  // Legacy env var kept for existing local launch wrappers during the rename.
  if (process.env.SERVER_CTRL_DATA_DIR) return path.resolve(process.env.SERVER_CTRL_DATA_DIR)
  return path.join(dshHome(), 'smart-audit')
}

function dshHome() {
  return process.env.DSH_HOME && process.env.DSH_HOME.trim() ? process.env.DSH_HOME.trim() : path.join(os.homedir(), '.dsh')
}

/**
 * One-time, rename-safe migration from the former data directory. Existing
 * nodes, snapshots, plans, batches and acknowledgements stay untouched. The
 * legacy env override (if used) is respected and skips this migration.
 */
export async function migrateLegacyDataDir() {
  if (process.env.SMART_AUDIT_DATA_DIR || process.env.SERVER_CTRL_DATA_DIR) return false
  const home = dshHome()
  const target = path.join(home, 'smart-audit')
  const legacy = path.join(home, 'server-ctrl')
  try {
    await fs.access(path.join(target, 'state.json'))
    return false
  } catch {}
  try {
    await fs.access(path.join(legacy, 'state.json'))
  } catch {
    return false
  }
  try {
    await fs.rename(legacy, target)
    return true
  } catch {
    // Cross-device or partially created target: copy state without deleting
    // the old directory, then let the new location take over.
    await fs.mkdir(target, { recursive: true, mode: 0o700 })
    await fs.copyFile(path.join(legacy, 'state.json'), path.join(target, 'state.json'))
    await fs.chmod(path.join(target, 'state.json'), 0o600).catch(() => {})
    return true
  }
}

export function emptyState() {
  return {
    version: 1,
    seeded: false,
    nodes: {},
    jobs: [],
    plans: [],
    acknowledgements: [],
    batches: [],
    meta: {
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    },
  }
}

export class Store {
  constructor(file) {
    this.file = file
    this.dir = path.dirname(file)
    this.state = emptyState()
    this.writeChain = Promise.resolve()
    this.writeCounter = 0
  }

  async load() {
    try {
      const raw = await fs.readFile(this.file, 'utf8')
      const parsed = JSON.parse(raw)
      if (!parsed || typeof parsed !== 'object' || parsed.version !== 1) throw new Error('Unsupported data version')
      this.state = {
        ...emptyState(),
        ...parsed,
        nodes: parsed.nodes && typeof parsed.nodes === 'object' ? parsed.nodes : {},
        jobs: Array.isArray(parsed.jobs) ? parsed.jobs : [],
        plans: Array.isArray(parsed.plans) ? parsed.plans : [],
        acknowledgements: Array.isArray(parsed.acknowledgements) ? parsed.acknowledgements : [],
        batches: Array.isArray(parsed.batches) ? parsed.batches : [],
        meta: { ...emptyState().meta, ...(parsed.meta || {}) },
      }
    } catch (error) {
      if (error?.code !== 'ENOENT') throw new Error(`无法读取 DSH Smart Audit 数据：${error.message}`)
      this.state = emptyState()
    }
    return this.state
  }

  /**
   * Persist the current in-memory state. Snapshotting now means an earlier
   * flush can never accidentally write a later state or lose ordering.
   */
  flush() {
    this.state.meta.updatedAt = new Date().toISOString()
    const payload = JSON.stringify(this.state, null, 2)
    const serial = ++this.writeCounter
    this.writeChain = this.writeChain.then(async () => {
      await fs.mkdir(this.dir, { recursive: true, mode: 0o700 })
      const tmp = path.join(this.dir, `.state.${process.pid}.${serial}.tmp`)
      await fs.writeFile(tmp, payload, { mode: 0o600 })
      await fs.rename(tmp, this.file)
      await fs.chmod(this.file, 0o600).catch(() => {})
    })
    return this.writeChain
  }

  async waitForWrites() {
    await this.writeChain.catch(() => {})
  }
}
