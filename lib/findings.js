import crypto from 'node:crypto'
import { remediationKind, remediationManager } from './remediation-schema.js'

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'unknown', 'info']
const RANK = Object.fromEntries(SEVERITY_ORDER.map((name, index) => [name, index]))

export function sha256(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex')
}

export function shortHash(value, length = 10) {
  return sha256(value).slice(0, length)
}

export function findingId(nodeId, fingerprint) {
  return 'f_' + shortHash(nodeId + '|' + fingerprint, 14)
}

export function normalizeSeverity(value) {
  const v = String(value || '').toLowerCase()
  if (v === 'critical' || v === 'high' || v === 'medium' || v === 'low' || v === 'info') return v
  return 'unknown'
}

export function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const ackA = a.acknowledged ? 1 : 0
    const ackB = b.acknowledged ? 1 : 0
    if (ackA !== ackB) return ackA - ackB
    const kevA = a.kev ? 1 : 0
    const kevB = b.kev ? 1 : 0
    if (kevA !== kevB) return kevB - kevA
    const r = (RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9)
    if (r !== 0) return r
    const epssA = Number(a.epss?.score || 0)
    const epssB = Number(b.epss?.score || 0)
    if (epssA !== epssB) return epssB - epssA
    if (a.category !== b.category) return String(a.category).localeCompare(String(b.category))
    return String(a.title).localeCompare(String(b.title))
  })
}

export function summarizeFindings(findings) {
  const summary = {
    total: 0,
    totalAll: findings.length,
    acknowledgedCount: 0,
    critical: 0, high: 0, medium: 0, low: 0, unknown: 0, info: 0,
    actionable: 0, newCount: 0,
    kevCount: 0,
    byCategory: {},
    byEngine: {},
  }
  for (const finding of findings) {
    if (finding.acknowledged) {
      summary.acknowledgedCount += 1
      continue
    }
    summary.total += 1
    if (Object.hasOwn(summary, finding.severity)) summary[finding.severity] += 1
    else summary.unknown += 1
    if (finding.category === 'vulnerability' && remediationKind(finding.remediation) === 'package' && remediationManager(finding.remediation)) summary.actionable += 1
    if (finding.isNew === true) summary.newCount += 1
    if (finding.kev) summary.kevCount += 1
    summary.byCategory[finding.category] = (summary.byCategory[finding.category] || 0) + 1
    summary.byEngine[finding.engine] = (summary.byEngine[finding.engine] || 0) + 1
  }
  return summary
}

/**
 * Apply persisted acknowledgements to findings after every scan. Fields from
 * a previous snapshot are stripped when the acknowledgement no longer exists,
 * so un-acknowledging and engine-failure stale copies behave correctly.
 */
export function applyAcknowledgements(findings, acknowledgements, nodeId) {
  const map = new Map((acknowledgements || [])
    .filter((ack) => ack && ack.nodeId === nodeId && !ack.revokedAt)
    .map((ack) => [ack.fingerprint, ack]))
  return (findings || []).map((finding) => {
    const ack = map.get(finding.fingerprint)
    return {
      ...finding,
      acknowledged: Boolean(ack),
      ackId: ack?.id || null,
      acknowledgedAt: ack?.createdAt || null,
      ackNote: ack?.note || '',
      isNew: ack ? false : finding.isNew,
    }
  })
}
