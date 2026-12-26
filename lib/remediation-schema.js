/**
 * Neutral remediation schema helpers (0.4.0, WP1 / WP8 S1).
 *
 * Historically findings/plans used `kind: 'apt'` for every package-based
 * remediation. Since 0.4.0 the neutral shape is:
 *   { kind: 'package', manager: 'apt' | 'dnf' | 'zypper' | 'apk', ... }
 * while `sysctl` and `manual` stay unchanged. Legacy `kind: 'apt'` values are
 * still accepted on read (tests, un-migrated snapshots) so upgrades never
 * break existing records.
 */
export const PACKAGE_MANAGERS = ['apt', 'dnf', 'zypper', 'apk']

export function packageManagerName(manager) {
  return PACKAGE_MANAGERS.includes(manager) ? manager : null
}

/** Neutral kind for a finding.remediation or plan object: package | sysctl | manual | other. */
export function remediationKind(rem) {
  if (!rem || typeof rem !== 'object') return null
  if (rem.kind === 'apt' || rem.kind === 'package') return 'package'
  return typeof rem.kind === 'string' ? rem.kind : null
}

/** Package manager of a finding.remediation or plan object. */
export function remediationManager(rem) {
  if (!rem || typeof rem !== 'object') return null
  if (typeof rem.manager === 'string' && PACKAGE_MANAGERS.includes(rem.manager)) return rem.manager
  if (rem.kind === 'apt' || rem.packageManager === 'apt') return 'apt'
  return null
}

export function isPackageRemediation(rem) {
  return remediationKind(rem) === 'package' && Boolean(remediationManager(rem))
}

export function isSysctlRemediation(rem) {
  return remediationKind(rem) === 'sysctl'
}

/** Whether a finding/plan can be auto-applied by the plugin after approval. */
export function isAutoRemediation(rem) {
  return isSysctlRemediation(rem) || isPackageRemediation(rem)
}

/** Upgrade legacy `{ kind: 'apt' }` to `{ kind: 'package', manager: 'apt' }`. */
export function normalizeRemediation(rem) {
  if (!rem || typeof rem !== 'object') return rem
  if (rem.kind === 'apt' || (rem.kind === 'package' && !rem.manager)) {
    return { ...rem, kind: 'package', manager: rem.manager || 'apt' }
  }
  return rem
}

export function normalizeFindingRemediation(finding) {
  if (!finding || typeof finding !== 'object' || !finding.remediation) return finding
  const remediation = normalizeRemediation(finding.remediation)
  return remediation === finding.remediation ? finding : { ...finding, remediation }
}

export function normalizePlanRecord(plan) {
  if (!plan || typeof plan !== 'object') return plan
  if (plan.kind === 'apt' || (plan.kind === 'package' && !plan.manager)) {
    return { ...plan, kind: 'package', manager: plan.manager || 'apt' }
  }
  return plan
}

export function planPackageManager(plan) {
  if (!plan || plan.kind === 'sysctl') return null
  return remediationManager(plan)
}

/** Stable group key used by batch and smart aggregation. */
export function remediationGroupKey(finding) {
  const rem = finding?.remediation
  if (!rem || typeof rem !== 'object') return `other|${finding?.id || ''}`
  if (remediationKind(rem) === 'sysctl') return `sysctl|${finding.nodeId || finding.node?.id || ''}`
  const manager = remediationManager(rem) || 'unknown'
  return `${manager}|${finding.nodeId || finding.node?.id || ''}|${finding.engine || ''}|${rem.sourcePackage || finding.id || ''}`
}
