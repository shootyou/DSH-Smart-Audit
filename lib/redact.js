/**
 * Central outbound redaction helpers (WP8 S2).
 *
 * Everything that leaves the control plane toward AI providers or other
 * third parties must pass through these helpers (or be built only from
 * whitelisted non-sensitive fields). Raw logs, config contents, credentials
 * and filesystem paths never belong in an outbound payload.
 */
export const REDACTION_PLACEHOLDERS = Object.freeze({
  url: '[URL]',
  email: '[EMAIL]',
  ip: '[IP]',
  token: '[TOKEN]',
  secret: '[SECRET]',
  path: '[PATH]',
})

const SENSITIVE_PATH_RE = /(?:^|[\s"'(:=,])((?:\/(?:etc|var|home|root|opt|srv|usr|tmp|proc|run|boot|dev|mnt|media|lib|bin|sbin)\/[A-Za-z0-9._@%+~-]+(?:\/[A-Za-z0-9._@%+~-]+)*))/g

export function clipText(value, max) {
  const text = typeof value === 'string' ? value.trim() : ''
  return text.length > max ? `${text.slice(0, max - 1)}…` : text
}

/**
 * Redact potentially sensitive tokens from free text before it is sent to a
 * model provider or embedded into an outbound summary. Local display retains
 * operational identifiers (host alias, IP, username) — this helper is for
 * outbound/redacted contexts only.
 */
export function redactText(value, max = 160) {
  if (value === null || value === undefined) return ''
  let text = String(value)
  text = text.replace(/https?:\/\/[^\s"'<>]+/gi, REDACTION_PLACEHOLDERS.url)
  text = text.replace(/\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b/g, REDACTION_PLACEHOLDERS.email)
  // Authorization / token / credential assignments.
  text = text.replace(/\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, `$1${REDACTION_PLACEHOLDERS.token}`)
  text = text.replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, REDACTION_PLACEHOLDERS.token)
  text = text.replace(
    /\b(password|passwd|pwd|secret|token|api[_-]?key|authorization|cookie)(\s*[:=]\s*)[^\s;&"']+/gi,
    (_match, key, sep) => `${key}${sep}${REDACTION_PLACEHOLDERS.secret}`,
  )
  // Absolute filesystem paths under well-known roots.
  text = text.replace(SENSITIVE_PATH_RE, (match, path) => `${match.slice(0, match.length - path.length)}${REDACTION_PLACEHOLDERS.path}`)
  text = text.replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, REDACTION_PLACEHOLDERS.ip)
  text = text.replace(/(?<![\w:])([0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])/gi, (match) => (
    /[a-f]/i.test(match) || match.includes('::') ? REDACTION_PLACEHOLDERS.ip : match
  ))
  return clipText(text, max)
}

/** Hostnames/aliases and usernames are never sent to AI providers. */
export function opaqueNodeLabel(index) {
  const n = Number.isInteger(index) && index >= 0 ? index + 1 : 1
  return `节点${n}`
}
