import { runRemoteScript, explainSshFailure } from './ssh.js'
import { normalizeSeverity, shortHash } from './findings.js'

const LYNIS_SCRIPT = `set -u
if ! command -v lynis >/dev/null 2>&1; then
  echo "SMART_AUDIT_MISSING_TOOL:lynis" >&2
  exit 87
fi
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
run_lynis() {
  if command -v ionice >/dev/null 2>&1; then
    timeout 120 ionice -c 3 nice -n 15 lynis audit system --quick --no-colors --no-plugins --no-log --report-file "$1" </dev/null >/dev/null 2>&1
  else
    timeout 120 nice -n 15 lynis audit system --quick --no-colors --no-plugins --no-log --report-file "$1" </dev/null >/dev/null 2>&1
  fi
}
run_lynis "$d/report"
rc=$?
if [ ! -s "$d/report" ]; then
  echo "Lynis 未生成报告（退出码 $rc）" >&2
  exit 1
fi
cat "$d/report"
`

export function parseLynisReport(text) {
  const result = {
    hardeningIndex: null,
    warnings: [],
    suggestions: [],
    firewallActive: null,
    testsExecuted: 0,
  }
  for (const line of String(text || '').split(/\r?\n/)) {
    if (line.startsWith('hardening_index=')) {
      const value = Number(line.slice('hardening_index='.length))
      if (Number.isFinite(value)) result.hardeningIndex = value
      continue
    }
    if (line.startsWith('firewall_active=')) {
      result.firewallActive = line.endsWith('=1')
      continue
    }
    if (line.startsWith('tests_executed=')) {
      const value = line.slice('tests_executed='.length)
      result.testsExecuted = value ? value.split('|').filter(Boolean).length : 0
      continue
    }
    const match = line.match(/^(warning|suggestion)\[\]=(.*)$/)
    if (!match) continue
    const fields = match[2].split('|')
    const testId = (fields[0] || '').trim()
    const message = (fields[1] || '').trim()
    const hint = (fields[2] || '').trim()
    if (!testId || !message) continue
    if (testId === 'LYNIS') continue
    const item = { testId, message, hint: hint === '-' ? '' : hint }
    if (match[1] === 'warning') result.warnings.push(item)
    else result.suggestions.push(item)
  }
  return result
}

export function lynisFindings(parsed) {
  const findings = []
  for (const w of parsed.warnings || []) {
    findings.push({
      engine: 'lynis',
      category: 'baseline',
      severity: normalizeSeverity('medium'),
      fingerprint: `lynis|warning|${w.testId}|${shortHash(w.message, 8)}`,
      title: `Lynis 警告 · ${w.testId}`,
      detail: w.message,
      evidence: w.hint ? `建议：${w.hint}` : `Lynis 控制项 ${w.testId}`,
      links: [{ label: 'Lynis 控制项说明', url: `https://cisofy.com/lynis/controls/${encodeURIComponent(w.testId)}/` }],
      remediation: { kind: 'manual', reason: '加固建议需要结合业务人工评估，首版不自动修改服务器配置。' },
    })
  }
  for (const s of parsed.suggestions || []) {
    findings.push({
      engine: 'lynis',
      category: 'hardening',
      severity: 'info',
      fingerprint: `lynis|suggestion|${s.testId}|${shortHash(s.message, 8)}`,
      title: `加固建议 · ${s.testId}`,
      detail: s.message,
      evidence: s.hint ? `建议：${s.hint}` : `Lynis 控制项 ${s.testId}`,
      links: [{ label: 'Lynis 控制项说明', url: `https://cisofy.com/lynis/controls/${encodeURIComponent(s.testId)}/` }],
      remediation: { kind: 'manual', reason: '这是加固建议而非确认漏洞，请按业务需要人工处理。' },
    })
  }
  return findings
}

export async function scanLynis(alias, options = {}) {
  const result = await runRemoteScript(alias, LYNIS_SCRIPT, [], {
    elevate: 'prefer',
    timeoutMs: 150_000,
    maxOutputBytes: 1_500_000,
    signal: options.signal,
  })
  if (result.code !== 0) {
    const missing = /SMART_AUDIT_MISSING_TOOL:lynis/.test(result.stderr || '')
    return {
      ok: false,
      missing: missing ? ['lynis'] : [],
      error: missing ? '节点未安装 Lynis' : explainSshFailure(result),
    }
  }
  const parsed = parseLynisReport(result.stdout)
  return { ok: true, parsed, findings: lynisFindings(parsed), hardeningIndex: parsed.hardeningIndex }
}
