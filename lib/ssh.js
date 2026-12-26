import fs from 'node:fs/promises'
import path from 'node:path'
import os from 'node:os'
import { spawn } from 'node:child_process'

const SSH_BIN = '/usr/bin/ssh'
const SAFE_ALIAS = /^[A-Za-z0-9][A-Za-z0-9._@-]*$/

export function shellQuote(value) {
  const text = String(value)
  if (/^[A-Za-z0-9_./:=@+-]+$/.test(text)) return text
  return `'${text.replace(/'/g, `'\\''`)}'`
}

export function validateAlias(alias) {
  if (typeof alias !== 'string' || alias.length === 0 || alias.length > 128 || !SAFE_ALIAS.test(alias)) {
    throw new Error('SSH 主机别名格式无效')
  }
  return alias
}

/**
 * Run one local executable without a local shell. Output is bounded so a
 * misbehaving remote command cannot grow DSH memory without limit.
 */
export function runProcess(binary, args, options = {}) {
  const {
    stdin = null,
    timeoutMs = 30_000,
    maxOutputBytes = 1_500_000,
    signal = null,
    env = null,
  } = options
  return new Promise((resolve) => {
    let child
    try {
      child = spawn(binary, args, {
        stdio: ['pipe', 'pipe', 'pipe'],
        env: env || { ...process.env, LC_ALL: 'C', LANG: 'C' },
      })
    } catch (error) {
      resolve({ code: -1, stdout: '', stderr: String(error?.message || error), timedOut: false, truncated: false })
      return
    }
    const out = []
    const err = []
    let outLen = 0
    let errLen = 0
    let truncated = false
    let timedOut = false
    let settled = false
    const limit = Math.max(1024, maxOutputBytes)
    const kill = (sig = 'SIGTERM') => {
      try { child.kill(sig) } catch {}
    }
    const timer = setTimeout(() => {
      timedOut = true
      kill('SIGTERM')
      setTimeout(() => kill('SIGKILL'), 1500).unref?.()
    }, Math.max(1000, timeoutMs))
    const onAbort = () => kill('SIGTERM')
    if (signal) {
      if (signal.aborted) onAbort()
      else signal.addEventListener('abort', onAbort, { once: true })
    }
    child.stdout.on('data', (chunk) => {
      if (outLen >= limit) return
      const remain = limit - outLen
      if (chunk.length > remain) { truncated = true; chunk = chunk.subarray(0, remain) }
      out.push(chunk)
      outLen += chunk.length
    })
    child.stderr.on('data', (chunk) => {
      if (errLen >= 200_000) return
      const remain = 200_000 - errLen
      if (chunk.length > remain) chunk = chunk.subarray(0, remain)
      err.push(chunk)
      errLen += chunk.length
    })
    child.on('error', (error) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      signal?.removeEventListener('abort', onAbort)
      resolve({ code: -1, stdout: Buffer.concat(out).toString('utf8'), stderr: String(error?.message || error), timedOut, truncated })
    })
    child.on('close', (code) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      signal?.removeEventListener('abort', onAbort)
      if (signal?.aborted) {
        reject(new Error('aborted'))
        return
      }
      resolve({
        code: typeof code === 'number' ? code : -1,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
        timedOut,
        truncated,
      })
    })
    if (stdin !== null && stdin !== undefined) child.stdin.end(stdin)
    else child.stdin.end()
  })
}

export async function runSsh(alias, remoteCommand, options = {}) {
  validateAlias(alias)
  const base = [
    '-o', 'BatchMode=yes',
    '-o', 'ConnectTimeout=10',
    '-o', 'ServerAliveInterval=15',
    '-o', 'ServerAliveCountMax=2',
    '-o', 'NumberOfPasswordPrompts=0',
  ]
  const extra = Array.isArray(options.sshOptions) ? options.sshOptions.filter((x) => typeof x === 'string') : []
  return runProcess(SSH_BIN, [...base, ...extra, alias, remoteCommand], {
    stdin: options.stdin ?? null,
    timeoutMs: options.timeoutMs ?? 30_000,
    maxOutputBytes: options.maxOutputBytes ?? 1_500_000,
    signal: options.signal ?? null,
  })
}

/**
 * Stream a bash script to the remote host on stdin. No script is written to
 * disk on the control machine and no long-lived agent is installed.
 */
export function runRemoteScript(alias, script, args = [], options = {}) {
  const elevate = options.elevate || 'none'
  const interpreter = options.interpreter === 'python3' ? 'python3' : 'bash'
  const stdinFlag = interpreter === 'python3' ? '-' : '-s'
  const quotedArgs = args.length
    ? `${interpreter === 'bash' ? ' --' : ''} ${args.map(shellQuote).join(' ')}`
    : ''
  const runAsRoot = `exec ${interpreter} ${stdinFlag}${quotedArgs}`
  const runAsSudo = `exec sudo -n ${interpreter} ${stdinFlag}${quotedArgs}`
  let command
  if (elevate === 'required') {
    command = `if [ "$(id -u)" -eq 0 ]; then ${runAsRoot}; elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then ${runAsSudo}; else echo SMART_AUDIT_PRIVILEGE_REQUIRED >&2; exit 86; fi`
  } else if (elevate === 'prefer') {
    command = `if [ "$(id -u)" -eq 0 ]; then ${runAsRoot}; elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then ${runAsSudo}; else ${runAsRoot}; fi`
  } else {
    command = runAsRoot
  }
  return runSsh(alias, command, { ...options, stdin: script })
}

function stripQuotes(value) {
  const v = value.trim()
  if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) return v.slice(1, -1)
  return v
}

async function readSshConfigFile(file, depth, seen) {
  if (depth > 4) return []
  const real = path.resolve(file)
  if (seen.has(real)) return []
  seen.add(real)
  let text
  try { text = await fs.readFile(real, 'utf8') } catch { return [] }
  const lines = []
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith('#')) continue
    const match = line.match(/^(Include|Host)\s+(.+)$/i)
    if (!match) continue
    if (match[1].toLowerCase() === 'host') {
      lines.push({ type: 'host', values: match[2].trim().split(/\s+/) })
    } else {
      const patterns = match[2].trim().split(/\s+/).map(stripQuotes)
      for (const pattern of patterns) {
        const expanded = pattern.startsWith('~/') ? path.join(os.homedir(), pattern.slice(2)) : pattern
        if (!path.isAbsolute(expanded)) continue
        if (/[*?[]/.test(expanded)) {
          const dir = path.dirname(expanded)
          const base = path.basename(expanded)
          let entries = []
          try { entries = await fs.readdir(dir) } catch {}
          const rx = new RegExp('^' + base.replace(/[.+^${}()|\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$')
          for (const entry of entries.sort()) if (rx.test(entry)) {
            const child = await readSshConfigFile(path.join(dir, entry), depth + 1, seen)
            lines.push(...child)
          }
        } else {
          const child = await readSshConfigFile(expanded, depth + 1, seen)
          lines.push(...child)
        }
      }
    }
  }
  return lines
}

export async function listSshAliases() {
  const config = path.join(os.homedir(), '.ssh', 'config')
  const parsed = await readSshConfigFile(config, 0, new Set())
  const aliases = []
  const seen = new Set()
  for (const row of parsed) {
    if (row.type !== 'host') continue
    for (const alias of row.values) {
      if (!alias || /[*?!]/.test(alias) || !SAFE_ALIAS.test(alias) || seen.has(alias)) continue
      seen.add(alias)
      aliases.push(alias)
      if (aliases.length >= 80) return aliases
    }
  }
  return aliases
}

export async function resolveSshCandidate(alias) {
  const fallback = { alias, hostname: alias, user: os.userInfo().username, port: 22 }
  const result = await runProcess(SSH_BIN, ['-G', '-o', 'BatchMode=yes', alias], { timeoutMs: 5000, maxOutputBytes: 120_000 })
  if (result.code !== 0) return fallback
  const values = {}
  for (const line of result.stdout.split('\n')) {
    const idx = line.indexOf(' ')
    if (idx < 1) continue
    const key = line.slice(0, idx)
    const val = line.slice(idx + 1).trim()
    if (['hostname', 'user', 'port'].includes(key) && !(key in values)) values[key] = val
  }
  return {
    alias,
    hostname: values.hostname || fallback.hostname,
    user: values.user || fallback.user,
    port: Number(values.port) || 22,
  }
}

export async function listSshCandidates() {
  const aliases = await listSshAliases()
  const out = []
  // Resolve sequentially: ssh -G is cheap, and this avoids a burst of processes.
  for (const alias of aliases) out.push(await resolveSshCandidate(alias))
  return out
}

export function explainSshFailure(result) {
  if (!result) return 'SSH 执行失败'
  if (result.code === 86 || /SMART_AUDIT_PRIVILEGE_REQUIRED/.test(result.stderr || '')) {
    return '节点需要 root 或免密 sudo 才能执行此操作（未修改任何配置）'
  }
  if (result.timedOut) return 'SSH 执行超时，已终止远端命令'
  const stderr = String(result.stderr || '')
  if (/Permission denied|publickey/i.test(stderr)) return 'SSH 密钥认证失败，请检查 ~/.ssh/config 与密钥/agent'
  if (/Host key verification failed|REMOTE HOST IDENTIFICATION HAS CHANGED/i.test(stderr)) return 'SSH 主机指纹校验失败，请先手工确认目标主机'
  if (/Could not resolve hostname/i.test(stderr)) return '无法解析 SSH 主机名'
  if (/Connection refused/i.test(stderr)) return 'SSH 连接被拒绝'
  if (/Connection timed out|Operation timed out|No route to host/i.test(stderr)) return '无法连接 SSH 主机或网络超时'
  if (/No such file or directory/i.test(stderr)) return '节点缺少预期命令（例如 python3），请先准备轻量依赖'
  const tail = stderr.trim().split('\n').slice(-2).join(' · ').slice(0, 240)
  return tail ? `SSH 执行失败：${tail}` : `SSH 执行失败（退出码 ${result.code}）`
}
