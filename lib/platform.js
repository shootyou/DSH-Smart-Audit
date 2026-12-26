/**
 * Linux distribution / package-manager platform layer (0.4.0 WP1).
 *
 * The control plane derives everything distro-specific from `/etc/os-release`
 * facts collected on the node. This module is the single source of truth for
 * support tiers (roadmap section 3), the package manager and the available
 * vulnerability / remediation capabilities. Features that are not implemented
 * yet report an explicit reason instead of silently producing empty results.
 */
import { runSsh, explainSshFailure, shellQuote } from './ssh.js'

export const SUPPORT_TIERS = Object.freeze({ tier1: 'tier1', tier2: 'tier2', unsupported: 'unsupported' })
export const SUPPORT_TIER_LABELS = Object.freeze({
  tier1: 'Tier 1 · 完整支持',
  tier2: 'Tier 2 · 尽力支持',
  unsupported: '不支持',
})

/** Vulnerability engines implemented in this build. Grows per milestone. */
export const IMPLEMENTED_VULN_ENGINES = new Set(['osv-usn', 'debsecan', 'rpm', 'suse', 'alpine'])
/** Package-manager remediation backends implemented in this build. */
export const IMPLEMENTED_REMEDIATION_MANAGERS = new Set(['apt', 'dnf', 'apk'])

const MANAGER_BY_FAMILY = { debian: 'apt', rhel: 'dnf', suse: 'zypper', alpine: 'apk', arch: 'pacman' }
const INIT_BY_FAMILY = { debian: 'systemd', rhel: 'systemd', suse: 'systemd', alpine: 'openrc', arch: 'systemd' }
const VULN_ENGINE_BY_FAMILY = { debian: null, rhel: 'rpm', suse: 'suse', alpine: 'alpine', arch: null }

const RHEL_IDS = new Set(['rhel', 'redhat', 'rocky', 'almalinux', 'centos', 'fedora', 'openeuler', 'anolis', 'kylin', 'oracle'])
const DEBIAN_IDS = new Set(['debian', 'ubuntu', 'linuxmint', 'deepin', 'uos', 'uniontechos', 'kali', 'raspbian'])
const SUSE_IDS = new Set(['sles', 'sled', 'opensuse', 'opensuse-leap', 'opensuse-tumbleweed', 'suse'])
const ARCH_IDS = new Set(['arch', 'manjaro', 'endeavouros'])

export function parseOsRelease(text) {
  const data = {}
  for (const rawLine of String(text || '').split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith('#') || !line.includes('=')) continue
    const idx = line.indexOf('=')
    const key = line.slice(0, idx).trim()
    let value = line.slice(idx + 1).trim()
    if (value.length >= 2 && value[0] === value[value.length - 1] && (value[0] === '"' || value[0] === "'")) {
      value = value.slice(1, -1)
    }
    data[key] = value
  }
  return {
    id: String(data.ID || 'unknown').toLowerCase(),
    like: String(data.ID_LIKE || '').toLowerCase(),
    versionId: String(data.VERSION_ID || ''),
    codename: data.VERSION_CODENAME || data.UBUNTU_CODENAME || '',
    prettyName: data.PRETTY_NAME || 'Unknown Linux',
    name: data.NAME || '',
  }
}

function versionParts(versionId) {
  const m = String(versionId || '').match(/^(\d+)(?:\.(\d+))?/)
  if (!m) return { major: null, minor: null }
  return { major: Number(m[1]), minor: m[2] === undefined ? null : Number(m[2]) }
}

function numericVersion(versionId) {
  const m = String(versionId || '').match(/(\d+)(?:\.(\d+))?/)
  if (!m) return { major: null, minor: null }
  return { major: Number(m[1]), minor: m[2] === undefined ? null : Number(m[2]) }
}

function resolveFamily(id, likeList) {
  if (DEBIAN_IDS.has(id)) return 'debian'
  if (RHEL_IDS.has(id)) return 'rhel'
  if (SUSE_IDS.has(id)) return 'suse'
  if (ARCH_IDS.has(id)) return 'arch'
  if (id === 'alpine') return 'alpine'
  // Fall back to ID_LIKE for unlisted derivatives.
  if (likeList.some((v) => DEBIAN_IDS.has(v))) return 'debian'
  if (likeList.some((v) => RHEL_IDS.has(v))) return 'rhel'
  if (likeList.some((v) => SUSE_IDS.has(v))) return 'suse'
  if (likeList.includes('alpine')) return 'alpine'
  if (likeList.some((v) => ARCH_IDS.has(v))) return 'arch'
  return 'unknown'
}

function classify(id, family, versionId, name) {
  const label = name || id
  const { major, minor } = versionParts(versionId)
  const versionLabel = versionId ? `${id} ${versionId}` : id
  const unsupported = (reason) => ({ tier: SUPPORT_TIERS.unsupported, reason })
  const tier2 = (reason = '') => ({ tier: SUPPORT_TIERS.tier2, reason })
  const tier1 = (reason = '') => ({ tier: SUPPORT_TIERS.tier1, reason })

  if (id === 'ubuntu') {
    if (['22.04', '24.04', '26.04'].includes(String(versionId))) return tier1()
    return unsupported(`Ubuntu ${versionId || '(未知版本)'} 不在 0.4.0 支持范围（仅 22.04 / 24.04 / 26.04 LTS）`)
  }
  if (id === 'debian') {
    if (['12', '13'].includes(String(major))) return tier1()
    return unsupported(`Debian ${versionId || '(未知版本)'} 不在 0.4.0 支持范围（仅 12 / 13）`)
  }
  if (id === 'rhel' || id === 'redhat' || id === 'rocky' || id === 'almalinux') {
    if (major === 9 || major === 10) return tier1()
    if (major === 8) return tier2('RHEL 8 系为 Tier 2：旧版 Python/dnf 环境，能力按实测为准')
    return unsupported(`${label} ${versionId || ''} 不在 0.4.0 支持范围（仅 RHEL 兼容系 8 / 9 / 10）`)
  }
  if (id === 'centos') {
    if ((major === 9 || major === 10) && /stream/i.test(label)) return tier2('CentOS Stream 为 Tier 2 尽力支持')
    return unsupported(`${label} ${versionId || ''} 已 EOL 或不在支持范围（仅 CentOS Stream 9 / 10 尽力支持）`)
  }
  if (id === 'fedora') {
    if (major !== null && major >= 41) return tier2('Fedora 为 Tier 2 尽力支持（数据源以调研结论为准）')
    return unsupported(`Fedora ${versionId || ''} 过旧或不在支持范围（仅当前受支持版本，Tier 2）`)
  }
  if (id === 'openeuler') {
    if (String(versionId).startsWith('22.03') || String(versionId).startsWith('24.03')) return tier2('openEuler LTS 为 Tier 2 尽力支持（dnf 后端）')
    return unsupported(`openEuler ${versionId || ''} 不在 0.4.0 支持范围（仅 22.03 / 24.03 LTS，Tier 2）`)
  }
  if (id === 'anolis') {
    if (major === 8 || major === 23) return tier2('Anolis OS 为 Tier 2 尽力支持（dnf 后端）')
    return unsupported(`Anolis ${versionId || ''} 不在 0.4.0 支持范围（仅 8 / 23，Tier 2）`)
  }
  if (id === 'kylin') {
    const num = numericVersion(versionId)
    if (num.major === 10 || String(versionId).toUpperCase().startsWith('V10')) return tier2('银河麒麟 V10 为 Tier 2 尽力支持（dnf 后端）')
    return unsupported(`Kylin ${versionId || ''} 不在 0.4.0 支持范围（仅 V10，Tier 2）`)
  }
  if (id === 'uos' || id === 'uniontechos' || id === 'deepin') {
    return tier2('UOS / Deepin 为 Tier 2 尽力支持（apt 后端）')
  }
  if (id === 'sles' || id === 'sled' || id === 'suse') {
    if (major === 15 || major === 16) return tier2('SUSE Linux Enterprise 为 Tier 2 尽力支持（需要可用的订阅仓库）')
    return unsupported(`SUSE Linux Enterprise ${versionId || ''} 不在 0.4.0 支持范围（仅 15 / 16，Tier 2）`)
  }
  if (id === 'opensuse-leap' || id === 'opensuse') {
    if (id === 'opensuse-leap' || String(name).toLowerCase().includes('leap')) {
      return tier2('openSUSE Leap 为 Tier 2 尽力支持')
    }
    return unsupported('openSUSE Tumbleweed 为滚动发行版，不在 0.4.0 自动修复支持范围')
  }
  if (id === 'opensuse-tumbleweed') return unsupported('openSUSE Tumbleweed 为滚动发行版，不在 0.4.0 自动修复支持范围')
  if (id === 'alpine') {
    if (major === 3 && minor !== null && minor >= 21 && minor <= 25) return tier2('Alpine Linux 为 Tier 2 尽力支持（OpenRC，非 systemd；需准备 bash/python3）')
    return unsupported(`Alpine ${versionId || ''} 不在 0.4.0 支持范围（仅 3.21–3.25，Tier 2）`)
  }
  if (family === 'arch') return unsupported('Arch / Manjaro 等滚动发行版不在 0.4.0 自动修复支持范围')
  return unsupported(`未识别的发行版 ${label} ${versionId || ''}：不在 0.4.0 支持矩阵内`)
}

/**
 * Resolve a node's platform from its collected os-release facts.
 * Accepts facts.os directly (the shape stored in snapshots).
 */
export function detectPlatform(os = {}) {
  const id = String(os?.id || 'unknown').toLowerCase()
  const likeList = String(os?.like || '').toLowerCase().split(/\s+/).filter(Boolean)
  const versionId = String(os?.versionId || '')
  const family = resolveFamily(id, likeList)
  const manager = MANAGER_BY_FAMILY[family] || null
  const init = INIT_BY_FAMILY[family] || null
  const classified = classify(id, family, versionId, os?.name || '')
  const tier = classified.tier
  const supported = tier !== SUPPORT_TIERS.unsupported

  let vulnEngine = null
  if (id === 'ubuntu') vulnEngine = 'osv-usn'
  else if (id === 'debian') vulnEngine = 'debsecan'
  else if (family === 'debian') vulnEngine = null // unlisted Debian derivatives: no distro engine promise
  else vulnEngine = VULN_ENGINE_BY_FAMILY[family] || null

  const vulnImplemented = Boolean(supported && vulnEngine && IMPLEMENTED_VULN_ENGINES.has(vulnEngine))
  let vulnCoverage = 'none'
  if (vulnImplemented) {
    if (vulnEngine === 'rpm') {
      const major = Number.parseInt(versionId.split('.')[0], 10)
      const hasAdvisories = (['rhel', 'redhat', 'rocky', 'almalinux'].includes(id) && major >= 8 && major <= 10)
      vulnCoverage = hasAdvisories ? 'advisory' : 'update-only'
    } else if (vulnEngine === 'alpine') {
      vulnCoverage = 'advisory'
    } else if (vulnEngine === 'suse') {
      vulnCoverage = 'update-only'
    } else {
      vulnCoverage = 'advisory'
    }
  }
  const remediationImplemented = Boolean(supported && manager && IMPLEMENTED_REMEDIATION_MANAGERS.has(manager))
  const limitations = []
  if (tier === SUPPORT_TIERS.tier2) {
    if (family === 'alpine') limitations.push('非 systemd（OpenRC）：部分 systemd 专属采集/重启提示不适用')
    if (family === 'rhel' && id === 'rhel' && versionId.startsWith('8')) limitations.push('RHEL 8 较旧的 Python/dnf 环境')
    if (id === 'uos' || id === 'deepin') limitations.push('国产衍生发行版的漏洞数据源暂未逐一接入，修复按 apt 尽力支持')
    if (family === 'suse') limitations.push('0.4.0 对 SUSE/openSUSE 仅提供只读巡检与可用更新提示，不自动执行 zypper 修复')
    if (family === 'rhel' && ['openeuler', 'anolis', 'kylin', 'centos', 'fedora'].includes(id)) limitations.push('漏洞数据源以各自公告/OSV 为准，覆盖不足时会明确标注')
  }

  let vulnReason = ''
  if (!vulnImplemented) {
    if (!supported) vulnReason = '当前发行版不在支持矩阵，系统包漏洞匹配与自动修复不可用'
    else if (!vulnEngine) vulnReason = '当前发行版没有可用的系统包漏洞数据源（仅组件/运行时漏洞覆盖）'
    else vulnReason = `该发行版的系统包漏洞引擎（${vulnEngine}）尚未在此构建中接入`
  }

  return {
    id,
    name: os?.name || '',
    prettyName: os?.prettyName || '',
    versionId,
    codename: os?.codename || '',
    family,
    manager,
    init,
    supportTier: tier,
    supportLabel: SUPPORT_TIER_LABELS[tier],
    supportReason: tier === SUPPORT_TIERS.unsupported ? (classified.reason || '') : '',
    supportNote: tier === SUPPORT_TIERS.unsupported ? '' : (classified.reason || ''),
    limitations,
    vulnEngine,
    vulnEngineImplemented: vulnImplemented,
    vulnCoverage,
    vulnReason,
    remediation: {
      package: remediationImplemented,
      packageReason: remediationImplemented ? '' : (supported ? `该发行版的软件包修复后端（${manager || '未知'}）尚未在此构建中接入` : '当前发行版不在支持矩阵，自动修复不可用'),
      sysctl: Boolean(supported),
    },
    capabilities: {
      facts: true,
      vuln: vulnImplemented,
      packageRemediation: remediationImplemented,
      sysctlRemediation: Boolean(supported),
    },
  }
}

export function isSupportedLinux(platform) {
  return Boolean(platform && platform.supportTier !== SUPPORT_TIERS.unsupported)
}

const PROBE_SCRIPT = "printf 'kernel=%s\\n' \"$(uname -s 2>/dev/null || echo unknown)\"; for f in /etc/os-release /usr/lib/os-release; do if [ -r \"$f\" ]; then cat \"$f\"; break; fi; done"

/**
 * Lightweight read-only preflight over SSH used before enrolling a host.
 * Returns { ok, supported, kernel, platform, reason, error }.
 * Network/auth failures are reported as ok:false so callers can decide
 * whether to allow enrolment now and confirm at first scan.
 */
export async function probeHostPlatform(alias, options = {}) {
  const runner = typeof options.runSsh === 'function' ? options.runSsh : runSsh
  let result
  try {
    result = await runner(alias, `sh -c ${shellQuote(PROBE_SCRIPT)}`, {
      timeoutMs: options.timeoutMs ?? 15_000,
      maxOutputBytes: 64 * 1024,
      signal: options.signal,
    })
  } catch (error) {
    return { ok: false, supported: false, reason: '无法预检节点类型', error: error?.message || String(error) }
  }
  if (!result || result.code !== 0) {
    return {
      ok: false,
      supported: false,
      reason: '无法预检节点类型（连接失败或需要认证）',
      error: result ? explainSshFailure(result) : 'SSH 预检失败',
      sshResult: result || null,
    }
  }
  const text = String(result.stdout || '')
  const kernelMatch = text.match(/^kernel=(.+)$/m)
  const kernel = kernelMatch ? kernelMatch[1].trim() : 'unknown'
  if (kernel !== 'Linux') {
    return {
      ok: true,
      supported: false,
      kernel,
      platform: null,
      reason: `仅支持 Linux 服务器节点（检测到 ${kernel === 'unknown' ? '非 Linux 内核' : kernel}；Windows/macOS/BSD 暂不支持）`,
    }
  }
  const os = parseOsRelease(text.replace(/^kernel=.*$/m, ''))
  if (!os.id || os.id === 'unknown') {
    return { ok: true, supported: false, kernel, platform: null, os, reason: '无法读取 /etc/os-release，无法确认受支持的 Linux 发行版' }
  }
  const platform = detectPlatform(os)
  if (platform.supportTier === SUPPORT_TIERS.unsupported) {
    return { ok: true, supported: false, kernel, platform, os, reason: `节点系统不在 0.4.0 支持矩阵：${platform.supportReason}` }
  }
  return { ok: true, supported: true, kernel, platform, os }
}

/** Public-safe summary stored on nodes / shown in overview. */
export function platformSummary(platform) {
  if (!platform) return null
  return {
    id: platform.id,
    prettyName: platform.prettyName,
    versionId: platform.versionId,
    family: platform.family,
    manager: platform.manager,
    init: platform.init,
    supportTier: platform.supportTier,
    supportLabel: platform.supportLabel,
    supportReason: platform.supportReason,
    supportNote: platform.supportNote || '',
    limitations: platform.limitations,
    vulnEngine: platform.vulnEngine,
    vulnEngineImplemented: platform.vulnEngineImplemented,
    vulnCoverage: platform.vulnCoverage,
    vulnReason: platform.vulnReason,
    remediation: platform.remediation,
    capabilities: platform.capabilities,
  }
}
