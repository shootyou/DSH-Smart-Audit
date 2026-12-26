/**
 * Built-in security baseline policy pack v1 (0.4.0, WP9 N2).
 *
 * Read-only and deliberately cheap: reuses facts already collected by
 * `collect.py` (sshd -T effective config, accounts summary, firewall state,
 * listening ports). It never changes sshd, firewall rules or accounts; the
 * remediation field is `manual` guidance. OS package vulnerabilities, sysctl
 * allow-list deviations, component CVEs, runtime lifecycle and Lynis findings
 * come from their existing engines and are mapped to policy IDs by
 * `lib/policies.js`.
 */
import { POLICY_BY_ID } from './policies.js'

const HIGH_RISK_PORTS = {
  1433: 'Microsoft SQL Server',
  1521: 'Oracle Database',
  2181: 'ZooKeeper',
  2375: 'Docker API（明文）',
  2376: 'Docker API（TLS）',
  3306: 'MySQL / MariaDB',
  5432: 'PostgreSQL',
  5672: 'RabbitMQ AMQP',
  6379: 'Redis',
  7001: 'WebLogic',
  9092: 'Kafka',
  9200: 'Elasticsearch / OpenSearch HTTP',
  9300: 'Elasticsearch / OpenSearch transport',
  11211: 'Memcached',
  15672: 'RabbitMQ 管理界面',
  27017: 'MongoDB',
}

function policyFinding(policyId, baselineKey, fields) {
  const def = POLICY_BY_ID[policyId]
  if (!def) throw new Error(`unknown policy: ${policyId}`)
  return {
    engine: 'policy',
    category: def.category,
    policyId: def.id,
    policyVersion: def.version,
    level: def.level,
    remediationClass: 'manual',
    baselineKey,
    ...fields,
    remediation: {
      kind: 'manual',
      reason: fields.remediationReason || '基线加固项需要结合业务评估后人工处理；本版本不自动修改该配置。',
    },
  }
}

function sshValue(sshd, key) {
  const effective = sshd?.effective
  if (!effective || typeof effective !== 'object') return null
  const raw = effective[key]
  if (raw === undefined || raw === null) return null
  return String(raw).trim().toLowerCase()
}

function listPreview(names, limit = 5) {
  const list = Array.isArray(names) ? names.filter((x) => typeof x === 'string' && x) : []
  if (list.length === 0) return { count: 0, text: '' }
  return { count: list.length, text: list.slice(0, limit).join('、') + (list.length > limit ? ` 等 ${list.length} 个` : '') }
}

/**
 * Evaluate facts-only baseline policies. Returns [] when the related facts
 * are absent (e.g. sshd -T unavailable) — absence of evidence is never
 * reported as compliance or as a finding.
 */
export function evaluateBaselinePolicies(facts) {
  const findings = []
  const sshd = facts?.sshd
  const emptyPasswords = sshValue(sshd, 'permitemptypasswords')
  if (emptyPasswords === 'yes') {
    findings.push(policyFinding('base.ssh-empty-password', 'ssh-empty-password', {
      severity: 'high',
      severityBasis: '按 sshd 生效配置判定',
      fingerprint: 'policy|ssh|empty-password',
      title: 'SSH 允许空密码登录（PermitEmptyPasswords yes）',
      detail: '当前生效的 sshd 配置允许空密码账户通过 SSH 登录。建议改为 no，并确认所有可登录账户均设置了强密码或仅允许密钥认证。',
      evidence: 'sshd -T：permitemptypasswords yes',
      links: [{ label: 'OpenSSH sshd_config 文档', url: 'https://man.openbsd.org/sshd_config#PermitEmptyPasswords' }],
    }))
  }
  const rootLogin = sshValue(sshd, 'permitrootlogin')
  if (rootLogin === 'yes') {
    findings.push(policyFinding('base.ssh-root-login', 'ssh-root-login', {
      severity: 'medium',
      severityBasis: '按 sshd 生效配置判定',
      fingerprint: 'policy|ssh|root-login',
      title: 'SSH 允许 root 直接登录（PermitRootLogin yes）',
      detail: '当前生效的 sshd 配置允许 root 使用任意已启用方式直接登录。建议改为 prohibit-password，或仅允许经跳板机/受限网络的密钥登录，并保留普通运维账户用于日常操作。',
      evidence: 'sshd -T：permitrootlogin yes',
      links: [{ label: 'OpenSSH sshd_config 文档', url: 'https://man.openbsd.org/sshd_config#PermitRootLogin' }],
    }))
  }
  const passwordAuth = sshValue(sshd, 'passwordauthentication')
  if (passwordAuth === 'yes') {
    findings.push(policyFinding('base.ssh-password-auth', 'ssh-password-auth', {
      severity: 'low',
      severityBasis: '按 sshd 生效配置判定',
      fingerprint: 'policy|ssh|password-auth',
      title: 'SSH 仍允许密码认证（PasswordAuthentication yes）',
      detail: '当前生效的 sshd 配置允许密码认证。若已完成密钥/证书部署并验证可用，建议关闭密码认证以降低暴力破解与凭据泄露风险；属加固建议，可按业务需要暂时保留。',
      evidence: 'sshd -T：passwordauthentication yes',
      links: [{ label: 'OpenSSH sshd_config 文档', url: 'https://man.openbsd.org/sshd_config#PasswordAuthentication' }],
    }))
  }
  const x11 = sshValue(sshd, 'x11forwarding')
  if (x11 === 'yes') {
    findings.push(policyFinding('base.ssh-x11-forwarding', 'ssh-x11-forwarding', {
      severity: 'low',
      severityBasis: '按 sshd 生效配置判定',
      fingerprint: 'policy|ssh|x11-forwarding',
      title: 'SSH 开启了 X11 转发（X11Forwarding yes）',
      detail: '服务器通常不需要 X11 转发，建议设为 no 以减少不必要的图形转发面；属加固建议。',
      evidence: 'sshd -T：x11forwarding yes',
      links: [{ label: 'OpenSSH sshd_config 文档', url: 'https://man.openbsd.org/sshd_config#X11Forwarding' }],
    }))
  }

  const accounts = facts?.accounts
  if (accounts && typeof accounts === 'object') {
    const empty = listPreview(accounts.emptyPasswordAccounts)
    if (empty.count > 0) {
      findings.push(policyFinding('base.accounts-weak', 'accounts-weak', {
        severity: 'high',
        severityBasis: '按 /etc/passwd 密码字段判定',
        fingerprint: 'policy|accounts|empty-password',
        title: `发现 ${empty.count} 个空密码账户`,
        detail: '以下账户在 /etc/passwd 中的密码字段为空，可能无需密码即可本地登录或通过启用的认证方式登录。请立即为其设置强密码、锁定账户或删除不再需要的账户。',
        evidence: `空密码账户：${empty.text}`,
        remediationReason: '账户与认证方式属于业务敏感配置，本版本只提示不自动锁定或改密。',
      }))
    }
    const nonRootUid0 = listPreview(accounts.uidZeroNonRootAccounts)
    if (nonRootUid0.count > 0) {
      findings.push(policyFinding('base.accounts-weak', 'accounts-weak', {
        severity: 'high',
        severityBasis: '按 /etc/passwd UID 字段判定',
        fingerprint: 'policy|accounts|nonroot-uid0',
        title: `发现 ${nonRootUid0.count} 个非 root 的 UID 0 账户`,
        detail: '除 root 外存在 UID 为 0 的账户：这些账户拥有与 root 相同的文件访问权限，是常见的后门或配置残留。请核实来源并改为普通 UID 或禁用/删除。',
        evidence: `非 root 的 UID 0 账户：${nonRootUid0.text}`,
        remediationReason: '账户与权限调整属于业务敏感操作，本版本只提示不自动修改账户。',
      }))
    }
  }

  const firewall = facts?.firewall
  if (firewall && typeof firewall === 'object') {
    const active = ['active'].includes(String(firewall.ufw || '').toLowerCase())
      || ['active'].includes(String(firewall.firewalld || '').toLowerCase())
    if (!active) {
      findings.push(policyFinding('base.firewall', 'firewall', {
        severity: 'medium',
        severityBasis: '按主机防火墙状态判定',
        fingerprint: 'policy|firewall',
        title: '未检测到处于活动状态的主机防火墙',
        detail: 'ufw 与 firewalld 均未处于活动状态（或状态未知）。建议启用其中之一并按最小暴露面配置放行规则；如果网络层已有等效的云安全组/边界防火墙，请在评估后忽略本建议。',
        evidence: `ufw=${firewall.ufw || 'unknown'}，firewalld=${firewall.firewalld || 'unknown'}`,
        remediationReason: '防火墙规则变更可能导致管理连接中断，本版本只提示不自动修改。',
      }))
    }
  }

  const ports = Array.isArray(facts?.ports) ? facts.ports : []
  const exposedSeen = new Set()
  for (const entry of ports) {
    if (!entry || typeof entry !== 'object') continue
    const port = Number(entry.port)
    const label = HIGH_RISK_PORTS[port]
    if (!label) continue
    const address = String(entry.address || '').trim()
    const isWildcard = address === '0.0.0.0' || address === '::' || address === '*' || address === '[::]' || address === '::0'
    if (!isWildcard) continue
    const proto = String(entry.protocol || '').toLowerCase()
    if (proto && proto.startsWith('udp') && entry.process !== 'sshd') {
      // Only TCP for these services; ignore UDP unless the same port is also TCP.
    }
    if (proto && proto.startsWith('udp')) continue
    const processName = String(entry.process || '未知进程')
    const key = `${port}|${processName}`
    if (exposedSeen.has(key)) continue
    exposedSeen.add(key)
    findings.push(policyFinding('base.exposed-services', 'exposed-services', {
      severity: 'medium',
      severityBasis: '按监听地址与端口识别',
      fingerprint: `policy|exposed|${port}|${processName}`,
      title: `高风险服务 ${label}（端口 ${port}）监听在所有地址`,
      detail: `${label} 正在 ${address}:${port} 上监听，可能对所有可达网络开放。建议限制监听地址为 127.0.0.1/内网，或在主机防火墙/云安全组中仅放行可信来源；若确需对公网提供服务，请确认已启用强认证与访问控制。`,
      evidence: `监听：${proto || 'tcp'} ${address}:${port}，进程：${processName}`,
      remediationReason: '限制服务监听地址或防火墙放行范围需要评估业务连通性，本版本只提示不自动修改。',
    }))
  }

  return findings
}
