/**
 * Small, deterministic allowlist of reversible kernel/network hardening knobs.
 * These are intentionally limited to settings whose effect is immediate,
 * readable via /proc/sys, and restorable from the saved original values.
 */
export const SYSCTL_CONTROLS = [
  {
    key: 'kernel.kptr_restrict', desired: '1', severity: 'low',
    title: '内核指针地址未对非特权用户隐藏',
    detail: 'kernel.kptr_restrict 为 0 时，非特权用户可能从日志或 /proc 中获取内核指针地址，降低内核漏洞利用难度。建议设为 1。',
  },
  {
    key: 'kernel.dmesg_restrict', desired: '1', severity: 'low',
    title: '内核日志未限制为仅特权用户可读',
    detail: 'kernel.dmesg_restrict 不为 1 时，普通用户可通过 dmesg 读取内核日志，可能泄露地址与设备信息。建议设为 1。',
  },
  {
    key: 'kernel.randomize_va_space', desired: '2', severity: 'medium',
    title: '内核地址空间布局随机化（ASLR）未完全启用',
    detail: 'kernel.randomize_va_space 建议为 2（完全随机化）。关闭或受限的 ASLR 会显著降低内存破坏类漏洞的利用难度。',
  },
  {
    key: 'net.ipv4.tcp_syncookies', desired: '1', severity: 'medium',
    title: 'TCP SYN Cookie 保护未启用',
    detail: 'net.ipv4.tcp_syncookies 建议为 1，用于缓解 SYN Flood 导致的 SYN 队列耗尽。',
  },
  {
    key: 'net.ipv4.conf.all.send_redirects', desired: '0', severity: 'low',
    title: 'IPv4 发送重定向未关闭',
    detail: 'net.ipv4.conf.all.send_redirects 建议为 0，避免主机向其他主机发送 ICMP 重定向（服务器通常不需要承担路由重定向职责）。',
  },
  {
    key: 'fs.protected_hardlinks', desired: '1', severity: 'low',
    title: '内核硬链接保护未开启',
    detail: 'fs.protected_hardlinks 建议为 1，防止普通用户通过硬链接访问受保护文件。',
  },
  {
    key: 'fs.protected_symlinks', desired: '1', severity: 'low',
    title: '内核符号链接保护未开启',
    detail: 'fs.protected_symlinks 建议为 1，降低符号链接跟随相关提权风险。',
  },
]

export function evaluateSysctlConfig(sysctl = {}) {
  const findings = []
  for (const control of SYSCTL_CONTROLS) {
    if (!Object.hasOwn(sysctl, control.key)) continue
    const current = String(sysctl[control.key]).trim()
    if (current === control.desired) continue
    findings.push({
      engine: 'config',
      category: 'configuration',
      severity: control.severity,
      fingerprint: `config|sysctl|${control.key}`,
      title: `系统加固：${control.title}`,
      detail: control.detail,
      evidence: `${control.key} 当前值 ${current}，建议值 ${control.desired}`,
      links: [{ label: 'Linux kernel sysctl 文档', url: 'https://docs.kernel.org/admin-guide/sysctl/' }],
      remediation: {
        kind: 'sysctl', setting: control.key, desired: control.desired, current,
      },
    })
  }
  return findings
}
