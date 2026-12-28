# DSH 智巡（DSH Smart Audit）

**简体中文** | [English](README.en.md)

![License: MIT](https://img.shields.io/badge/License-MIT-2ea44f.svg)
![Agentless: SSH only](https://img.shields.io/badge/Agentless-SSH%20only-12324A.svg)
![Linux: Tier 1 & Tier 2](https://img.shields.io/badge/Linux-Tier%201%20%26%202-17a39a.svg)
![DSH Plugin](https://img.shields.io/badge/DSH-Plugin-0b5fff.svg)

**零代理、零侵入、AI 辅助研判的 Linux 安全巡检与可控修复工作台。**

直接复用你本机的 `~/.ssh/config`，在 DeepSeek Harness 侧边栏里随时给 Linux 服务器做“全身体检”——**揪出真实风险、让 AI 排好优先级、经你审批后精准修复并自动复扫**。

> **不装常驻 Agent · 敏感信息不进 AI · 大模型零执行权 · 绝不偷偷重启服务器**

![DSH 智巡首页界面示意（演示数据，不含真实主机信息）](docs/screenshots/home-demo.png)
*注：界面中的主机名、统计与 AI 文案均为演示数据。*

---

## 为什么选择 DSH 智巡？

管理几台到几十台 Linux 服务器时，安全运维通常卡在三个尴尬的瞬间：

- **不想装重型安全 Agent**：既怕吃光服务器内存，又不想为了几台机器搭一整套 SIEM。
  → **DSH 智巡只走 SSH 临时流式采集，扫完即走，服务器零驻留。**
- **扫描器满屏报错，分不清轻重缓急**：`apt` 可更新列表动辄上百条，应用层的 JAR/npm 漏洞又完全盲区。
  → **系统包 + 7 大语言生态全覆盖，叠加权威威胁情报，缺口直接明说，绝不瞎猜 CVE。**
- **想用 AI 提效，又不敢把 root 权限交给大模型**：怕模型幻觉敲错命令，更怕服务器 IP 和日志外泄。
  → **AI 只读白名单脱敏摘要、只给建议和排序；任何变更都必须先预演模拟，再由你亲手审批。**

---

## 核心能力

### 1. 无代理全栈体检：从系统底层到应用依赖
复用 `~/.ssh/config` 一键纳管节点（接入前自动只读预检，绝不越界扫描），一次采集覆盖三层攻击面：
- **系统与安全基线**：CPU/内存/内核状态、监听端口与公网暴露的高危服务、防火墙状态、SSH 高危配置（空密码、root 直登、密码认证、X11 转发）、异常特权账户（空密码/非 root UID 0）。
- **系统包 + 7 大应用生态漏洞**：不仅查系统包（`apt` / `dnf` / `apk`），还按服务器实际部署的运行时，自动扫描 **Maven (JAR/WAR)、npm、PyPI、Composer、Go modules、RubyGems、NuGet** 组件漏洞。
- **进阶取证与入侵线索（可选）**：自动接入 Lynis 基线（可用时），提取异常登录与 Web 攻击日志线索，并支持按需调用 YARA / rkhunter 检查。

### 2. 真情报、零幻觉：知道自己查了什么，也坦白哪里查不到
- 结合发行版安全公告与 **OSV、debsecan、Ubuntu USN、CISA KEV、FIRST EPSS** 等真实数据源，帮你从成百上千条常规更新里，直接拎出“真正高危且可修复”的项。
- 对暂无数据源覆盖的发行版或生态，**明确标出覆盖缺口**——宁可留白，绝不靠猜造假 CVE。

### 3. 只动脑、不动手的脱敏 AI 助手
- **按需调用，不主动上传**：仅在你点击「研判 / 批量修复排序 / 组件归类 / 策略草稿」时，调用 DSH 当前默认模型。
- **严格的隐私白名单**：主机名、IP、用户名、文件路径、原始日志、配置原文与凭证**全部留在本地/节点**，AI 只能看到脱敏后的结构化摘要。
- **人机边界锁死**：AI 不能执行任何命令、不能修改节点，连生成的策略草稿也必须由你点击应用。

### 4. 外科手术式修复：先模拟、再审批、后复扫
- **透明的待审批方案**：针对 `apt` / `dnf` / `apk` 生成修复方案，提前列清版本变化、随升级引入的新增依赖、影响范围与回滚说明。
- **防爆护栏与二次模拟**：执行前会重新模拟环境；准确纳入内核 meta 包升级所需的 ABI 依赖，同时**自动拦截无关新增包、意外卸载/替换及过大的依赖膨胀**。
- **安全加固与闭环验证**：内置支持一键回滚的 `sysctl` 安全加固；每次修复完成后**自动复扫验证**。需要重启服务或主机时仅做明确提醒，绝不擅自重启，也不会在后台偷偷回滚软件包。
- **定时巡检与审计闭环**：支持快速 / 标准 / 深度三档扫描与定时巡检，发现项支持「标记已知晓」，所有任务与修复动作均保留完整历史记录。

![DSH 智巡修复审批界面示意（演示数据，不含真实主机或漏洞信息）](docs/screenshots/remediation-demo.png)
*修复审批示意：先核对版本变化、影响与回滚说明，再由你确认执行；所有数据均为演示。*

---

## 安装

> npm 版本审核期间，推荐先从 GitHub Release 安装；npm 审核通过后也可以直接安装 npm 包。

需要 DSH `0.3.0-rc.4+` 或 `0.4.x`（当前已在 `0.4.0-rc.1` 验证）。

1. 下载预构建包 [dsh-smart-audit-0.4.6.tgz](https://github.com/shootyou/DSH-Smart-Audit/releases/download/v0.4.6/dsh-smart-audit-0.4.6.tgz)。
2. 在终端安装（把 `desktop` 换成你实际使用的 DSH profile；Web 部署通常使用 `web`）：

```bash
dsh plugin --profile desktop add ./dsh-smart-audit-0.4.6.tgz
```

也可以直接从固定 commit 安装：

```bash
dsh plugin --profile desktop add github:shootyou/DSH-Smart-Audit#v0.4.6
```

安装后在 DSH 插件管理中启用 **DSH 智巡**，从侧边栏打开工作台。

---

## 3 分钟跑通第一次巡检

1. **安装插件**：按上方「安装」启用 **DSH 智巡**，从侧边栏打开工作台。
2. **纳管主机**：进入「节点」页，直接从 `~/.ssh/config` 勾选目标服务器，只读预检会自动确认发行版兼容性。
3. **启动扫描**：*(可选)* 点击「准备轻量依赖」按需补充 `python3` / `lynis` / `yara` 等工具（不装常驻代理），随后跑一次**标准扫描**。
4. **AI 划重点**：*(可选)* 在 AI 设置中确认脱敏说明后，一键让 AI 对发现项做风险归因与批量修复排序（随时可撤回同意）。
5. **审批与验证**：在「修复记录」核对版本变化与回滚说明，勾选确认后执行；修复后插件自动复扫，如需重启主机由你自行安排业务时间窗。

---

## 支持范围

| 层级 | 发行版 | 说明 |
| --- | --- | --- |
| Tier 1 | Ubuntu 22.04 / 24.04 / 26.04 LTS、Debian 12 / 13、RHEL / Rocky Linux / AlmaLinux 9 / 10 | 完整只读巡检 + 漏洞匹配 + 经审批的 apt/dnf 修复 |
| Tier 2 | RHEL 8、CentOS Stream 9/10、Fedora、SUSE / openSUSE、Alpine、openEuler、Anolis、Kylin V10、UOS / Deepin | 尽力支持；Alpine 支持经审批的 apk 修复；SUSE/openSUSE 仅只读与可用更新提示；部分系统仅提供可用更新提示；UOS/Deepin 暂无系统包漏洞引擎 |
| 不支持 | Windows、macOS、BSD 主机，以及列表外的其他发行版 | 预检会拒绝并给出原因，不会纳入巡检 |

- 定时巡检只在 DSH 运行时触发。
- 本插件不安装常驻代理；除经你批准的修复写入备份/变更以及可选的轻量工具安装外，不会修改节点。

## 数据、隐私与 AI 边界

- **采集在节点上临时运行**：采集脚本通过 SSH 输入流执行，原始日志与配置不离开节点；回传的是有界的聚合结果与结构化证据。
- **AI 仅按需调用**：只在你点击 AI 操作（研判、排序或扩展建议）时，向 DSH 当前默认模型发送白名单字段（如 OS/平台、资源摘要、端口号、组件名称/版本/生态、脱敏后的发现项文本）；不发送主机名/别名、IP、用户名、路径、原始日志、配置原文或凭证。需先同意，模型返回只作为建议，人工确认才会应用。
- **对外查询**：仅按需查询 OSV.dev、Ubuntu Security Notices、endoflife.date、CISA KEV、FIRST EPSS；公网来源 IP 的地理提示使用 ipwho.is（内网/保留地址不查询）。
- **本地数据**：保存在 `$DSH_HOME/smart-audit/`（节点策略、快照、修复/任务历史和已知晓）。停用插件即停止巡检；不删除已有本地数据。
- 完整的数据流与字段边界见 [docs/DATA_FLOWS.md](docs/DATA_FLOWS.md)，数据契约见 [docs/SCHEMA.md](docs/SCHEMA.md)。

## 已知限制

- 部分 Tier 2 发行版（RHEL 系真实主机、Fedora、SUSE/openSUSE、Alpine、国产衍生发行版）主要以夹具测试与实时数据源结构验证；在将此插件用于生产前，建议先在目标发行版的虚拟机中验证一次 dnf/apk 模拟与执行、OpenRC/系统服务采集及可选工具的可用性。
- SUSE/openSUSE 仅提供只读巡检与可用更新提示，不自动执行 zypper 修复；Fedora、CentOS Stream、openEuler、Anolis、Kylin 等使用可用更新提示而非逐条 CVE 公告；UOS/Deepin 暂无系统包漏洞引擎。
- 软件包升级不会自动回滚，需依赖包缓存、仓库旧版本或主机快照按方案中的回滚说明人工处理；sysctl 加固可在验证后从修复记录回滚。
- 无报告导出/剪贴板导出功能；AI 设置与后端提示目前仅提供中文，英文界面文案已提供，但后端提示与部分服务端生成的发现项文本仍为中文。
- 不提供漏洞利用验证、口令猜测、端口/网络攻击扫描或自动封禁来源 IP。

## 许可证

本项目原创代码与文档采用 **MIT License**，见 [LICENSE](LICENSE)。

`rules/yara/` 下包含来自 [Yara-Rules/rules](https://github.com/Yara-Rules/rules) 的第三方 YARA 规则，仍按 **GPL-2.0** 分发，不属于 MIT 许可范围；来源和许可证说明见 [NOTICE](NOTICE)、[rules/yara/SOURCE.txt](rules/yara/SOURCE.txt) 与 [rules/yara/LICENSE-Yara-Rules.txt](rules/yara/LICENSE-Yara-Rules.txt)。

## 双用途披露

本插件包含漏洞扫描、YARA WebShell 特征检测与经用户明确审批后执行的远程修复能力，属于 npm 双用途内容；已在 `package.json` 中声明 `contentPolicy.class = "dual-use"`，完整的能力边界、预期合法用途与安全控制见 [DISCLOSURE](DISCLOSURE)。

## 收录授权

本项目授权 [DSH Plugin](https://dsh-plugin.org/) 收录本仓库，并在该站展示插件信息。

This project authorizes [DSH Plugin](https://dsh-plugin.org/) to list this repository and display its plugin information.

## 开发

```bash
node --test test/*.test.mjs   # 运行自动化测试
```

源码结构：`lib/`（Host 服务、扫描器与数据源、客户端 UI）、`scripts/`（节点端 Python 采集与日志脚本）、`rules/`（YARA 规则）、`locale/`（插件展示元数据）、`docs/`（详情页、数据契约与数据流文档）。

<details>
<summary>升级与更名说明（旧版本用户阅读）</summary>

- 插件显示名称、包名与仓库目录已统一为 **DSH 智巡 / DSH Smart Audit / dsh-smart-audit**；插件安装与本地数据均做了自动迁移兼容。
- 从旧版本升级时，已有本地数据目录、节点与快照、修复方案、批次及已知晓记录会保留并自动迁移；历史节点上的旧备份路径和旧 `sysctl` 加固文件仍可兼容回滚。
- 新生成的修复方案使用新的备份目录与系统配置文件路径；已执行方案的升级前版本、回滚说明与备份记录不会被改写。

</details>
