# DSH 智巡（DSH Smart Audit）

**在 DeepSeek Harness 里，用 AI 辅助完成 Linux 服务器的安全巡检与人工确认修复。**

DSH 智巡是一个 DSH 插件：从 DSH 侧边栏打开工作台，通过 SSH 接入你已有的 Linux 服务器，持续回答三个问题——**现在有什么风险、为什么、下一步怎么处理**。巡检只读、不驻留代理；所有变更都要你明确审批。

![DSH 智巡首页界面示意（演示数据，不含真实主机信息）](docs/screenshots/home-demo.png)

> 配图为界面示意图，主机名、统计与 AI 文案均为演示数据。插件显示名称、包名与仓库目录已统一为 **DSH 智巡 / DSH Smart Audit / dsh-smart-audit**；既有本地数据会在升级时自动迁移。

## 它能做什么

- **多发行版 Linux 巡检**：通过 `~/.ssh/config` 添加主机，接入前做只读预检；只巡检你明确纳管的节点。支持系统资源、内核/发行版、端口、系统服务、软件包清单与可升级项等事实采集。
- **系统包与组件漏洞**：匹配发行版安全公告与可用更新提示（OSV、debsecan、Ubuntu USN 等），并覆盖应用组件——Maven JAR/WAR、npm、PyPI、Composer（Packagist）、Go modules、RubyGems、NuGet。按实际部署的生态与运行时动态确定查询范围，并明确标出无数据源的覆盖缺口，不猜测 CVE。
- **安全基线与攻击面**：内置只读基线策略（required / recommended）覆盖 SSH 空密码与 root 直登、空密码账户/非 root UID 0、SSH 密码认证与 X11 转发、防火墙状态、通配地址上的高风险服务；同时提供 Lynis 基线（可用时）、登录异常、Web 攻击日志线索与可选 YARA/rkhunter 检查。
- **AI 辅助，但只做建议**：按需调用你当前配置的 DSH 默认模型，进行风险研判、批量修复排序，以及组件归类与策略开关草稿。AI 只读脱敏摘要，结果仅供建议；策略草稿必须由你点击应用，AI 不能执行命令、不能修改节点或批准修复。
- **人工审批的安全修复**：对支持的包后端（apt / dnf / apk）生成待审批方案，展示版本变化、随升级新增的依赖、影响与回滚说明；执行前重新模拟，执行后自动复扫验证并提示是否需要重启服务或主机。内核等 meta 包升级所需的新 ABI 依赖会被明确列出并纳入方案；无关新增包、卸载/替换及过大的新增依赖集合会被拦截。另有可回滚的 sysctl 加固。**不会自动重启，也不会自动回滚软件包。**
- **主动巡检与记录**：支持手动快速/标准/深度扫描与定时巡检；发现项、任务历史和修复记录均支持筛选与分页，可标记已知晓并保留审计轨迹。

## 快速开始

1. 在 DSH 的插件管理中安装并启用本插件，然后从侧边栏打开 **DSH 智巡**。
2. 在 **节点** 页从 `~/.ssh/config` 候选中接入主机；预检会说明发行版/版本是否受支持。
3. 按需点击 **准备轻量依赖**（可选安装 python3、lynis、yara、rkhunter 等，不安装常驻代理）；首次使用建议先跑一次标准扫描。
4. 在 **发现项** 中筛选并查看证据与建议；支持自动修复的项目可生成方案，也可以选择只作为人工处理指引。
5. 在 **修复记录** 中核对方案、版本变化与回滚说明，勾选确认后执行。执行完成后插件会自动复扫；如提示需要重启主机，请在合适的时间窗自行安排重启。
6. 如需 AI 研判/排序/扩展建议，在 AI 设置中阅读并同意数据说明后使用；可随时撤回同意。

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
- 无报告导出/剪贴板导出功能；AI 设置与后端提示目前仅提供中文，英文界面文案已提供但后端提示仍为中文。
- 不提供漏洞利用验证、口令猜测、端口/网络攻击扫描或自动封禁来源 IP。

## 许可证

本项目原创代码与文档采用 **MIT License**，见 [LICENSE](LICENSE)。

`rules/yara/` 下包含来自 [Yara-Rules/rules](https://github.com/Yara-Rules/rules) 的第三方 YARA 规则，仍按 **GPL-2.0** 分发，不属于 MIT 许可范围；来源和许可证说明见 [NOTICE](NOTICE)、[rules/yara/SOURCE.txt](rules/yara/SOURCE.txt) 与 [rules/yara/LICENSE-Yara-Rules.txt](rules/yara/LICENSE-Yara-Rules.txt)。

## 开发

```bash
node --test test/*.test.mjs   # 运行自动化测试
```

源码结构：`lib/`（Host 服务、扫描器与数据源、客户端 UI）、`scripts/`（节点端 Python 采集与日志脚本）、`rules/`（YARA 规则）、`locale/`（插件展示元数据）、`docs/`（详情页、数据契约与数据流文档）。
