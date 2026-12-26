// DSH Smart Audit — DSH Web client workbench.
//
// Styling uses only verified host semantic tokens (--dsw-alias-*, --dsw-radius-*,
// --dsw-shadow-*) so light and dark themes switch automatically.
window.__ModuleLoader__.load({
  id: 'dsh-smart-audit',
  factory: (require) => {
    const React = require('react')
    const { useCallback, useEffect, useMemo, useRef, useState } = React
    const h = React.createElement

    const PKG = 'dsh-smart-audit'
    const NS = 'smart-audit'
    const STYLE_ID = 'dsh-smart-audit-style'
    const API_PATH = '/api/smart-audit/rpc'
    // Neutral remediation helpers (0.4.0): new records use kind 'package' + manager;
    // legacy 'apt' records remain readable.
    function isPkgRemediation(rem) { return Boolean(rem) && (rem.kind === 'apt' || rem.kind === 'package') }
    function isSysctlRemediation(rem) { return Boolean(rem) && rem.kind === 'sysctl' }
    function isAutoRemediation(rem) { return isPkgRemediation(rem) || isSysctlRemediation(rem) }
    function remediationManagerOf(rem) { return (rem && rem.manager) || (rem && rem.kind === 'apt' ? 'apt' : null) }
    function planIsSysctl(plan) { return Boolean(plan) && plan.kind === 'sysctl' }

    const zh = {
      "meta.summary": "管理纳入监控的 Linux 服务器，执行基线、漏洞与恶意文件巡检，以及逐次人工确认的安全包升级。",
      "nav.label": "DSH 智巡",
      "app.title": "DSH 智巡",
      "app.subtitle": "通过 SSH 巡检已纳入监控的 Linux 节点；Mac 控制端不安装扫描程序。",
      "common.refresh": "刷新",
      "common.working": "正在处理…",
      "common.close": "关闭",
      "common.cancel": "取消",
      "common.loading": "加载中…",
      "common.retry": "重试",
      "common.back": "返回",
      "common.loadingFailed": "加载失败",
      "common.dismiss": "知道了",
      "common.pagination": "分页导航",
      "common.perPage": "每页显示",
      "common.prevPage": "上一页",
      "common.nextPage": "下一页",
      "common.pageN": "第 {n} 页",
      "common.pageInfo": "第 {page} / {pages} 页",
      "common.none": "无",
      "common.never": "从未",
      "common.emptyDash": "—",
      "common.active": "已启用",
      "common.inactive": "未启用",
      "common.installed": "已安装",
      "common.missing": "未安装",
      "common.unknown": "未知",
      "common.notInstalled": "未安装",
      "common.failed": "异常",
      "common.activating": "启动中",
      "tabs.overview": "节点总览",
      "tabs.findings": "风险发现",
      "tabs.jobs": "任务记录",
      "tabs.remediation": "修复记录",
      "totals.nodes": "监控节点",
      "totals.nodesSub": "已巡检 {scanned} 个",
      "totals.high": "高危及严重",
      "totals.highSub": "严重 {critical} · 高危 {high} · KEV {kev}",
      "totals.medium": "中等风险",
      "totals.mediumSub": "低危 {low} · 未知 {unknown}",
      "totals.actionable": "可执行修复",
      "totals.actionableSub": "另有 {unfixed} 条暂无发行版修复",
      "totals.schedule": "定时巡检",
      "totals.scheduleSub": "队列 {queued} · 运行 {running}",
      "overview.nodes": "已监控节点",
      "overview.nodesSub": "点击节点查看系统资源、登录基线、端口与组件。",
      "overview.candidates": "可加入监控的服务器",
      "overview.candidatesSub": "来自 ~/.ssh/config；只有你主动加入后才会执行巡检。",
      "overview.noCandidates": "没有更多候选主机。编辑 ~/.ssh/config 后可点击刷新。",
      "overview.refreshCandidates": "刷新候选",
      "overview.enroll": "加入监控",
      "overview.noNodes": "还没有纳入监控的节点。",
      "overview.noNodesSub": "从下方候选服务器中选择需要巡检的 Linux 主机。",
      "overview.nodeCount": "{n} 个节点",
      "overview.nodeState.on": "监控中",
      "overview.nodeState.off": "已暂停",
      "overview.noSnapshot": "尚未巡检",
      "overview.lastScan": "上次巡检",
      "overview.standard": "标准巡检",
      "overview.scanning": "正在巡检",
      "overview.queued": "排队中",
      "overview.viewDetail": "查看详情",
      "overview.pause": "暂停监控",
      "overview.resume": "恢复监控",
      "overview.scheduleOff": "定时未启用",
      "overview.scheduleNext": "下次：{time}",
      "sev.critical": "严重",
      "sev.high": "高危",
      "sev.medium": "中等",
      "sev.low": "低危",
      "sev.unknown": "未知",
      "sev.info": "提示",
      "step.facts": "基础信息采集",
      "step.login": "登录日志异常检测",
      "step.web": "Web 攻击日志检测",
      "step.baseline": "Lynis 基线",
      "step.vuln": "漏洞与组件匹配",
      "step.malware": "YARA / rkhunter",
      "profile.quick": "快速数据",
      "profile.standard": "标准巡检",
      "profile.full": "深度巡检",
      "node.back": "返回节点总览",
      "node.scanQuick": "快速巡检（仅基础信息）",
      "node.scanStandard": "标准巡检",
      "node.scanFull": "深度巡检（含恶意文件）",
      "node.tab.overview": "概览",
      "node.tab.security": "安全基线与日志",
      "node.tab.exposure": "组件与暴露面",
      "node.tab.schedule": "扫描与设置",
      "node.resources": "系统资源",
      "node.os": "操作系统",
      "node.kernel": "内核",
      "node.cpu": "CPU",
      "node.cores": "{n} 核",
      "node.memory": "内存（可用 / 总计）",
      "node.disk": "根分区磁盘",
      "node.diskSub": "可用 {free} GB · 已用 {used}%",
      "node.load": "负载均值",
      "node.uptime": "已运行",
      "node.packages": "系统软件包",
      "node.packagesSub": "已安装系统包",
      "node.ports": "监听端口与服务",
      "node.portsEmpty": "未采集到监听端口。",
      "node.portProto": "协议",
      "node.portAddr": "地址",
      "node.portNum": "端口",
      "node.portProc": "进程",
      "node.services": "系统服务",
      "node.servicesEmpty": "未采集到运行中的服务。",
      "node.servicesEnabled": "查看已启用的服务（{n}）",
      "node.baseline": "Lynis 安全基线",
      "node.hardeningIndex": "加固指数",
      "node.baselineSummary": "警告 {warnings} · 建议 {suggestions} · 测试 {tests} 项",
      "node.baselineMissing": "尚未取得 Lynis 基线。如节点未安装 Lynis，可在「定时与维护」中准备轻量依赖。",
      "node.topFindings": "优先关注",
      "node.viewAllFindings": "查看该节点全部发现",
      "node.noFindings": "当前没有需要关注的发现项。",
      "node.noSnapshotTitle": "该节点尚未完成巡检",
      "node.noSnapshotSub": "点击右上角「标准巡检」或「深度巡检」开始采集。",
      "node.lastScanMeta": "最近一次：{time} · {profile}",
      "node.resolvedCount": "本次复扫新关闭 {n} 项",
      "node.statusSteps": "最近巡检步骤",
      "node.sshd": "SSH 生效配置（sshd -T）",
      "node.sshdSub": "高亮提示常见需关注的登录配置。",
      "node.loginLogs": "登录日志异常检测",
      "node.loginLogsSub": "读取 auth.log 或 journald 中最近 7 天的 SSH 登录记录；失败尝试、爆破后成功与异常来源地会生成发现项。",
      "node.loginLogsEmpty": "尚未采集登录日志。请运行标准巡检或深度巡检。",
      "node.loginWindow": "统计窗口",
      "node.loginWindowDays": "最近 {n} 天",
      "node.loginSource": "日志来源",
      "node.loginFailed": "失败登录",
      "node.loginAccepted": "成功登录",
      "node.loginKnownCountries": "历史成功登录国家/地区",
      "node.loginTopFailed": "失败尝试最多的来源",
      "node.loginTopAccepted": "成功登录来源",
      "node.loginGeoNote": "来源地区通过 ipwho.is 公共接口按公网 IP 估算，仅作异常提示；内网/保留地址不会外发查询。",
      "node.loginBruteCapped": "另有 {n} 个达到阈值的来源仅保留在来源榜单中，未逐条列为发现项。",
      "node.webLogs": "Web 攻击日志检测",
      "node.webLogsSub": "读取 Apache/Nginx/Tomcat 访问日志与常见应用日志，匹配 Java 框架/Web 利用特征、SQL 注入、路径穿越、敏感端点探测及应用认证爆破；只回传聚合证据。",
      "node.webLogsEmpty": "尚未采集 Web 日志。请运行标准巡检或深度巡检；无 Web 服务/日志的节点会保留上次结果。",
      "node.webFiles": "已读日志文件",
      "node.webMatched": "特征命中",
      "node.webAuthFail": "认证接口失败",
      "node.webPattern": "命中规则",
      "node.webCount": "次数",
      "node.webAuthTop": "认证接口失败来源",
      "node.webSuccess": "成功状态",
      "node.webGeoNote": "规则只基于日志中的 URL/请求特征与状态码判断探测行为，不代表利用成功；访问日志不记录 POST 请求体（若应用日志回显载荷，也会被扫描）。来源地区仅对公网 IP 通过 ipwho.is 估算。",
      "web.pattern.log4j_jndi": "Log4j JNDI 注入（Log4Shell 类）",
      "web.pattern.spring_spel_rce": "Spring SpEL / 参数绑定利用",
      "web.pattern.struts_ognl_rce": "Struts / OGNL 表达式注入",
      "web.pattern.fastjson_deser": "Fastjson autoType 反序列化",
      "web.pattern.java_deser_payload": "Java 原生反序列化载荷",
      "web.pattern.shiro_rememberme": "Shiro rememberMe 反序列化",
      "web.pattern.weblogic_rce": "WebLogic 已知 RCE 路径",
      "web.pattern.confluence_ognl": "Confluence OGNL 注入",
      "web.pattern.java_el_rce": "Java 表达式/反射执行链",
      "web.pattern.text4shell": "Commons Text 插值（Text4Shell 类）",
      "web.pattern.sensitive_java_endpoint": "Java 敏感诊断/管理端点探测",
      "web.pattern.sqli_probe": "SQL 注入探测",
      "web.pattern.path_traversal_probe": "路径穿越 / 本地文件读取探测",
      "node.loginIp": "来源 IP",
      "node.loginCount": "次数",
      "node.loginLocation": "地区",
      "node.loginUsers": "账户",
      "node.loginNone": "无",
      "node.sshdUnavailable": "无法读取 sshd -T：{reason}",
      "node.sshdKey": "配置项",
      "node.sshdVal": "当前值",
      "node.sshdWarn": "建议关注",
      "node.accounts": "账户概况",
      "node.uidZero": "UID 0 账户",
      "node.privileged": "特权账户",
      "node.sudoMembers": "sudo 组成员",
      "node.authKeys": "authorized_keys 条目",
      "node.firewall": "防火墙与防暴力破解",
      "node.components": "应用组件（非系统包）",
      "node.componentsSub": "系统包由 {engine} 覆盖；以下是非系统包管理的组件与二进制。",
      "node.componentsEmpty": "暂未识别到非系统包组件。",
      "node.compName": "组件",
      "node.compVersion": "版本",
      "node.compEco": "生态",
      "node.compCoverage": "覆盖状态",
      "node.compPath": "位置",
      "node.runtimes": "Web 与 Java 运行时",
      "node.runtimesSub": "登记 Apache/Nginx/Java 的版本与来源。系统包管理器安装的运行时由 OS 包漏洞引擎覆盖；非系统包安装才按上游生命周期/版本对比给出提示。",
      "node.runtimesEmpty": "未检测到 Apache/Nginx/Java 运行时。",
      "node.rtName": "运行时",
      "node.rtVersion": "版本",
      "node.rtManaged": "管理方式",
      "node.rtBinary": "路径",
      "node.rtManagedPkg": "系统包 {pkg} {version}",
      "node.rtManagedNone": "非系统包安装",
      "node.cov.osv": "已匹配 OSV",
      "node.cov.uncovered": "无法自动匹配",
      "node.scopeTitle": "扫描范围与说明",
      "node.scopeLine1": "控制端仅运行 DSH 插件并调用系统 ssh，不安装 ClamAV 等本地扫描器。",
      "node.scopeLine2": "发行版漏洞引擎：Debian 用 debsecan；Ubuntu 用 OSV/USN 与安全公告补全内核/GCC 等大型源包；RHEL 系用 OSV 发行版公告；Alpine 用 OSV Alpine；无逐条公告源时按可用更新提示；KEV/EPSS 仅做优先级标注。",
      "node.scopeLine3": "深度巡检会运行低优先级 YARA Webshell 规则与 rkhunter 低开销检查组，不会进行主动攻击验证。",
      "node.yaraLast": "上次 YARA：{files} 个文件 · {matches} 个命中 · {scope}",
      "node.rkhunterLast": "上次 rkhunter：{warnings} 条警告 · 检查组 {tests}",
      "node.vulnScope": "OSV 覆盖：已查询 {queried}/{total} 个可升级源包（{fallback} 个大型源包降级为更新提示）。",
      "node.vulnScopeUsn": "OSV/USN 覆盖：已查询 {queried}/{total} 个可升级源包；{usn} 个大型源包已补全 CVE，{fallback} 个仍按更新提示。",
      "node.scheduleTitle": "定时巡检",
      "node.scheduleHint": "任务由运行中的 DSH 调度；DSH 关闭时不会触发，错过的任务会在下次启动后补跑一次。",
      "node.scheduleEnable": "启用定时巡检",
      "node.scheduleFrequency": "频率",
      "node.scheduleProfile": "巡检策略",
      "node.scheduleTime": "执行时间",
      "node.scheduleWeekday": "星期",
      "node.scheduleNext": "下次执行",
      "node.scheduleSave": "保存定时策略",
      "node.scheduleNotEnabled": "定时巡检未启用",
      "node.schedulePausedHint": "节点监控已暂停，保存的定时策略不会触发。",
      "freq.hourly": "每小时（整点）",
      "freq.every6h": "每 6 小时（0/6/12/18 点）",
      "freq.every12h": "每 12 小时（0/12 点）",
      "freq.daily": "每天",
      "freq.weekly": "每周",
      "weekday.0": "周日",
      "weekday.1": "周一",
      "weekday.2": "周二",
      "weekday.3": "周三",
      "weekday.4": "周四",
      "weekday.5": "周五",
      "weekday.6": "周六",
      "node.depsTitle": "节点轻量依赖",
      "node.depsText": "在节点侧按需通过 apt / dnf / apk 安装 python3 与 lynis、yara、rkhunter 等轻量工具；不自动添加 EPEL 等第三方仓库，不安装 ClamAV，也不启动常驻代理。",
      "node.depsButton": "准备轻量依赖",
      "node.modulesTitle": "扫描模块与自适应加载",
      "node.modulesSub": "默认按节点实际发现自动选择模块、日志特征包和漏洞库；也可按节点强制开启或关闭某个模块。关闭后保留上次结果，不判断修复。",
      "node.modulesAuto": "自动发现（推荐）",
      "node.modulesOn": "强制开启",
      "node.modulesOff": "关闭",
      "node.modulesSave": "保存模块策略",
      "node.modulesActive": "当前生效",
      "node.modulesAdaptive": "自适应加载内容",
      "node.modulesEcosystems": "漏洞库生态",
      "node.modulesPacks": "日志特征包",
      "node.modulesLifecycle": "运行时生命周期",
      "node.modulesNone": "无",
      "node.modulesStale": "旧快照缺少发现数据，请重新巡检后查看模块决策。",
      "node.modulesPacksNote": "Web 特征集：全部 13 类（含针对未部署框架的探测，避免漏报攻击证据）",
      "settings.defaultEnrollTitle": "默认纳入扫描的主机",
      "settings.defaultEnrollSub": "仅保存在本机。公开默认值为空，不会自动纳入任何主机；填写 ~/.ssh/config 中的别名（逗号或换行分隔），首次启动匹配到候选并通过 Linux 预检后才会纳入。现有已纳入节点不受影响。",
      "settings.defaultEnrollPlaceholder": "例如 node-a, node-b",
      "settings.defaultEnrollSave": "保存默认纳入清单",
      "node.packageCountMeta": "系统包 {n} 个",
      "nodes.totalShown": "显示 {shown} / {total} 个节点",
      "jobs.totalShown": "显示 {shown} / {total} 条任务",
      "cov.deployedTitle": "已部署组件与运行时",
      "cov.deployedSub": "把组件与运行时放在同一张表：系统包管理的运行时由发行版漏洞引擎覆盖，独立安装的运行时按上游生命周期评估；应用组件按生态覆盖状态展示。",
      "cov.deployedEmpty": "尚未发现非系统包组件或运行时。",
      "cov.typeComponent": "组件",
      "cov.typeRuntime": "运行时",
      "cov.coveredOs": "系统包覆盖",
      "cov.coveredLifecycle": "上游生命周期",
      "cov.uncovered": "无数据源",
      "cov.portsSub": "端口、进程与识别到的服务类型来自只读采集；系统服务列表折叠在下方。",
      "cov.aiSectionTitle": "AI 扩展建议",
      "cov.policiesHint": "策略开关仅作用于当前节点，影响后续巡检的覆盖范围与基线发现；不改变资产清单与历史记录。",
      "cov.title": "组件与运行时 · 动态覆盖策略",
      "cov.subtitle": "按服务器实际部署的组件动态发现清单，并按内置覆盖策略决定查询哪些漏洞生态与启用哪些基线检测；新生态主要加声明式规则，不改扫描流程。",
      "cov.tier": "支持级别",
      "cov.manager": "包管理器",
      "cov.vulnCoverage": "漏洞覆盖",
      "cov.vuln.advisory": "发行版安全公告（OSV）",
      "cov.vuln.update-only": "仅可用更新提示",
      "cov.vuln.none": "系统包未接入",
      "cov.services": "已部署服务线索",
      "cov.servicesEmpty": "未从监听端口识别到已知服务",
      "cov.targets": "组件生态覆盖",
      "cov.targetsEmpty": "未发现可覆盖的应用组件生态",
      "cov.target.policy": "策略",
      "cov.target.count": "{n} 个组件",
      "cov.target.sources": "清单来源",
      "cov.target.disabled": "本地已关闭",
      "cov.gaps": "覆盖缺口与说明",
      "cov.noGaps": "当前未发现覆盖缺口",
      "cov.gapsCount": "{n} 个覆盖缺口",
      "cov.policies": "策略开关（按节点覆盖）",
      "cov.policiesNote": "内置策略库 + 本地覆盖；不订阅远程策略，策略不可携带脚本或任意 URL。关闭某项后不会再生成该项发现（历史记录保留）。",
      "cov.level.required": "必要",
      "cov.level.recommended": "建议",
      "cov.on": "已开启",
      "cov.off": "已关闭",
      "cov.limitations": "已知限制",
      "cov.stale": "旧快照没有覆盖策略信息，请重新巡检。",
      "cov.ai.suggest": "AI 建议扩展",
      "cov.ai.suggesting": "AI 正在分析…",
      "cov.ai.resuggest": "重新让 AI 建议",
      "cov.ai.needConsent": "需先同意 AI 数据发送提示后才能生成扩展建议",
      "cov.ai.draftTitle": "AI 扩展建议（草稿，待你确认）",
      "cov.ai.appliedTitle": "已应用的 AI 策略变更",
      "cov.ai.classifications": "组件归类建议（仅供参考，不改变清单）",
      "cov.ai.policyChanges": "建议的策略变更",
      "cov.ai.notes": "补充说明",
      "cov.ai.apply": "应用策略变更",
      "cov.ai.dismiss": "忽略",
      "cov.ai.applied": "已应用",
      "cov.ai.pending": "待确认",
      "cov.target.countLabel": "组件数",
      "cov.ai.applyHint": "只有你点击应用后才会写入本地策略；归类建议仅为参考。应用策略变更后会触发一次标准巡检。",
      "cov.ai.explain": "仅在你点击时发送脱敏摘要（组件名/版本/生态、服务类型/端口/进程名、覆盖缺口与内置策略目录）；不发送主机名、IP、路径、原始日志或配置内容。",
      "ai.title": "AI 安全助手（DSH 默认模型）",
      "ai.entry": "AI 助手",
      "ai.entryOn": "已启用",
      "ai.entryOff": "未启用",
      "ai.entryTitle": "打开 AI 安全助手设置",
      "ai.consentTitle": "首次启用 AI 安全助手",
      "ai.manageTitle": "AI 安全助手设置",
      "ai.subtitle": "由 DSH 智巡在 DSH 主机调用当前默认模型，只生成研判与修复建议；不会执行任何修复或改变发现项状态。",
      "ai.defaultModel": "DSH 默认模型",
      "ai.noModel": "当前 DSH 未提供可用默认模型",
      "ai.available": "模型服务可用",
      "ai.unavailable": "模型服务不可用",
      "ai.enabled": "已确认数据发送",
      "ai.notEnabled": "尚未确认数据发送",
      "ai.noticeSent": "将发送的脱敏数据（JSON）：系统/内核/架构与资源摘要、监听端口号码、运行时与组件名称及版本、已安装的可选工具名、最多 25 条按扫描顺序的未关闭发现项（严重度/类型/脱敏标题/CVE/包名/已装与修复版本/修复方式，非全部发现项）、汇总计数。仅在你点击「AI 建议扩展」时额外发送脱敏的组件归类与覆盖策略摘要（组件名/版本/生态、服务类型/端口/进程名、覆盖缺口与内置策略目录）；不发送主机名、IP、路径、原始日志或配置内容。",
      "ai.noticeNotSent": "不会发送：原始日志、日志证据片段、文件路径、请求内容、来源 IP/主机名/用户名（标题中出现的 IP 会替换为占位符）、备注、SSH 配置或任何凭据。",
      "ai.noticeProvider": "这些数据会发送给 DSH 当前默认模型的供应商；请确认你了解并同意后再启用。只有点击确认或生成按钮时才会调用模型。",
      "ai.consentScope": "同意按模型供应商生效：同一供应商下切换默认模型无需重新确认；供应商变化后需重新确认。",
      "ai.consentProviderAt": "同意时供应商/模型：{provider} / {model}",
      "ai.consentInvalidNote": "默认模型的供应商已变化，上次确认已失效，需重新确认后才能继续使用。",
      "ai.collapsedSummary": "AI 已启用。点击展开查看数据发送范围，或撤回同意。",
      "ai.expandNotice": "展开说明",
      "ai.collapseNotice": "收起说明",
      "ai.consentProviderChanged": "DSH 默认模型的供应商已变化，需要重新确认数据发送后才能继续使用 AI 研判。",
      "ai.consentGranted": "已确认数据发送：{time}",
      "ai.confirm": "我已了解并同意上述数据发送",
      "ai.reconfirm": "重新确认并同意数据发送",
      "ai.revoke": "撤回 AI 数据发送同意",
      "ai.advisoryOnly": "AI 仅提供建议，不会自动执行修复、封禁或修改策略；网络与模型不可用时不影响普通巡检。",
      "ai.adviceTitle": "AI 研判与修复建议",
      "ai.adviceSub": "使用 DSH 当前默认模型分析本次巡检的脱敏摘要（最多 25 条未关闭发现项，按扫描顺序，非全部）；结果仅保存在本机，不参与发现项状态、已知晓或修复审批。",
      "ai.needConsent": "AI 研判尚未启用：需要先确认数据发送。",
      "ai.goConsent": "去「总览」阅读并确认数据发送",
      "ai.nodeSnapshotRequired": "该节点尚无巡检快照；请先完成一次巡检。",
      "ai.analyze": "生成 AI 研判",
      "ai.reanalyze": "重新生成 AI 研判",
      "ai.clear": "清除 AI 结果",
      "ai.errorTitle": "AI 研判失败",
      "ai.empty": "尚未生成 AI 研判。点击「生成 AI 研判」，将本次巡检的脱敏摘要交给 DSH 默认模型分析。",
      "ai.reasonNoModel": "当前 DSH 未提供可用的默认模型，暂无法生成 AI 研判；普通巡检与修复不受影响。",
      "ai.reasonNoSnapshot": "该节点还没有巡检快照；请先运行一次巡检，再生成 AI 研判。",
      "ai.busy": "AI 研判生成中…（最长约 75 秒）",
      "ai.viewPlan": "查看修复方案",
      "ai.jumpFinding": "定位该发现项",
      "ai.riskLevel": "模型评估风险等级",
      "ai.modelUsed": "使用模型",
      "ai.elapsed": "耗时",
      "ai.usageValue": "{input} 输入 / {output} 输出 tokens",
      "ai.summary": "总体研判",
      "ai.priorities": "优先处理项",
      "ai.recommendations": "建议措施",
      "ai.caveats": "需人工确认 / 证据不足",
      "ai.confidence.high": "高置信",
      "ai.confidence.medium": "中置信",
      "ai.confidence.low": "低置信",
      "ai.action.existing_plan": "可结合现有修复方案",
      "ai.action.manual_guidance": "人工处理指引",
      "ai.action.verify_first": "先核实证据",
      "ai.action.observe": "观察即可",
      "ai.basedOn": "基于巡检",
      "ai.analyzedAt": "生成时间",
      "ai.snapshotUpdated": "快照已更新，建议重新生成 AI 研判",
      "ai.storedLocally": "结果仅保存在本机 DSH 智巡状态",
      "modules.facts": "基础信息与组件发现",
      "modules.login": "SSH 登录日志异常",
      "modules.web": "Web 攻击日志检测",
      "modules.baseline": "Lynis 基线（每周/拓扑变化）",
      "modules.vuln": "系统包与组件漏洞匹配",
      "modules.config": "sysctl 安全配置",
      "modules.malware": "YARA / rkhunter（仅深度巡检）",
      "node.depsPrepared": "最近准备：{time}",
      "node.depsOk": "成功",
      "node.depsError": "失败",
      "node.dangerTitle": "监控范围",
      "node.remove": "移出监控",
      "node.removeHint": "仅从本插件中移除节点记录与定时任务，不会修改 ~/.ssh/config，也不会卸载节点软件。",
      "findings.title": "风险发现",
      "findings.subtitle": "汇总所有已监控节点的最近一次巡检结果；未完成匹配的引擎会保留上次结果并标记。",
      "findings.nodeAll": "全部节点",
      "filter.node": "按节点筛选",
      "filter.severity": "按严重级别筛选",
      "filter.category": "按类型筛选",
      "filter.search": "搜索发现项",
      "findings.severityAttention": "重点关注（中/高/严重）",
      "findings.severityAll": "全部级别",
      "findings.categoryAll": "全部类型",
      "findings.cat.vulnerability": "漏洞",
      "findings.cat.baseline": "基线警告",
      "findings.cat.hardening": "加固建议",
      "findings.cat.malware": "恶意文件",
      "findings.cat.rootkit": "Rootkit 警告",
      "findings.cat.login": "登录异常",
      "findings.cat.configuration": "系统加固配置",
      "findings.cat.web": "Web 攻击日志",
      "findings.search": "搜索标题、CVE、软件包或证据…",
      "findings.showing": "显示 {shown} / {total}",
      "findings.showingRange": "显示第 {from}–{to} 条 · 匹配 {matched} 条 · 总计 {all} 条",
      "findings.archiveTitle": "已确认知晓归档（{n}）",
      "findings.selectPage": "全选本页（{n}）",
      "findings.selectArchive": "全选归档匹配项（{n}）",
      "findings.unselectArchive": "取消选择归档项",
      "findings.archiveHint": "已归档的历史记录默认收起，展开可查看或取消确认",
      "findings.archiveCount": "已归档 {total} 条，当前筛选匹配 {matched} 条",
      "findings.archiveNoMatch": "当前筛选条件下没有已归档记录",
      "findings.more": "加载更多",
      "findings.actionableOnly": "仅系统级可修复（软件包/内核参数）",
      "findings.onlyNew": "仅新增",
      "findings.reset": "重置筛选",
      "findings.sortLabel": "排序",
      "findings.sort.severity": "严重级别",
      "findings.sort.package": "软件包",
      "findings.sort.title": "标题",
      "findings.empty": "当前筛选没有发现项",
      "findings.emptyHint": "可能原因：筛选条件过严，或记录已确认知晓并被收进下方归档。",
      "findings.emptyReset": "重置筛选",
      "findings.emptyShowAck": "展开已确认归档（{n}）",
      "findings.new": "新",
      "findings.planGroup": "生成聚合修复方案（{n} 个漏洞）",
      "findings.remediationGroup": "聚合方案（含 {n} 个漏洞）",
      "findings.planConfig": "生成系统加固方案",
      "findings.kev": "KEV 在野利用",
      "findings.kevRansomware": "勒索活动",
      "findings.kevDetail": "CISA KEV：{date} 已确认在野利用",
      "findings.epss": "EPSS {p}%",
      "findings.epssTitle": "EPSS 未来 30 天被利用概率估算",
      "findings.upgradeGuide": "人工升级指引",
      "findings.acknowledge": "标记已知晓",
      "findings.acknowledgeHint": "后续巡检不再默认提醒；记录会移入页面底部「已确认知晓归档」，可随时展开取消",
      "findings.acknowledged": "已知晓",
      "findings.unacknowledge": "取消已知晓",
      "findings.ackHidden": "已归档 {n} 条已确认知晓记录，默认收起",
      "findings.ackNote": "已知晓备注",
      "findings.batchSelect": "选择此风险",
      "findings.batchOrder": "顺序",
      "findings.batchMax": "一次最多选择 {n} 项",
      "findings.selectAllResults": "全选当前结果（{n}）",
      "findings.unselectAllResults": "取消全选当前结果",
      "findings.batchCreate": "生成有序修复批次（{n} 项）",
      "findings.batchClear": "清空选择",
      "findings.batchSelected": "已选 {n} 项，按以下顺序执行",
      "findings.batchMoveUp": "上移",
      "findings.batchMoveDown": "下移",
      "findings.batchRemove": "移除",
      "findings.batchNotFixable": "该项不支持批量自动修复，请人工处理",
      "findings.selectedSummary": "已选 {n} 项",
      "findings.selectedRepair": "{n} 项可批量修复",
      "findings.selectedAckOnly": "{n} 项仅标记已知晓",
      "findings.selectedAcknowledged": "{n} 项已已知晓",
      "findings.batchRepair": "生成批量修复批次（{n}）",
      "findings.selectRepairTop": "选择可修复的前 {n} 组",
      "findings.smartBatch": "AI 智能聚合所选（{n}）",
      "findings.smartAll": "AI 一键聚合全部可修项（{n}）",
      "findings.smartBatchHint": "自动按源包/系统分组、跳过无法自动修复的项并由 AI 建议执行顺序；所有方案仍需你人工核对和审批",
      "findings.keepRepairTop": "仅保留前 {n} 组可修复",
      "findings.outOfFilter": "已选 {n} 项不在当前筛选中，仍会包含在批量操作里。",
      "findings.removeOutOfFilter": "移除这些项",
      "findings.batchAcknowledge": "批量标记已知晓（{n}）",
      "findings.batchUnacknowledge": "批量取消已知晓（{n}）",
      "findings.repairNothing": "未选中可批量修复的项",
      "findings.repairLimit": "批量修复一次最多包含 {n} 个修复方案（同一源包或同节点系统加固会自动合并），请减少后再试",
      "findings.mixedSelectionHint": "其中 {n} 项不支持批量自动修复或当前不可修复，只会参与已知晓操作。",
      "findings.repairOrder": "修复顺序",
      "findings.orderHint": "行首编号即修复顺序，可用行首 ↑ ↓ 调整。",
      "findings.stale": "上次结果",
      "findings.staleHint": "上次巡检中对应引擎未能完成，当前展示的是上一次有效结果。",
      "findings.lastResult": "上次结果（模块已关闭）",
      "findings.estimated": "级别为估算",
      "findings.basis": "分级依据",
      "findings.engine": "来源引擎",
      "findings.package": "软件包 / 组件",
      "findings.installed": "当前版本",
      "findings.fixed": "修复版本",
      "findings.evidence": "证据",
      "findings.links": "参考链接",
      "findings.remediation": "修复方式",
      "findings.plan": "生成修复方案",
      "findings.openPlan": "查看修复方案",
      "findings.manualFix": "人工处理",
      "findings.nodePausedHint": "节点已暂停，恢复监控后可生成修复方案。",
      "engine.debsecan": "debsecan（Debian 安全跟踪）",
      "engine.osv": "OSV（Ubuntu）",
      "engine.osv-components": "OSV（应用组件）",
      "engine.web": "Web 攻击日志",
      "engine.lifecycle": "运行时生命周期",
      "engine.lynis": "Lynis 基线",
      "engine.yara": "YARA Webshell 规则",
      "engine.rkhunter": "rkhunter 检查",
      "jobs.title": "任务记录",
      "jobs.subtitle": "串行执行巡检任务，避免对节点叠加负载；仅保留最近摘要。",
      "jobs.nodeAll": "全部节点",
      "jobs.empty": "暂无任务记录",
      "jobs.emptyHint": "在「节点总览」发起巡检后，这里会显示最近 30 条任务。",
      "jobs.goOverview": "去节点总览",
      "jobs.batchSection": "批量修复执行（在修复记录中操作）",
      "jobs.aiSection": "AI 研判生成中",
      "jobs.trigger.manual": "手动",
      "jobs.trigger.schedule": "定时",
      "jobs.trigger.verification": "修复后复扫",
      "jobs.status.queued": "排队",
      "jobs.status.running": "运行中",
      "jobs.status.succeeded": "成功",
      "jobs.status.partial": "部分完成",
      "jobs.status.failed": "失败",
      "jobs.started": "开始",
      "jobs.finished": "结束",
      "jobs.duration": "耗时",
      "jobs.error": "错误",
      "jobs.summaryLine": "严重 {critical} · 高危 {high} · 中等 {medium} · 可修复 {actionable}",
      "remediation.title": "修复记录与审批",
      "remediation.subtitle": "每次修复都需要你在界面核对并人工确认；支持安全软件包升级与 sysctl 参数加固，软件包升级不自动回滚，sysctl 可一键回滚，均不自动重启服务或主机。",
      "remediation.empty": "暂无修复方案",
      "remediation.emptyHint": "在「风险发现」中展开可修复的漏洞，即可生成升级方案。",
      "remediation.openFindings": "去风险发现",
      "remediation.status.planned": "待人工确认",
      "remediation.status.applying": "执行中",
      "remediation.status.applied": "已执行，待复扫",
      "remediation.status.verified": "已升级，复扫未再发现",
      "remediation.status.still_present": "复扫仍存在",
      "remediation.status.failed": "执行失败",
      "remediation.status.verification_failed": "复扫失败，待处理",
      "remediation.status.unsupported": "不可自动修复",
      "remediation.status.stale": "方案已失效",
      "remediation.status.expired": "方案已过期",
      "remediation.status.rolled_back": "已回滚",
      "remediation.changes": "版本变化",
      "remediation.package": "软件包",
      "remediation.from": "当前版本",
      "remediation.to": "目标版本",
      "remediation.command": "执行命令预览",
      "remediation.impact": "影响评估",
      "remediation.rollback": "回滚说明",
      "remediation.expires": "方案有效期至",
      "remediation.approve": "核对并确认执行",
      "remediation.waitingRescan": "已执行升级，正在等待复扫确认漏洞是否关闭。",
      "remediation.waitingRescanSysctl": "加固参数已应用，正在等待复扫确认。",
      "remediation.pendingTitle": "待确认与进行中",
      "remediation.historyTitle": "历史方案",
      "remediation.tabsLabel": "修复阶段",
      "remediation.tabTodo": "待我处理（{n}）",
      "remediation.tabActive": "执行与复扫（{n}）",
      "remediation.tabHistory": "历史记录（{n}）",
      "remediation.tabWork": "待确认与进行中（{n}）",
      "remediation.workEmpty": "当前没有待确认或进行中的修复",
      "remediation.workEmptyHistoryHint": "已完成的修复已归档到历史记录，点击下方按钮查看。",
      "remediation.viewHistory": "查看历史记录",
      "remediation.groupTodoBatches": "待确认 / 可继续的批量修复（{n}）",
      "remediation.groupTodoPlans": "待确认的单项修复方案（{n}）",
      "remediation.groupActiveBatches": "执行中的批量修复（{n}）",
      "remediation.groupActivePlans": "进行中 / 待复扫的单项方案（{n}）",
      "remediation.groupHistoryPlans": "历史单项方案（{n}）",
      "remediation.groupHistoryBatches": "历史批量修复（{n}）",
      "remediation.historyFilterLabel": "历史记录类型",
      "remediation.historyFilterAll": "全部（{n}）",
      "remediation.historyFilterPlan": "单项方案（{n}）",
      "remediation.historyFilterBatch": "批量修复（{n}）",
      "remediation.todoEmpty": "没有等待你确认的修复",
      "remediation.todoEmptyHint": "在风险清单里生成修复方案或 AI 聚合批次后，会出现在这里等你确认。",
      "remediation.activeEmpty": "当前没有正在执行或等待复扫的修复",
      "remediation.activeEmptyHint": "确认执行后，进度和复扫结果会显示在这里。",
      "remediation.historyEmpty": "暂无历史修复记录",
      "remediation.historyEmptyKind": "该类型暂无历史记录",
      "remediation.spotlightPlan": "刚生成的修复方案",
      "remediation.spotlightBatch": "刚生成的批量修复",
      "remediation.spotlightPlannedHint": "请核对下方方案详情后点击「核对并确认执行」；确认前不会改动服务器。",
      "remediation.spotlightAppliedHint": "已确认并正在执行或等待复扫，执行记录已出现在下方列表。",
      "remediation.spotlightRecheckHint": "复扫未通过，请在下方记录中重新复扫或查看处理方式。",
      "remediation.spotlightDoneHint": "该修复已结束，记录已归档到「历史记录」。",
      "remediation.spotlightBlockedHint": "该方案当前无法自动执行或已失效，原因见下方方案详情；服务器未被改动。",
      "remediation.spotlightBatchPlannedHint": "请核对下方批次顺序与内容后点击「审批并执行批次」；确认后逐项执行并等待复扫。",
      "remediation.spotlightBatchRunningHint": "批量修复正在执行，进度显示在下方「执行与复扫」。",
      "remediation.spotlightBatchResumeHint": "批次已停止或部分完成，可在下方点击「继续剩余项」。",
      "remediation.spotlightBatchDoneHint": "批次已结束，记录已归档到「历史记录」。",
      "remediation.historyArchive": "历史修复记录（{n}）",
      "remediation.historyHint": "已完成的修复记录默认收起，展开后按时间倒序分页查看",
      "remediation.blockedTitle": "无法执行或已失效（{n}）",
      "remediation.unsupportedHint": "该方案未执行，服务器没有任何改动。请先点击「重新生成方案」让插件重新模拟依赖；如果仍被拦截，请按上方原因人工确认涉及的软件包，或手动处理后重新巡检。",
      "remediation.batchDrawer": "批量修复（{n}）",
      "remediation.batchDrawerHint": "默认收起，点此展开查看批次与执行顺序",
      "remediation.batchActive": "{n} 个执行中",
      "remediation.batchPending": "{n} 个待审批",
      "remediation.verification": "复扫结果",
      "remediation.recheck": "重新复扫",
      "remediation.replan": "重新生成方案",
      "remediation.planDetails": "方案变更与回滚说明",
      "remediation.rollbackNow": "回滚此配置",
      "remediation.setting": "配置项",
      "remediation.cves": "关联漏洞",
      "remediation.restartCheck": "升级后重启需求",
      "remediation.rebootRequired": "需要重启主机",
      "remediation.servicesToRestart": "需要重启的服务",
      "remediation.noRestartNeeded": "未检测到需要重启的服务",
      "remediation.needrestartUnavailable": "节点未安装 needrestart，无法检测待重启服务；请人工核查",
      "batch.title": "批量修复",
      "batch.subtitle": "整批一次确认，按选定顺序逐项执行并等待复扫；任一项失败会停止，剩余项可手动继续。",
      "batch.created": "创建时间",
      "batch.approved": "批次批准",
      "batch.started": "开始时间",
      "batch.finished": "结束时间",
      "batch.order": "执行顺序",
      "batch.smartBadge": "AI 辅助聚合",
      "batch.aiAdvice": "AI 顺序建议",
      "batch.aiFallback": "AI 未参与排序（{reason}），已按 KEV、严重级别与 EPSS 做确定性排序。",
      "batch.count": "{n} 个方案",
      "batch.historyTitle": "历史批次（{n}）",
      "batch.compactSettings": "参数 {n} 项",
      "batch.compactReboot": "需要重启",
      "batch.compactServices": "需重启服务 {n}",
      "batch.compactRollback": "含回滚说明",
      "batch.approve": "审批并执行批次",
      "batch.resume": "继续剩余项",
      "batch.failedResumeNote": "失败项不会自动重试；「继续剩余项」会跳过它并执行后续待执行项。",
      "batch.status.planned": "待审批",
      "batch.status.running": "执行中",
      "batch.status.completed": "已完成",
      "batch.status.stopped": "已停止",
      "batch.status.partial": "部分完成",
      "batch.itemStatus.pending": "待执行",
      "batch.itemStatus.running": "执行中",
      "batch.itemStatus.verifying": "等待复扫",
      "batch.itemStatus.verified": "已验证",
      "batch.itemStatus.failed": "失败",
      "remediation.restartNote": "请确认相关服务或主机已重启或重载，升级才会在运行时生效。",
      "remediation.expiredLocal": "方案已超过有效期，请重新生成方案",
      "remediation.waitJobs": "当前有任务正在执行或排队，请稍候",
      "remediation.backup": "节点备份目录",
      "remediation.output": "输出摘要",
      "remediation.created": "创建",
      "remediation.approved": "确认",
      "remediation.finished": "完成",
      "remediation.reason": "原因说明",
      "remediation.dependencies": "随目标包一并升级的依赖",
      "remediation.newPackages": "随升级新增安装的依赖包",
      "modal.approveTitle": "确认执行安全包升级",
      "modal.approveIntro": "请仔细核对以下软件包版本变化、影响评估与回滚说明。确认后将立即在目标节点执行。",
      "modal.checkbox": "我已核对版本变化、影响与回滚说明，并确认立即执行",
      "modal.approveButton": "确认执行",
      "modal.approveSysctlTitle": "应用系统加固配置",
      "modal.approveSysctlIntro": "请核对以下内核参数变更（当前值 → 目标值）、影响与回滚说明。确认后将立即写入节点并生效。",
      "modal.approveSysctlCheckbox": "我已核对参数变更、影响与回滚说明，并确认立即应用",
      "modal.approveSysctlButton": "确认应用加固",
      "modal.busyHint": "已等待 {s} 秒。校验与执行可能需要数分钟，请勿关闭页面或刷新。",
      "attention.title": "需要你处理",
      "attention.plans": "待审批方案 {n}",
      "attention.recheck": "待重新复扫 {n}",
      "attention.batches": "可继续批次 {n}",
      "attention.running": "运行中任务 {n}",
      "attention.aiBusy": "AI 研判生成中",
      "modal.removeTitle": "将节点移出监控？",
      "modal.removeBody": "{alias} 将不再出现在监控列表中，定时任务也不会继续执行。不会修改 ~/.ssh/config，也不会卸载节点上的任何软件。",
      "modal.removeButton": "移出监控",
      "modal.prepareTitle": "准备节点轻量依赖？",
      "modal.prepareBody": "将在 {alias} 上执行 apt-get update 并安装/确认 python3、lynis、yara、rkhunter（Debian 另含 debsecan）。不会安装 ClamAV，也不会启动常驻代理。",
      "modal.prepareButton": "确认准备",
      "modal.rollbackTitle": "确认回滚系统加固配置",
      "modal.rollbackIntro": "确认后将恢复加固前的 sysctl 参数；这是对服务器的实际变更，请核对以下内容。",
      "modal.rollbackCheckbox": "我已核对回滚内容，并确认立即恢复原配置",
      "modal.rollbackButton": "确认回滚",
      "modal.batchTitle": "确认按顺序执行批量修复",
      "modal.batchIntro": "确认后将按以下顺序逐项校验、执行并等待复扫。任一项失败会停止后续项；升级或加固仍不会自动重启服务。",
      "modal.batchCheckbox": "我已核对全部方案、执行顺序与回滚说明，并确认开始此批次",
      "modal.batchButton": "确认并开始",
      "modal.batchResumeTitle": "确认继续剩余批量修复",
      "modal.batchResumeIntro": "仅继续以下尚未执行的剩余项，已失败项不会重试。请再次核对并确认。",
      "modal.batchResumeCheckbox": "我已核对剩余项，并确认继续执行",
      "modal.batchResumeButton": "确认继续",
      "modal.ackTitle": "标记为已知晓",
      "modal.ackIntro": "标记后，该风险在后续巡检中不再默认提醒，但仍保留在数据中；可随时在「显示已知晓」中查看并取消。",
      "modal.ackNoteLabel": "备注（可选）",
      "modal.ackNotePlaceholder": "例如：已评估接受、等待维护窗口、业务依赖暂不处理…",
      "modal.ackButton": "确认已知晓",
      "modal.batchAckTitle": "批量标记为已知晓",
      "modal.batchAckIntro": "将把所选的 {n} 项风险标记为已知晓；后续巡检不再默认提醒，可随时在「显示已知晓」中取消。",
      "modal.batchAckButton": "确认标记",
      "error.prefix": "操作失败：",
      "stepStatus.pending": "等待",
      "stepStatus.running": "运行中",
      "stepStatus.ok": "完成",
      "stepStatus.partial": "部分完成",
      "stepStatus.missing_dependency": "缺依赖",
      "stepStatus.skipped": "跳过",
      "stepStatus.error": "失败",
      "engine.status.ok": "正常",
      "engine.status.missing": "缺依赖",
      "engine.status.error": "失败",
      "engine.status.skipped": "跳过",
      "controlPlane.badge": "零本机扫描器",
      "poll.failed": "实时状态更新暂时中断，正在重试…",
    }

    const en = {
      "meta.summary": "Inspect enrolled Linux servers over SSH with baseline, vulnerability and malware checks, plus individually confirmed security upgrades.",
      "nav.label": "DSH Smart Audit",
      "app.title": "DSH Smart Audit",
      "app.subtitle": "Inspect enrolled Linux nodes over SSH. No scanner is installed on the control host.",
      "common.refresh": "Refresh",
      "common.working": "Working…",
      "common.close": "Close",
      "common.cancel": "Cancel",
      "common.loading": "Loading…",
      "common.retry": "Retry",
      "common.back": "Back",
      "common.loadingFailed": "Failed to load",
      "common.dismiss": "Dismiss",
      "common.pagination": "Pagination",
      "common.perPage": "Per page",
      "common.prevPage": "Previous page",
      "common.nextPage": "Next page",
      "common.pageN": "Page {n}",
      "common.pageInfo": "Page {page} / {pages}",
      "common.none": "None",
      "common.never": "Never",
      "common.emptyDash": "—",
      "common.active": "Active",
      "common.inactive": "Inactive",
      "common.installed": "Installed",
      "common.missing": "Missing",
      "common.unknown": "Unknown",
      "common.notInstalled": "Not installed",
      "common.failed": "Failed",
      "common.activating": "Activating",
      "tabs.overview": "Nodes",
      "tabs.findings": "Findings",
      "tabs.jobs": "Runs",
      "tabs.remediation": "Remediation",
      "totals.nodes": "Enrolled nodes",
      "totals.nodesSub": "{scanned} scanned",
      "totals.high": "High & critical",
      "totals.highSub": "Critical {critical} · High {high} · KEV {kev}",
      "totals.medium": "Medium",
      "totals.mediumSub": "Low {low} · Unknown {unknown}",
      "totals.actionable": "Fixable findings",
      "totals.actionableSub": "{unfixed} more with no distro fix",
      "totals.schedule": "Scheduled nodes",
      "totals.scheduleSub": "{queued} queued · {running} running",
      "overview.nodes": "Monitored nodes",
      "overview.nodesSub": "Open a node to inspect resources, login baseline, ports and components.",
      "overview.candidates": "Servers available to monitor",
      "overview.candidatesSub": "From ~/.ssh/config. Nothing is scanned until you enroll it.",
      "overview.noCandidates": "No more candidate hosts. Edit ~/.ssh/config and refresh.",
      "overview.refreshCandidates": "Refresh hosts",
      "overview.enroll": "Enroll",
      "overview.noNodes": "No monitored nodes yet.",
      "overview.noNodesSub": "Pick a Linux host from the candidates below.",
      "overview.nodeCount": "{n} nodes",
      "overview.nodeState.on": "Monitored",
      "overview.nodeState.off": "Paused",
      "overview.noSnapshot": "Not scanned yet",
      "overview.lastScan": "Last scan",
      "overview.standard": "Standard scan",
      "overview.scanning": "Scanning",
      "overview.queued": "Queued",
      "overview.viewDetail": "Details",
      "overview.pause": "Pause",
      "overview.resume": "Resume",
      "overview.scheduleOff": "Schedule off",
      "overview.scheduleNext": "Next: {time}",
      "sev.critical": "Critical",
      "sev.high": "High",
      "sev.medium": "Medium",
      "sev.low": "Low",
      "sev.unknown": "Unknown",
      "sev.info": "Info",
      "step.facts": "Facts",
      "step.login": "Login log anomalies",
      "step.web": "Web attack log detection",
      "step.baseline": "Lynis baseline",
      "step.vuln": "Vulnerabilities",
      "step.malware": "YARA / rkhunter",
      "profile.quick": "Quick facts",
      "profile.standard": "Standard scan",
      "profile.full": "Deep scan",
      "node.back": "Back to nodes",
      "node.scanQuick": "Quick scan (facts only)",
      "node.scanStandard": "Standard scan",
      "node.scanFull": "Deep scan (malware)",
      "node.tab.overview": "Overview",
      "node.tab.security": "Security & logs",
      "node.tab.exposure": "Components & exposure",
      "node.tab.schedule": "Scanning & settings",
      "node.resources": "Resources",
      "node.os": "OS",
      "node.kernel": "Kernel",
      "node.cpu": "CPU",
      "node.cores": "{n} cores",
      "node.memory": "Memory (avail / total)",
      "node.disk": "Root disk",
      "node.diskSub": "{free} GB free · {used}% used",
      "node.load": "Load average",
      "node.uptime": "Uptime",
      "node.packages": "System packages",
      "node.packagesSub": "Installed OS packages",
      "node.ports": "Listening ports & services",
      "node.portsEmpty": "No listening ports recorded.",
      "node.portProto": "Proto",
      "node.portAddr": "Address",
      "node.portNum": "Port",
      "node.portProc": "Process",
      "node.services": "System services",
      "node.servicesEmpty": "No running services recorded.",
      "node.servicesEnabled": "Show enabled services ({n})",
      "node.baseline": "Lynis baseline",
      "node.hardeningIndex": "Hardening index",
      "node.baselineSummary": "{warnings} warnings · {suggestions} suggestions · {tests} tests",
      "node.baselineMissing": "No Lynis baseline yet. Prepare lightweight tools under Schedule & tools if missing.",
      "node.topFindings": "Priority findings",
      "node.viewAllFindings": "View all findings for this node",
      "node.noFindings": "No priority findings.",
      "node.noSnapshotTitle": "Node has not been scanned yet",
      "node.noSnapshotSub": "Run Standard or Deep scan from the top right to collect data.",
      "node.lastScanMeta": "Last run: {time} · {profile}",
      "node.resolvedCount": "{n} resolved since previous scan",
      "node.statusSteps": "Latest scan steps",
      "node.sshd": "Effective SSH config (sshd -T)",
      "node.sshdSub": "Potentially risky settings are highlighted.",
      "node.loginLogs": "Login log anomaly scan",
      "node.loginLogsSub": "Reads recent SSH authentication records from auth.log or journald; brute force, success after failures and new login locations become findings.",
      "node.loginLogsEmpty": "No login logs collected yet. Run a Standard or Deep scan.",
      "node.loginWindow": "Window",
      "node.loginWindowDays": "Last {n} days",
      "node.loginSource": "Log source",
      "node.loginFailed": "Failed logins",
      "node.loginAccepted": "Accepted logins",
      "node.loginKnownCountries": "Known successful-login countries/regions",
      "node.loginTopFailed": "Top sources of failed logins",
      "node.loginTopAccepted": "Sources of successful logins",
      "node.loginGeoNote": "Locations are estimated from public IPs via the ipwho.is public API for anomaly hints only; private/reserved addresses are not sent.",
      "node.loginBruteCapped": "{n} more sources crossed the threshold but are shown only in the source table, not as individual findings.",
      "node.webLogs": "Web attack log detection",
      "node.webLogsSub": "Reads Apache/Nginx/Tomcat access logs and common application logs for Java framework/Web exploit signatures, SQL injection, path traversal, sensitive endpoint probing and application login brute force; only aggregated evidence leaves the node.",
      "node.webLogsEmpty": "No Web logs collected yet. Run a Standard or Deep scan; nodes without Web services/logs keep their previous result.",
      "node.webFiles": "Log files read",
      "node.webMatched": "Signature matches",
      "node.webAuthFail": "Auth endpoint failures",
      "node.webPattern": "Matched rules",
      "node.webCount": "Count",
      "node.webAuthTop": "Top auth-failure sources",
      "node.webSuccess": "Success status",
      "node.webGeoNote": "Rules inspect URL/request signatures and status codes only; a match is probing evidence, not proof of exploitation. Access logs do not include POST bodies (application logs that echo payloads are scanned too). Locations are estimated for public IPs via ipwho.is.",
      "web.pattern.log4j_jndi": "Log4j JNDI injection (Log4Shell-class)",
      "web.pattern.spring_spel_rce": "Spring SpEL / parameter binding exploit",
      "web.pattern.struts_ognl_rce": "Struts / OGNL expression injection",
      "web.pattern.fastjson_deser": "Fastjson autoType deserialization",
      "web.pattern.java_deser_payload": "Java native deserialization payload",
      "web.pattern.shiro_rememberme": "Shiro rememberMe deserialization",
      "web.pattern.weblogic_rce": "Known WebLogic RCE paths",
      "web.pattern.confluence_ognl": "Confluence OGNL injection",
      "web.pattern.java_el_rce": "Java expression/reflection execution chain",
      "web.pattern.text4shell": "Commons Text interpolation (Text4Shell-class)",
      "web.pattern.sensitive_java_endpoint": "Java sensitive diagnostic/admin endpoint probe",
      "web.pattern.sqli_probe": "SQL injection probe",
      "web.pattern.path_traversal_probe": "Path traversal / local file read probe",
      "node.loginIp": "Source IP",
      "node.loginCount": "Count",
      "node.loginLocation": "Location",
      "node.loginUsers": "Accounts",
      "node.loginNone": "None",
      "node.sshdUnavailable": "Could not read sshd -T: {reason}",
      "node.sshdKey": "Setting",
      "node.sshdVal": "Value",
      "node.sshdWarn": "Review",
      "node.accounts": "Account summary",
      "node.uidZero": "UID 0 accounts",
      "node.privileged": "Privileged accounts",
      "node.sudoMembers": "sudo group members",
      "node.authKeys": "authorized_keys entries",
      "node.firewall": "Firewall & brute-force protection",
      "node.components": "Application components (non-OS)",
      "node.componentsSub": "OS packages are covered by {engine}; listed below are non-OS components.",
      "node.componentsEmpty": "No non-OS components detected.",
      "node.compName": "Component",
      "node.compVersion": "Version",
      "node.compEco": "Ecosystem",
      "node.compCoverage": "Coverage",
      "node.compPath": "Path",
      "node.runtimes": "Web & Java runtimes",
      "node.runtimesSub": "Apache/Nginx/Java versions and their origin. Runtimes installed by the OS package manager are covered by the OS package vulnerability engines; only non-package builds are checked against upstream lifecycle/version data.",
      "node.runtimesEmpty": "No Apache/Nginx/Java runtimes detected.",
      "node.rtName": "Runtime",
      "node.rtVersion": "Version",
      "node.rtManaged": "Managed by",
      "node.rtBinary": "Path",
      "node.rtManagedPkg": "System package {pkg} {version}",
      "node.rtManagedNone": "Non-package install",
      "node.cov.osv": "OSV matched",
      "node.cov.uncovered": "Not auto-matched",
      "node.scopeTitle": "Scan scope & limits",
      "node.scopeLine1": "The control host only runs this DSH plugin and system ssh; no local scanner or ClamAV is installed.",
      "node.scopeLine2": "Distribution engines: Debian uses debsecan; Ubuntu uses OSV/USN plus Ubuntu Security Notices for large source packages; RHEL-family uses OSV distribution advisories; Alpine uses OSV Alpine; update-only hints are used where no per-CVE source exists; KEV/EPSS are prioritization annotations only.",
      "node.scopeLine3": "Deep scans run low-priority YARA webshell rules and limited rkhunter checks. No active exploitation is performed.",
      "node.yaraLast": "Last YARA: {files} files · {matches} matches · {scope}",
      "node.rkhunterLast": "Last rkhunter: {warnings} warnings · tests {tests}",
      "node.vulnScope": "OSV scope: {queried}/{total} upgradable source packages ({fallback} large packages fell back to update notices).",
      "node.vulnScopeUsn": "OSV/USN scope: {queried}/{total} upgradable source packages; {usn} large packages enriched with CVEs, {fallback} still update-only.",
      "node.scheduleTitle": "Scheduled scans",
      "node.scheduleHint": "Runs fire while DSH is running. Missed runs trigger once on next start.",
      "node.scheduleEnable": "Enable scheduled scans",
      "node.scheduleFrequency": "Frequency",
      "node.scheduleProfile": "Profile",
      "node.scheduleTime": "Time",
      "node.scheduleWeekday": "Weekday",
      "node.scheduleNext": "Next run",
      "node.scheduleSave": "Save schedule",
      "node.scheduleNotEnabled": "Scheduled scans are off",
      "node.schedulePausedHint": "Node is paused; the schedule will not trigger.",
      "freq.hourly": "Hourly (top of hour)",
      "freq.every6h": "Every 6 hours (00/06/12/18)",
      "freq.every12h": "Every 12 hours (00/12)",
      "freq.daily": "Daily",
      "freq.weekly": "Weekly",
      "weekday.0": "Sun",
      "weekday.1": "Mon",
      "weekday.2": "Tue",
      "weekday.3": "Wed",
      "weekday.4": "Thu",
      "weekday.5": "Fri",
      "weekday.6": "Sat",
      "node.depsTitle": "Lightweight node tools",
      "node.depsText": "Installs or confirms python3 and lightweight tools such as lynis, yara and rkhunter via apt / dnf / apk. No third-party repositories such as EPEL are added automatically; no ClamAV or daemon is installed.",
      "node.depsButton": "Prepare tools",
      "node.modulesTitle": "Scan modules & adaptive loading",
      "node.modulesSub": "By default, modules, log signature packs and vulnerability feeds are chosen from what the node actually runs. You can also force a module on or off per node. Disabled modules keep their last results without judging remediation.",
      "node.modulesAuto": "Auto-discover (recommended)",
      "node.modulesOn": "Always on",
      "node.modulesOff": "Off",
      "node.modulesSave": "Save module policy",
      "node.modulesActive": "Currently active",
      "node.modulesAdaptive": "Adaptively loaded",
      "node.modulesEcosystems": "Vulnerability ecosystems",
      "node.modulesPacks": "Log signature packs",
      "node.modulesLifecycle": "Runtime lifecycle",
      "node.modulesNone": "None",
      "node.modulesStale": "This snapshot predates discovery data; run a scan to see module decisions.",
      "node.modulesPacksNote": "Web signatures: all 13 rules (including probes for frameworks not installed here, to avoid missing attack evidence)",
      "settings.defaultEnrollTitle": "Hosts enrolled by default",
      "settings.defaultEnrollSub": "Stored locally only. The public default is empty and enrolls no host; enter ~/.ssh/config aliases (comma or newline separated) to be enrolled on first start only when present and passing the Linux preflight. Existing enrolled nodes are unaffected.",
      "settings.defaultEnrollPlaceholder": "e.g. node-a, node-b",
      "settings.defaultEnrollSave": "Save default enrolment list",
      "node.packageCountMeta": "{n} OS packages",
      "nodes.totalShown": "Showing {shown} of {total} nodes",
      "jobs.totalShown": "Showing {shown} of {total} jobs",
      "cov.deployedTitle": "Deployed components & runtimes",
      "cov.deployedSub": "Components and runtimes share one table: OS-package-managed runtimes are covered by the distribution vulnerability engines, standalone runtimes are evaluated against upstream lifecycle data, and application components show their ecosystem coverage.",
      "cov.deployedEmpty": "No non-OS components or runtimes detected yet.",
      "cov.typeComponent": "Component",
      "cov.typeRuntime": "Runtime",
      "cov.coveredOs": "Covered by OS packages",
      "cov.coveredLifecycle": "Upstream lifecycle",
      "cov.uncovered": "No data source",
      "cov.portsSub": "Ports, processes and identified service types come from read-only collection; system services are folded below.",
      "cov.aiSectionTitle": "AI expansion suggestions",
      "cov.policiesHint": "Policy switches apply to this node only and affect coverage and baseline findings on subsequent scans; they do not change inventory or history.",
      "cov.title": "Components & runtimes · dynamic coverage policy",
      "cov.subtitle": "Discovers manifests and runtimes actually deployed on the server and uses built-in coverage policies to decide which vulnerability ecosystems to query and which baseline checks to enable; new ecosystems mostly add declarative rules rather than changing the scan flow.",
      "cov.tier": "Support tier",
      "cov.manager": "Package manager",
      "cov.vulnCoverage": "Vulnerability coverage",
      "cov.vuln.advisory": "Distribution advisories (OSV)",
      "cov.vuln.update-only": "Available-update hints only",
      "cov.vuln.none": "OS package engine not enabled",
      "cov.services": "Detected service hints",
      "cov.servicesEmpty": "No known service identified from listening ports",
      "cov.targets": "Component ecosystem coverage",
      "cov.targetsEmpty": "No coverable application component ecosystem detected",
      "cov.target.policy": "Policy",
      "cov.target.count": "{n} components",
      "cov.target.sources": "Manifest sources",
      "cov.target.disabled": "Disabled locally",
      "cov.gaps": "Coverage gaps & notes",
      "cov.noGaps": "No coverage gaps found",
      "cov.gapsCount": "{n} coverage gaps",
      "cov.policies": "Policy switches (per-node overrides)",
      "cov.policiesNote": "Built-in library + local overrides; no remote subscription, and policies cannot carry scripts or arbitrary URLs. Disabling an item stops generating findings for it (history is preserved).",
      "cov.level.required": "Required",
      "cov.level.recommended": "Recommended",
      "cov.on": "On",
      "cov.off": "Off",
      "cov.limitations": "Known limitations",
      "cov.stale": "This old snapshot has no coverage policy data; run a scan again.",
      "cov.ai.suggest": "AI suggest expansion",
      "cov.ai.suggesting": "AI is analysing…",
      "cov.ai.resuggest": "Ask AI again",
      "cov.ai.needConsent": "Confirm the AI data-sending notice before generating suggestions",
      "cov.ai.draftTitle": "AI expansion suggestions (draft, awaiting your review)",
      "cov.ai.appliedTitle": "Applied AI policy changes",
      "cov.ai.classifications": "Component classification suggestions (advisory; do not change inventory)",
      "cov.ai.policyChanges": "Suggested policy changes",
      "cov.ai.notes": "Notes",
      "cov.ai.apply": "Apply policy changes",
      "cov.ai.dismiss": "Dismiss",
      "cov.ai.applied": "Applied",
      "cov.ai.pending": "Pending review",
      "cov.target.countLabel": "Components",
      "cov.ai.applyHint": "Nothing is written to local policy until you click apply; classifications are advisory only. Applying policy changes schedules a Standard scan.",
      "cov.ai.explain": "Only on click, sends a redacted summary (component names/versions/ecosystems, service types/ports/process names, coverage gaps and the built-in policy catalog). Hostnames, IPs, paths, raw logs and configuration content are not sent.",
      "ai.title": "AI security assistant (DSH default model)",
      "ai.entry": "AI assistant",
      "ai.entryOn": "On",
      "ai.entryOff": "Off",
      "ai.entryTitle": "Open AI assistant settings",
      "ai.consentTitle": "Set up the AI security assistant",
      "ai.manageTitle": "AI assistant settings",
      "ai.subtitle": "DSH Smart Audit calls the current DSH default model on this control plane to produce advisory triage and remediation suggestions only; it never executes remediation or changes finding state.",
      "ai.defaultModel": "DSH default model",
      "ai.noModel": "No usable DSH default model is available",
      "ai.available": "Model service available",
      "ai.unavailable": "Model service unavailable",
      "ai.enabled": "Data-sharing consent given",
      "ai.notEnabled": "Data-sharing consent not given",
      "ai.noticeSent": "Sanitized data sent (JSON): OS/kernel/arch and resource summary, listening port numbers, runtime and component names/versions, installed optional tool names, up to 25 open findings in scan order (severity/type/redacted title/CVE/package/installed & fixed versions/remediation kind — not the full list), aggregate counts. Only when you click \"AI suggest expansion\", a redacted component-classification and coverage-policy summary is also sent (component names/versions/ecosystems, service types/ports/process names, coverage gaps and the built-in policy catalog); hostnames, IPs, paths, raw logs and configuration content are not sent.",
      "ai.noticeNotSent": "Never sent: raw logs, log evidence snippets, file paths, request content, source IPs/hostnames/usernames (IPs inside titles are replaced with placeholders), notes, SSH configuration or any credentials.",
      "ai.noticeProvider": "This data is sent to the provider of the current DSH default model. Confirm that you understand and agree before enabling. The model is called only when you confirm or click a generate button.",
      "ai.consentScope": "Consent applies per model provider: switching the default model under the same provider does not require re-confirmation; a provider change does.",
      "ai.consentProviderAt": "Consented provider/model: {provider} / {model}",
      "ai.consentInvalidNote": "The default model's provider changed; the previous consent is invalid and must be re-confirmed.",
      "ai.collapsedSummary": "AI is enabled. Expand to review the data-sharing scope or revoke consent.",
      "ai.expandNotice": "Show details",
      "ai.collapseNotice": "Hide details",
      "ai.consentProviderChanged": "The provider of the DSH default model changed. Re-confirm data sharing before using AI triage.",
      "ai.consentGranted": "Data-sharing consent given: {time}",
      "ai.confirm": "I understand and consent to this data sharing",
      "ai.reconfirm": "Re-confirm and consent to data sharing",
      "ai.revoke": "Revoke AI data-sharing consent",
      "ai.advisoryOnly": "AI advice is advisory only: it never repairs, blocks, or changes policy automatically. Normal scans continue if the model is unavailable.",
      "ai.adviceTitle": "AI triage & remediation advice",
      "ai.adviceSub": "Uses the current DSH default model on this scan's sanitized summary (up to 25 open findings in scan order, not the full list). Results stay local and do not affect finding status, acknowledgements, or remediation approvals.",
      "ai.needConsent": "AI triage is not enabled: data sharing must be confirmed first.",
      "ai.goConsent": "Go to Overview to review and accept data sharing",
      "ai.nodeSnapshotRequired": "This node has no scan snapshot yet; run a scan first.",
      "ai.analyze": "Generate AI triage",
      "ai.reanalyze": "Regenerate AI triage",
      "ai.clear": "Clear AI result",
      "ai.errorTitle": "AI triage failed",
      "ai.empty": "No AI triage yet. Click Generate to send this scan's sanitized summary to the DSH default model.",
      "ai.reasonNoModel": "No usable DSH default model is available right now, so AI triage cannot run. Normal scans and remediation are unaffected.",
      "ai.reasonNoSnapshot": "This node has no scan snapshot yet; run a scan first, then generate AI triage.",
      "ai.busy": "AI triage in progress… (up to ~75 s)",
      "ai.viewPlan": "View repair plan",
      "ai.jumpFinding": "Locate this finding",
      "ai.riskLevel": "Model risk assessment",
      "ai.modelUsed": "Model",
      "ai.elapsed": "Elapsed",
      "ai.usageValue": "{input} input / {output} output tokens",
      "ai.summary": "Overall assessment",
      "ai.priorities": "Priority items",
      "ai.recommendations": "Recommended actions",
      "ai.caveats": "Needs human confirmation / evidence gaps",
      "ai.confidence.high": "high confidence",
      "ai.confidence.medium": "medium confidence",
      "ai.confidence.low": "low confidence",
      "ai.action.existing_plan": "Can use existing repair plan",
      "ai.action.manual_guidance": "Manual guidance",
      "ai.action.verify_first": "Verify evidence first",
      "ai.action.observe": "Observe",
      "ai.basedOn": "Based on scan",
      "ai.analyzedAt": "Generated at",
      "ai.snapshotUpdated": "Snapshot updated; consider regenerating AI triage",
      "ai.storedLocally": "Result is stored only in local DSH Smart Audit state",
      "modules.facts": "Facts & component discovery",
      "modules.login": "SSH login anomalies",
      "modules.web": "Web attack logs",
      "modules.baseline": "Lynis baseline (weekly/topology change)",
      "modules.vuln": "OS & component vulnerabilities",
      "modules.config": "sysctl hardening",
      "modules.malware": "YARA / rkhunter (Deep scan only)",
      "node.depsPrepared": "Last prepared: {time}",
      "node.depsOk": "Succeeded",
      "node.depsError": "Failed",
      "node.dangerTitle": "Monitoring scope",
      "node.remove": "Remove node",
      "node.removeHint": "Removes the node and schedule from this plugin only. ~/.ssh/config and installed software are untouched.",
      "findings.title": "Findings",
      "findings.subtitle": "Latest results across enrolled nodes. Engines that did not complete keep their previous results and are marked.",
      "findings.nodeAll": "All nodes",
      "filter.node": "Filter by node",
      "filter.severity": "Filter by severity",
      "filter.category": "Filter by category",
      "filter.search": "Search findings",
      "findings.severityAttention": "Priority (medium/high/critical)",
      "findings.severityAll": "All severities",
      "findings.categoryAll": "All categories",
      "findings.cat.vulnerability": "Vulnerability",
      "findings.cat.baseline": "Baseline warning",
      "findings.cat.hardening": "Hardening",
      "findings.cat.malware": "Malware",
      "findings.cat.rootkit": "Rootkit warning",
      "findings.cat.login": "Login anomaly",
      "findings.cat.configuration": "Hardening configuration",
      "findings.cat.web": "Web attack logs",
      "findings.search": "Search title, CVE, package or evidence…",
      "findings.showing": "Showing {shown} / {total}",
      "findings.showingRange": "Showing {from}–{to} · {matched} matched · {all} total",
      "findings.archiveTitle": "Acknowledged archive ({n})",
      "findings.selectPage": "Select this page ({n})",
      "findings.selectArchive": "Select matching archived ({n})",
      "findings.unselectArchive": "Unselect archived",
      "findings.archiveHint": "Archived history stays collapsed; expand to review or un-acknowledge",
      "findings.archiveCount": "{total} archived, {matched} match current filters",
      "findings.archiveNoMatch": "No archived records match the current filters",
      "findings.more": "Show more",
      "findings.actionableOnly": "System-level fixable only (packages/sysctl)",
      "findings.onlyNew": "New only",
      "findings.reset": "Reset filters",
      "findings.sortLabel": "Sort",
      "findings.sort.severity": "Severity",
      "findings.sort.package": "Package",
      "findings.sort.title": "Title",
      "findings.empty": "No findings match the current filters",
      "findings.emptyHint": "Possible causes: filters too narrow, or records were acknowledged and moved to the archive below.",
      "findings.emptyReset": "Reset filters",
      "findings.emptyShowAck": "Open acknowledged archive ({n})",
      "findings.new": "New",
      "findings.planGroup": "Create grouped plan ({n} CVEs)",
      "findings.remediationGroup": "Grouped plan ({n} CVEs)",
      "findings.planConfig": "Create hardening plan",
      "findings.kev": "KEV exploited",
      "findings.kevRansomware": "Ransomware",
      "findings.kevDetail": "CISA KEV: exploited since {date}",
      "findings.epss": "EPSS {p}%",
      "findings.epssTitle": "EPSS estimated probability of exploitation in 30 days",
      "findings.upgradeGuide": "Manual upgrade guidance",
      "findings.acknowledge": "Acknowledge",
      "findings.acknowledgeHint": "Future scans will not highlight this risk by default; it moves into the Acknowledged archive at the bottom and can be restored from there",
      "findings.acknowledged": "Acknowledged",
      "findings.unacknowledge": "Un-acknowledge",
      "findings.ackHidden": "{n} acknowledged records archived · collapsed by default",
      "findings.ackNote": "Acknowledgement note",
      "findings.batchSelect": "Select this risk",
      "findings.batchOrder": "Order",
      "findings.batchMax": "Select up to {n} items at a time",
      "findings.selectAllResults": "Select all current results ({n})",
      "findings.unselectAllResults": "Unselect current results",
      "findings.batchCreate": "Create ordered repair batch ({n})",
      "findings.batchClear": "Clear selection",
      "findings.batchSelected": "{n} selected, executed in this order",
      "findings.batchMoveUp": "Up",
      "findings.batchMoveDown": "Down",
      "findings.batchRemove": "Remove",
      "findings.batchNotFixable": "This item is not eligible for automated batch repair; handle it manually",
      "findings.selectedSummary": "{n} selected",
      "findings.selectedRepair": "{n} batch-fixable",
      "findings.selectedAckOnly": "{n} acknowledge-only",
      "findings.selectedAcknowledged": "{n} acknowledged",
      "findings.batchRepair": "Create batch repair ({n})",
      "findings.selectRepairTop": "Select first {n} fixable groups",
      "findings.smartBatch": "Smart-aggregate selected with AI ({n})",
      "findings.smartAll": "Smart-aggregate all fixable with AI ({n})",
      "findings.smartBatchHint": "Groups by source package/system, skips items that cannot be auto-fixed, and asks AI to suggest the execution order; every plan still needs your review and approval",
      "findings.keepRepairTop": "Keep first {n} fixable groups",
      "findings.outOfFilter": "{n} selected items are outside the current filter and will still be included.",
      "findings.removeOutOfFilter": "Remove them",
      "findings.batchAcknowledge": "Acknowledge selected ({n})",
      "findings.batchUnacknowledge": "Un-acknowledge selected ({n})",
      "findings.repairNothing": "No batch-fixable items selected",
      "findings.repairLimit": "A batch holds up to {n} remediation plans (same source package or same-node sysctl items merge automatically); remove some groups and try again",
      "findings.mixedSelectionHint": "{n} selected items cannot join a repair batch and only participate in acknowledgement actions.",
      "findings.repairOrder": "Repair order",
      "findings.orderHint": "The badge at the start of a row is its repair order; use the row's ↑ ↓ buttons to adjust it.",
      "findings.stale": "Previous",
      "findings.staleHint": "This engine did not finish on the last run; showing its previous result.",
      "findings.lastResult": "Last result (module disabled)",
      "findings.estimated": "Estimated",
      "findings.basis": "Basis",
      "findings.engine": "Engine",
      "findings.package": "Package / component",
      "findings.installed": "Installed",
      "findings.fixed": "Fixed in",
      "findings.evidence": "Evidence",
      "findings.links": "References",
      "findings.remediation": "Remediation",
      "findings.plan": "Create remediation plan",
      "findings.openPlan": "Open remediation plan",
      "findings.manualFix": "Manual follow-up",
      "findings.nodePausedHint": "Node is paused; resume monitoring to create a plan.",
      "engine.debsecan": "debsecan (Debian)",
      "engine.osv": "OSV (Ubuntu)",
      "engine.osv-components": "OSV (components)",
      "engine.web": "Web attack logs",
      "engine.lifecycle": "Runtime lifecycle",
      "engine.lynis": "Lynis baseline",
      "engine.yara": "YARA webshells",
      "engine.rkhunter": "rkhunter checks",
      "jobs.title": "Scan runs",
      "jobs.subtitle": "Jobs run one at a time to keep node load bounded; recent summaries only.",
      "jobs.nodeAll": "All nodes",
      "jobs.empty": "No runs yet",
      "jobs.emptyHint": "Run a scan from Overview; the last 30 runs appear here.",
      "jobs.goOverview": "Go to Overview",
      "jobs.batchSection": "Batch repair runs (managed in Remediation)",
      "jobs.aiSection": "AI triage in progress",
      "jobs.trigger.manual": "Manual",
      "jobs.trigger.schedule": "Scheduled",
      "jobs.trigger.verification": "Verification",
      "jobs.status.queued": "Queued",
      "jobs.status.running": "Running",
      "jobs.status.succeeded": "Succeeded",
      "jobs.status.partial": "Partial",
      "jobs.status.failed": "Failed",
      "jobs.started": "Started",
      "jobs.finished": "Finished",
      "jobs.duration": "Duration",
      "jobs.error": "Error",
      "jobs.summaryLine": "Critical {critical} · High {high} · Medium {medium} · Fixable {actionable}",
      "remediation.title": "Remediation plans",
      "remediation.subtitle": "Every action requires your review and approval. Covers distro security upgrades and sysctl hardening; package upgrades have no automatic rollback, sysctl can be rolled back with one click; services or hosts are never restarted automatically.",
      "remediation.empty": "No remediation plans yet",
      "remediation.emptyHint": "Expand a fixable vulnerability under Findings to create a plan.",
      "remediation.openFindings": "Go to findings",
      "remediation.status.planned": "Awaiting approval",
      "remediation.status.applying": "Applying",
      "remediation.status.applied": "Applied, verifying",
      "remediation.status.verified": "Upgraded; not seen in rescan",
      "remediation.status.still_present": "Still present",
      "remediation.status.failed": "Failed",
      "remediation.status.verification_failed": "Recheck failed",
      "remediation.status.unsupported": "Not auto-fixable",
      "remediation.status.stale": "Stale",
      "remediation.status.expired": "Expired",
      "remediation.status.rolled_back": "Rolled back",
      "remediation.changes": "Version changes",
      "remediation.package": "Package",
      "remediation.from": "Current",
      "remediation.to": "Target",
      "remediation.command": "Command preview",
      "remediation.impact": "Impact",
      "remediation.rollback": "Rollback notes",
      "remediation.expires": "Valid until",
      "remediation.approve": "Review and approve",
      "remediation.waitingRescan": "Upgrade applied; waiting for the verification scan.",
      "remediation.waitingRescanSysctl": "Hardening applied; waiting for the verification scan.",
      "remediation.pendingTitle": "Pending & in progress",
      "remediation.historyTitle": "Past plans",
      "remediation.tabsLabel": "Remediation stages",
      "remediation.tabTodo": "To do ({n})",
      "remediation.tabActive": "Running & recheck ({n})",
      "remediation.tabHistory": "History ({n})",
      "remediation.tabWork": "Pending & in progress ({n})",
      "remediation.workEmpty": "Nothing pending or in progress",
      "remediation.workEmptyHistoryHint": "Finished repairs are archived under History — open it below.",
      "remediation.viewHistory": "View history",
      "remediation.groupTodoBatches": "Batches awaiting confirmation or resumable ({n})",
      "remediation.groupTodoPlans": "Single plans awaiting confirmation ({n})",
      "remediation.groupActiveBatches": "Running batches ({n})",
      "remediation.groupActivePlans": "Running or awaiting-recheck single plans ({n})",
      "remediation.groupHistoryPlans": "Past single plans ({n})",
      "remediation.groupHistoryBatches": "Past batches ({n})",
      "remediation.historyFilterLabel": "History type",
      "remediation.historyFilterAll": "All ({n})",
      "remediation.historyFilterPlan": "Single plans ({n})",
      "remediation.historyFilterBatch": "Batches ({n})",
      "remediation.todoEmpty": "Nothing is waiting for your confirmation",
      "remediation.todoEmptyHint": "Generate a repair plan or an AI-aggregated batch from Findings and it will appear here for confirmation.",
      "remediation.activeEmpty": "Nothing is running or awaiting recheck",
      "remediation.activeEmptyHint": "Approved repairs show their progress and recheck result here.",
      "remediation.historyEmpty": "No repair history yet",
      "remediation.historyEmptyKind": "No history records of this type",
      "remediation.spotlightPlan": "New repair plan",
      "remediation.spotlightBatch": "New batch repair",
      "remediation.spotlightPlannedHint": "Review the plan details below, then confirm; nothing changes on the server before you approve.",
      "remediation.spotlightAppliedHint": "Confirmed — applying or awaiting recheck; its record appears in the list below.",
      "remediation.spotlightRecheckHint": "The recheck did not pass; see the record below to retry or handle it.",
      "remediation.spotlightDoneHint": "This repair has finished; its record is under History.",
      "remediation.spotlightBlockedHint": "This plan cannot run or is no longer valid; see the reason below. Nothing on the server was changed.",
      "remediation.spotlightBatchPlannedHint": "Review the batch order and contents below, then approve the batch; items run one by one with rechecks.",
      "remediation.spotlightBatchRunningHint": "The batch is running; progress is shown under Running & recheck below.",
      "remediation.spotlightBatchResumeHint": "The batch stopped or partially completed; resume remaining items below.",
      "remediation.spotlightBatchDoneHint": "The batch has finished; its record is under History.",
      "remediation.historyArchive": "Past repairs ({n})",
      "remediation.historyHint": "Finished repairs stay collapsed; expand to page through them newest first",
      "remediation.blockedTitle": "Blocked or invalid ({n})",
      "remediation.unsupportedHint": "This plan was not executed and nothing on the server was changed. Use Regenerate plan to simulate dependencies again; if it is still blocked, review the packages in the reason above manually or fix them by hand and rescan.",
      "remediation.batchDrawer": "Batch repair ({n})",
      "remediation.batchDrawerHint": "Collapsed by default — open to view batches and execution order",
      "remediation.batchActive": "{n} in progress",
      "remediation.batchPending": "{n} awaiting approval",
      "remediation.verification": "Verification",
      "remediation.recheck": "Run recheck",
      "remediation.replan": "Regenerate plan",
      "remediation.planDetails": "Plan changes & rollback notes",
      "remediation.rollbackNow": "Roll back config",
      "remediation.setting": "Setting",
      "remediation.cves": "Related CVEs",
      "remediation.restartCheck": "Post-upgrade restart check",
      "remediation.rebootRequired": "Host reboot required",
      "remediation.servicesToRestart": "Services needing restart",
      "remediation.noRestartNeeded": "No services detected needing restart",
      "remediation.needrestartUnavailable": "needrestart is not installed; review running services manually",
      "batch.title": "Batch repair",
      "batch.subtitle": "One confirmation covers the batch; items run sequentially with verification. A failure stops the batch and the remaining items can be resumed manually.",
      "batch.created": "Created",
      "batch.approved": "Batch approved",
      "batch.started": "Started",
      "batch.finished": "Finished",
      "batch.order": "Execution order",
      "batch.smartBadge": "AI-assisted",
      "batch.aiAdvice": "AI ordering advice",
      "batch.aiFallback": "AI did not rank this batch ({reason}); ordered deterministically by KEV, severity and EPSS.",
      "batch.count": "{n} plans",
      "batch.historyTitle": "Past batches ({n})",
      "batch.compactSettings": "{n} settings",
      "batch.compactReboot": "Reboot required",
      "batch.compactServices": "{n} services to restart",
      "batch.compactRollback": "Rollback notes included",
      "batch.approve": "Approve and run batch",
      "batch.resume": "Continue remaining",
      "batch.failedResumeNote": "Failed items are not retried automatically; Continue remaining skips them and runs subsequent pending items.",
      "batch.status.planned": "Awaiting approval",
      "batch.status.running": "Running",
      "batch.status.completed": "Completed",
      "batch.status.stopped": "Stopped",
      "batch.status.partial": "Partially completed",
      "batch.itemStatus.pending": "Pending",
      "batch.itemStatus.running": "Running",
      "batch.itemStatus.verifying": "Awaiting verification",
      "batch.itemStatus.verified": "Verified",
      "batch.itemStatus.failed": "Failed",
      "remediation.restartNote": "Restart or reload the affected services or host so the upgrade takes effect at runtime.",
      "remediation.expiredLocal": "Plan has expired; create a new plan",
      "remediation.waitJobs": "Wait for running or queued jobs to finish",
      "remediation.backup": "Node backup dir",
      "remediation.output": "Output tail",
      "remediation.created": "Created",
      "remediation.approved": "Approved",
      "remediation.finished": "Finished",
      "remediation.reason": "Reason",
      "remediation.dependencies": "Dependencies upgraded alongside the target",
      "remediation.newPackages": "New dependency packages installed by this upgrade",
      "modal.approveTitle": "Confirm security upgrade",
      "modal.approveIntro": "Review the version changes, impact and rollback notes below. Approving executes immediately on the target node.",
      "modal.checkbox": "I have reviewed the changes, impact and rollback notes, and confirm running now",
      "modal.approveButton": "Approve & run",
      "modal.approveSysctlTitle": "Apply sysctl hardening",
      "modal.approveSysctlIntro": "Review the kernel parameter changes (current → target), impact and rollback notes. Approving writes them to the node immediately.",
      "modal.approveSysctlCheckbox": "I have reviewed the parameter changes, impact and rollback notes, and confirm applying now",
      "modal.approveSysctlButton": "Apply hardening",
      "modal.busyHint": "Waited {s} s. Validation and execution can take minutes; do not close or refresh this page.",
      "attention.title": "Needs your attention",
      "attention.plans": "Plans awaiting approval {n}",
      "attention.recheck": "Awaiting re-scan {n}",
      "attention.batches": "Resumable batches {n}",
      "attention.running": "Running jobs {n}",
      "attention.aiBusy": "AI triage in progress",
      "modal.removeTitle": "Remove node from monitoring?",
      "modal.removeBody": "{alias} will be removed from this plugin and its schedule stopped. ~/.ssh/config and installed software are untouched.",
      "modal.removeButton": "Remove",
      "modal.prepareTitle": "Prepare lightweight node tools?",
      "modal.prepareBody": "Runs apt-get update on {alias} and installs or confirms python3, lynis, yara and rkhunter (plus debsecan on Debian). No ClamAV or daemon is installed.",
      "modal.prepareButton": "Prepare tools",
      "modal.rollbackTitle": "Confirm configuration rollback",
      "modal.rollbackIntro": "This will restore the pre-hardening sysctl values on the node. Review the changes below before confirming.",
      "modal.rollbackCheckbox": "I have reviewed the rollback and confirm restoring the previous configuration now",
      "modal.rollbackButton": "Roll back",
      "modal.batchTitle": "Confirm ordered batch repair",
      "modal.batchIntro": "After confirmation, items are validated, applied and verified in this order. A failure stops later items; upgrades and hardening never restart services automatically.",
      "modal.batchCheckbox": "I reviewed every plan, the execution order and rollback notes, and confirm starting this batch",
      "modal.batchButton": "Confirm and start",
      "modal.batchResumeTitle": "Confirm resuming remaining batch items",
      "modal.batchResumeIntro": "Only the pending items shown below will run; failed items are not retried. Review and confirm again.",
      "modal.batchResumeCheckbox": "I reviewed the remaining items and confirm continuing",
      "modal.batchResumeButton": "Confirm continue",
      "modal.ackTitle": "Acknowledge risk",
      "modal.ackIntro": "Acknowledged risks are no longer highlighted by default on future scans, but remain in the data. You can review or revoke them under Show acknowledged.",
      "modal.ackNoteLabel": "Note (optional)",
      "modal.ackNotePlaceholder": "For example: accepted risk, waiting for maintenance window, blocked by a dependency…",
      "modal.ackButton": "Acknowledge",
      "modal.batchAckTitle": "Acknowledge selected risks",
      "modal.batchAckIntro": "This marks the {n} selected risks as acknowledged. Future scans will not highlight them by default; you can revoke them under Show acknowledged.",
      "modal.batchAckButton": "Mark acknowledged",
      "error.prefix": "Error: ",
      "stepStatus.pending": "Pending",
      "stepStatus.running": "Running",
      "stepStatus.ok": "OK",
      "stepStatus.partial": "Partial",
      "stepStatus.missing_dependency": "Missing tool",
      "stepStatus.skipped": "Skipped",
      "stepStatus.error": "Error",
      "engine.status.ok": "OK",
      "engine.status.missing": "Missing",
      "engine.status.error": "Error",
      "engine.status.skipped": "Skipped",
      "controlPlane.badge": "No local scanner",
      "poll.failed": "Live updates interrupted; retrying…",
    }

    const CSS = `
.sc-root{flex:1 1 auto;min-height:0;min-width:0;overflow-y:auto;overflow-x:hidden;overscroll-behavior:contain;
  background:var(--dsw-alias-bg-module-platform,var(--dsw-alias-bg-layer-1));
  color:var(--dsw-alias-label-primary);font-size:13px;line-height:1.5;
  scrollbar-width:auto;scrollbar-color:var(--dsw-alias-scrollbar-bg-l2) transparent}
.sc-root::-webkit-scrollbar{width:10px;height:10px}
.sc-root::-webkit-scrollbar-thumb{background:var(--dsw-alias-scrollbar-bg-l2);border:2px solid transparent;border-radius:999px;background-clip:content-box}
.sc-root::-webkit-scrollbar-thumb:hover{background:var(--dsw-alias-scrollbar-hover-l2);background-clip:content-box}
.sc-inner{max-width:1160px;margin:0 auto;padding:22px 24px 44px;display:flex;flex-direction:column;gap:16px;min-width:0;box-sizing:border-box}
.sc-head{display:flex;align-items:flex-start;justify-content:space-between;gap:14px;flex-wrap:wrap}
.sc-brand{display:flex;align-items:center;gap:12px;min-width:0}
.sc-logo{width:38px;height:38px;border-radius:var(--dsw-radius-md);display:flex;align-items:center;justify-content:center;flex:0 0 auto;
  color:var(--dsw-alias-state-business-primary);
  background:color-mix(in srgb,var(--dsw-alias-state-business-primary) 12%,var(--dsw-alias-bg-layer-2));
  border:.5px solid color-mix(in srgb,var(--dsw-alias-state-business-primary) 28%,var(--dsw-alias-border-l2))}
.sc-title-row{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.sc-h1{margin:0;font-size:19px;font-weight:650;line-height:1.25;letter-spacing:-0.01em}
.sc-sub{margin:2px 0 0;font-size:12px;color:var(--dsw-alias-label-secondary)}
.sc-head-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.sc-tabs{display:flex;align-items:center;gap:4px;border-bottom:.5px solid var(--dsw-alias-border-l2);padding-bottom:0;overflow-x:auto}
.sc-tab{appearance:none;background:none;border:none;border-bottom:2px solid transparent;margin-bottom:-1px;
  padding:8px 12px;font:inherit;font-size:13px;font-weight:500;color:var(--dsw-alias-label-secondary);
  cursor:pointer;display:inline-flex;align-items:center;gap:6px;white-space:nowrap;
  transition:color .14s ease,border-color .14s ease}
.sc-tab:hover{color:var(--dsw-alias-label-primary)}
.sc-tab.active{color:var(--dsw-alias-label-primary);border-bottom-color:var(--dsw-alias-state-business-primary);font-weight:600}
.sc-subtabs{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.sc-subtab{appearance:none;background:var(--dsw-alias-bg-layer-2);border:.5px solid var(--dsw-alias-border-l2);
  border-radius:var(--dsw-radius-sm);padding:5px 11px;font:inherit;font-size:12px;font-weight:500;
  color:var(--dsw-alias-label-secondary);cursor:pointer;white-space:nowrap}
.sc-subtab:hover{color:var(--dsw-alias-label-primary);background:var(--dsw-alias-interactive-bg-hover)}
.sc-subtab.active{color:var(--dsw-alias-state-business-primary);
  background:color-mix(in srgb,var(--dsw-alias-state-business-primary) 10%,var(--dsw-alias-bg-layer-2));
  border-color:color-mix(in srgb,var(--dsw-alias-state-business-primary) 35%,var(--dsw-alias-border-l2));font-weight:600}
.sc-banner{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:9px 12px;
  border-radius:var(--dsw-radius-md);font-size:12px;border:.5px solid var(--dsw-alias-border-l2);
  background:var(--dsw-alias-bg-layer-2)}
.sc-banner.err{color:var(--dsw-alias-state-error-primary);
  background:color-mix(in srgb,var(--dsw-alias-state-error-primary) 9%,var(--dsw-alias-bg-layer-2));
  border-color:color-mix(in srgb,var(--dsw-alias-state-error-primary) 30%,var(--dsw-alias-border-l2))}
.sc-banner.ok{color:var(--dsw-alias-state-success-primary);
  background:color-mix(in srgb,var(--dsw-alias-state-success-primary) 9%,var(--dsw-alias-bg-layer-2));
  border-color:color-mix(in srgb,var(--dsw-alias-state-success-primary) 30%,var(--dsw-alias-border-l2))}
.sc-stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:10px}
.sc-stat{padding:12px 14px;border-radius:var(--dsw-radius-md);background:var(--dsw-alias-bg-layer-2);
  border:.5px solid var(--dsw-alias-border-l2);display:flex;flex-direction:column;gap:3px;min-width:0}
.sc-stat.tone-danger{border-left:3px solid var(--dsw-alias-state-error-primary)}
.sc-stat.tone-warn{border-left:3px solid var(--dsw-alias-state-warn-primary)}
.sc-stat.tone-ok{border-left:3px solid var(--dsw-alias-state-success-primary)}
.sc-stat.tone-brand{border-left:3px solid var(--dsw-alias-state-business-primary)}
.sc-stat-label{font-size:11px;color:var(--dsw-alias-label-secondary);font-weight:500}
.sc-stat-value{font-size:22px;font-weight:680;line-height:1.15;font-variant-numeric:tabular-nums}
.sc-stat-sub{font-size:11px;color:var(--dsw-alias-label-secondary)}
.sc-card{background:var(--dsw-alias-bg-layer-2);border:.5px solid var(--dsw-alias-border-l2);
  border-radius:var(--dsw-radius-lg);padding:14px 16px;display:flex;flex-direction:column;gap:12px;min-width:0}
.sc-sec-head{display:flex;align-items:flex-start;justify-content:space-between;gap:10px;flex-wrap:wrap}
.sc-sec-title{margin:0;font-size:14px;font-weight:650}
.sc-sec-sub{margin:2px 0 0;font-size:12px;color:var(--dsw-alias-label-secondary)}
.sc-nodes{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(320px,100%),1fr));gap:12px}
.sc-node{background:var(--dsw-alias-bg-layer-1);border:.5px solid var(--dsw-alias-border-l2);
  border-radius:var(--dsw-radius-md);padding:14px;display:flex;flex-direction:column;gap:10px;min-width:0}
.sc-node.off{opacity:.78}
.sc-node-head{display:flex;align-items:flex-start;justify-content:space-between;gap:8px}
.sc-node-title{display:flex;align-items:center;gap:7px;font-size:14px;font-weight:650}
.sc-node-host{font-size:11px;color:var(--dsw-alias-label-secondary);font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.sc-dot{width:8px;height:8px;border-radius:50%;flex:0 0 auto;background:var(--dsw-alias-label-tertiary)}
.sc-dot.on{background:var(--dsw-alias-state-success-primary)}
.sc-dot.run{background:var(--dsw-alias-state-business-primary)}
.sc-node-os{font-size:12px;color:var(--dsw-alias-label-secondary);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.sc-kv-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px 12px;font-size:12px}
.sc-kv-row{display:flex;justify-content:space-between;gap:8px;min-width:0}
.sc-kv-k{color:var(--dsw-alias-label-secondary);flex:0 0 auto}
.sc-kv-v{color:var(--dsw-alias-label-primary);font-variant-numeric:tabular-nums;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.sc-badges{display:flex;align-items:center;gap:5px;flex-wrap:wrap}
.sc-badge{display:inline-flex;align-items:center;gap:4px;border-radius:999px;padding:1px 7px;
  font-size:11px;font-weight:600;line-height:17px;white-space:nowrap;border:.5px solid transparent}
.sc-tone-danger{color:var(--dsw-alias-state-error-primary);
  background:color-mix(in srgb,var(--dsw-alias-state-error-primary) 12%,transparent);
  border-color:color-mix(in srgb,var(--dsw-alias-state-error-primary) 28%,transparent)}
.sc-tone-warn{color:var(--dsw-alias-state-warn-primary);
  background:color-mix(in srgb,var(--dsw-alias-state-warn-primary) 13%,transparent);
  border-color:color-mix(in srgb,var(--dsw-alias-state-warn-primary) 30%,transparent)}
.sc-tone-ok{color:var(--dsw-alias-state-success-primary);
  background:color-mix(in srgb,var(--dsw-alias-state-success-primary) 12%,transparent);
  border-color:color-mix(in srgb,var(--dsw-alias-state-success-primary) 28%,transparent)}
.sc-tone-brand,.sc-tone-info{color:var(--dsw-alias-state-business-primary);
  background:color-mix(in srgb,var(--dsw-alias-state-business-primary) 12%,transparent);
  border-color:color-mix(in srgb,var(--dsw-alias-state-business-primary) 28%,transparent)}
.sc-tone-muted{color:var(--dsw-alias-label-secondary);background:var(--dsw-alias-bg-layer-3);border-color:var(--dsw-alias-border-l2)}
.sc-node-meta{font-size:11px;color:var(--dsw-alias-label-secondary);display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap}
.sc-actions{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.sc-btn{display:inline-flex;align-items:center;justify-content:center;gap:5px;height:29px;padding:0 11px;
  font:inherit;font-size:12px;font-weight:500;white-space:nowrap;cursor:pointer;
  color:var(--dsw-alias-label-primary);background:var(--dsw-alias-bg-layer-3);
  border:.5px solid var(--dsw-alias-border-l3);border-radius:var(--dsw-radius-sm);
  transition:background .12s ease,border-color .12s ease}
.sc-btn:hover:not(:disabled){background:var(--dsw-alias-interactive-bg-hover);border-color:var(--dsw-alias-border-l4)}
.sc-btn:disabled{opacity:.45;cursor:not-allowed}
.sc-btn.primary{background:var(--dsw-alias-button-primary-fill);color:var(--dsw-alias-label-primary-foreground);border-color:transparent}
.sc-btn.primary:hover:not(:disabled){background:var(--dsw-alias-button-primary-hover)}
.sc-btn.danger{color:var(--dsw-alias-state-error-primary);
  border-color:color-mix(in srgb,var(--dsw-alias-state-error-primary) 38%,var(--dsw-alias-border-l3))}
.sc-btn.danger:hover:not(:disabled){background:var(--dsw-alias-interactive-bg-hover-danger)}
.sc-btn.ghost{background:transparent;border-color:var(--dsw-alias-border-l2);color:var(--dsw-alias-label-secondary)}
.sc-btn.ghost:hover:not(:disabled){color:var(--dsw-alias-label-primary);background:var(--dsw-alias-interactive-bg-hover)}
.sc-btn.sm{height:25px;padding:0 8px;font-size:11px}
.sc-icon-btn{width:28px;height:28px;display:inline-flex;align-items:center;justify-content:center;
  border-radius:var(--dsw-radius-sm);border:none;background:transparent;color:var(--dsw-alias-label-secondary);
  cursor:pointer;font-size:18px;line-height:1}
.sc-icon-btn:hover:not(:disabled){background:var(--dsw-alias-interactive-bg-hover);color:var(--dsw-alias-label-primary)}
.sc-steps{display:flex;flex-wrap:wrap;gap:6px}
.sc-step{display:inline-flex;align-items:center;gap:5px;padding:3px 8px;border-radius:var(--dsw-radius-sm);
  font-size:11px;border:.5px solid var(--dsw-alias-border-l2);background:var(--dsw-alias-bg-layer-2);
  color:var(--dsw-alias-label-secondary)}
.sc-step-dot{width:6px;height:6px;border-radius:50%;background:var(--dsw-alias-label-tertiary)}
.sc-step--ok .sc-step-dot{background:var(--dsw-alias-state-success-primary)}
.sc-step--running{border-color:color-mix(in srgb,var(--dsw-alias-state-business-primary) 40%,var(--dsw-alias-border-l2));color:var(--dsw-alias-label-primary)}
.sc-step--running .sc-step-dot{background:var(--dsw-alias-state-business-primary)}
.sc-step--error .sc-step-dot{background:var(--dsw-alias-state-error-primary)}
.sc-step--missing_dependency .sc-step-dot,.sc-step--partial .sc-step-dot,.sc-step--skipped .sc-step-dot{background:var(--dsw-alias-state-warn-primary)}
.sc-cand-list{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:8px}
.sc-cand{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:10px 12px;
  border-radius:var(--dsw-radius-md);background:var(--dsw-alias-bg-layer-1);border:.5px solid var(--dsw-alias-border-l2)}
.sc-cand-name{font-weight:600;font-size:13px}
.sc-cand-meta{font-size:11px;color:var(--dsw-alias-label-secondary);font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.sc-tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:8px}
.sc-tile{padding:10px 12px;border-radius:var(--dsw-radius-md);background:var(--dsw-alias-bg-layer-1);
  border:.5px solid var(--dsw-alias-border-l2);display:flex;flex-direction:column;gap:2px;min-width:0}
.sc-tile-label{font-size:11px;color:var(--dsw-alias-label-secondary)}
.sc-tile-value{font-size:14px;font-weight:650;font-variant-numeric:tabular-nums;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.sc-tile-sub{font-size:11px;color:var(--dsw-alias-label-secondary);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.sc-table-wrap{overflow-x:auto;border:.5px solid var(--dsw-alias-border-l2);border-radius:var(--dsw-radius-md);background:var(--dsw-alias-bg-layer-1)}
.sc-table{width:100%;border-collapse:collapse;font-size:12px}
.sc-table th,.sc-table td{padding:7px 10px;text-align:left;border-bottom:.5px solid var(--dsw-alias-border-l1);vertical-align:top}
.sc-table tr:last-child td{border-bottom:none}
.sc-table th{font-size:11px;font-weight:600;color:var(--dsw-alias-label-secondary);background:var(--dsw-alias-bg-layer-2);white-space:nowrap}
.sc-code,.sc-pre{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px}
.sc-code{padding:1px 5px;border-radius:var(--dsw-radius-xs);background:var(--dsw-alias-bg-layer-3);border:.5px solid var(--dsw-alias-border-l1);word-break:break-all}
.sc-pre{margin:0;padding:10px;border-radius:var(--dsw-radius-md);background:var(--dsw-alias-bg-layer-1);
  border:.5px solid var(--dsw-alias-border-l2);overflow-x:auto;max-height:220px;white-space:pre-wrap;word-break:break-word}
.sc-chips{display:flex;flex-wrap:wrap;gap:5px}
.sc-chip{padding:2px 7px;border-radius:var(--dsw-radius-sm);font-size:11px;background:var(--dsw-alias-bg-layer-1);
  border:.5px solid var(--dsw-alias-border-l2);font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.sc-filters{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.sc-select,.sc-input{height:30px;padding:0 9px;border-radius:var(--dsw-radius-sm);font:inherit;font-size:12px;
  color:var(--dsw-alias-label-primary);background:var(--dsw-alias-bg-layer-1);
  border:.5px solid var(--dsw-alias-border-l3);box-sizing:border-box}
.sc-input{flex:1 1 210px;min-width:160px}
.sc-finding-list,.sc-ai-list{display:flex;flex-direction:column;gap:6px}
.sc-finding{border:.5px solid var(--dsw-alias-border-l2);border-radius:var(--dsw-radius-md);background:var(--dsw-alias-bg-layer-1);overflow:hidden}
.sc-finding-picked{border-color:var(--dsw-alias-state-business-primary)}
.sc-finding-head{width:100%;display:flex;align-items:center;gap:8px;padding:9px 11px;background:none;border:none;
  color:inherit;font:inherit;font-size:12px;text-align:left;cursor:pointer}
.sc-finding-head:hover{background:var(--dsw-alias-interactive-bg-hover)}
.sc-finding-head-row{display:flex;align-items:center}
.sc-finding-head-row .sc-pick{padding:0 4px 0 11px}
.sc-finding-head-row .sc-finding-head{flex:1 1 auto;min-width:0;width:auto}
.sc-finding-title{flex:1 1 auto;min-width:0;font-weight:550;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.sc-finding-node{flex:0 0 auto;font-size:11px;color:var(--dsw-alias-label-secondary);font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.sc-finding-body{padding:10px 12px 12px;border-top:.5px solid var(--dsw-alias-border-l1);display:flex;flex-direction:column;gap:8px;
  font-size:12px;background:var(--dsw-alias-bg-layer-2)}
.sc-pick{flex:0 0 auto;display:flex;align-items:center;gap:2px}
.sc-pick-label{display:inline-flex;align-items:center;gap:4px;cursor:pointer}
.sc-pick-move{display:inline-flex;align-items:center;gap:2px;margin-left:2px}
.sc-order-btn{border:.5px solid var(--dsw-alias-border-l2);background:none;color:var(--dsw-alias-label-secondary);border-radius:4px;width:18px;height:18px;line-height:1;padding:0;font-size:10px;cursor:pointer;display:inline-flex;align-items:center;justify-content:center}
.sc-order-btn:hover:not(:disabled){color:var(--dsw-alias-label-primary);background:var(--dsw-alias-interactive-bg-hover)}
.sc-order-btn:disabled{opacity:.35;cursor:default}
.sc-pick input{margin:0}
.sc-order-badge{display:inline-flex;align-items:center;justify-content:center;min-width:18px;height:18px;padding:0 4px;border-radius:999px;background:var(--dsw-alias-state-business-primary);color:#fff;font-size:10px;font-weight:650;font-variant-numeric:tabular-nums}
.sc-batch-bar{position:sticky;top:8px;z-index:4;border:.5px solid var(--dsw-alias-border-l2);border-radius:var(--dsw-radius-md);background:var(--dsw-alias-bg-layer-2);padding:10px 12px;display:flex;flex-direction:column;gap:8px;box-shadow:0 4px 14px rgba(0,0,0,.10)}
.sc-batch-bar-head{display:flex;align-items:flex-start;justify-content:space-between;gap:8px;flex-wrap:wrap}
.sc-batch-order{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:4px;max-height:230px;overflow:auto}
.sc-batch-order li{display:flex;align-items:center;gap:6px;font-size:12px;min-width:0}
.sc-batch-order-title{flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.sc-batch-items{display:flex;flex-direction:column;gap:4px}
.sc-batch-item{display:flex;align-items:center;gap:6px;flex-wrap:wrap;font-size:12px;padding:4px 0;border-bottom:.5px dashed var(--dsw-alias-border-l1)}
.sc-batch-item:last-child{border-bottom:none}
.sc-batch-item-title{flex:1 1 180px;min-width:0;font-weight:550;word-break:break-word}
.sc-batch-item-error{flex:1 1 100%;font-size:11px;color:var(--dsw-alias-state-error-primary);white-space:pre-wrap;word-break:break-word}
.sc-detail-p{margin:0;color:var(--dsw-alias-label-primary);white-space:pre-wrap;word-break:break-word}
.sc-muted{color:var(--dsw-alias-label-secondary);font-size:12px}
.sc-tiny{color:var(--dsw-alias-label-secondary);font-size:11px}
.sc-step-errors{display:flex;flex-direction:column;gap:2px;margin-top:4px}
.sc-check-row{display:flex;align-items:center;gap:10px;flex-wrap:wrap;font-size:12px}
.sc-check-inline{display:inline-flex;align-items:center;gap:5px;cursor:pointer;white-space:nowrap}
.sc-mini-row{display:flex;align-items:center;gap:8px;width:100%;padding:6px 8px;border-radius:var(--dsw-radius-sm);
  border:.5px solid var(--dsw-alias-border-l1);background:var(--dsw-alias-bg-layer-1);color:inherit;font:inherit;
  font-size:12px;text-align:left;cursor:pointer}
.sc-mini-row:hover{background:var(--dsw-alias-interactive-bg-hover)}
.sc-mini-title{flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.sc-form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;align-items:end}
.sc-field{display:flex;flex-direction:column;gap:4px;font-size:12px}
.sc-field-label{font-size:11px;color:var(--dsw-alias-label-secondary);font-weight:500}
.sc-check{display:flex;align-items:flex-start;gap:8px;font-size:12px;cursor:pointer}
.sc-check input{margin-top:3px}
.sc-empty{padding:28px 16px;text-align:center;color:var(--dsw-alias-label-secondary);
  border:.5px dashed var(--dsw-alias-border-l3);border-radius:var(--dsw-radius-md);background:var(--dsw-alias-bg-layer-1)}
.sc-empty-title{font-weight:600;color:var(--dsw-alias-label-primary);margin-bottom:4px}
.sc-plan{border:.5px solid var(--dsw-alias-border-l2);border-radius:var(--dsw-radius-md);background:var(--dsw-alias-bg-layer-1);overflow:hidden}
.sc-plan-head{width:100%;display:flex;align-items:center;justify-content:space-between;gap:10px;padding:10px 12px;
  background:none;border:none;color:inherit;font:inherit;font-size:12px;text-align:left;cursor:pointer;flex-wrap:wrap}
.sc-plan-head:hover{background:var(--dsw-alias-interactive-bg-hover)}
.sc-plan-body{padding:12px;border-top:.5px solid var(--dsw-alias-border-l1);background:var(--dsw-alias-bg-layer-2);
  display:flex;flex-direction:column;gap:10px}
.sc-detail-head{display:flex;align-items:flex-start;justify-content:space-between;gap:12px;flex-wrap:wrap}
.sc-details summary{cursor:pointer;font-size:12px;color:var(--dsw-alias-label-secondary);margin-top:6px}
.sc-modal-backdrop{position:fixed;inset:0;z-index:1000;display:flex;align-items:center;justify-content:center;
  padding:20px;background:rgba(0,0,0,.46)}
.sc-modal{width:min(620px,100%);max-height:86vh;display:flex;flex-direction:column;overflow:hidden;
  border-radius:var(--dsw-radius-lg);background:var(--dsw-alias-bg-layer-2);
  border:.5px solid var(--dsw-alias-border-l3);box-shadow:var(--dsw-shadow-lv2)}
.sc-modal-head{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:14px 16px;
  border-bottom:.5px solid var(--dsw-alias-border-l2)}
.sc-modal-title{margin:0;font-size:15px;font-weight:650}
.sc-modal-body{padding:14px 16px;overflow-y:auto;display:flex;flex-direction:column;gap:10px;font-size:12px}
.sc-modal-actions{display:flex;align-items:center;justify-content:flex-end;gap:8px;padding:12px 16px;
  border-top:.5px solid var(--dsw-alias-border-l2)}
.sc-ul{margin:0;padding-left:18px;display:flex;flex-direction:column;gap:4px;font-size:12px;color:var(--dsw-alias-label-secondary)}
.sc-link{color:var(--dsw-alias-state-business-primary);text-decoration:none}
.sc-link:hover{text-decoration:underline}
.sc-sep{height:.5px;background:var(--dsw-alias-border-l2)}
.sc-stat-btn{cursor:pointer;text-align:left;font:inherit;color:inherit;width:100%}
.sc-stat-btn:hover{border-color:color-mix(in srgb,var(--dsw-alias-state-business-primary) 40%,var(--dsw-alias-border-l2))}
.sc-stat-btn:focus-visible{outline:2px solid var(--dsw-alias-state-business-primary);outline-offset:2px}
.sc-attention{display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:9px 12px;border:.5px solid var(--dsw-alias-border-l2);border-radius:var(--dsw-radius-md);background:var(--dsw-alias-bg-layer-2)}
.sc-ai-line{display:flex;align-items:flex-start;gap:8px;padding:7px 9px;border-radius:var(--dsw-radius-sm);border:.5px solid var(--dsw-alias-border-l1);background:var(--dsw-alias-bg-layer-1);font-size:12px}
.sc-ai-line-text{flex:1 1 auto;min-width:0;white-space:normal;word-break:break-word;color:var(--dsw-alias-label-primary)}
button.sc-ai-line{cursor:pointer;width:100%;text-align:left;color:inherit;font:inherit}
button.sc-ai-line:hover{background:var(--dsw-alias-interactive-bg-hover)}
.sc-skel{border-radius:var(--dsw-radius-md);border:.5px solid var(--dsw-alias-border-l2);
  background:linear-gradient(90deg,var(--dsw-alias-bg-layer-2) 25%,var(--dsw-alias-bg-layer-3) 50%,var(--dsw-alias-bg-layer-2) 75%);
  background-size:200% 100%;animation:sc-skel-pulse 1.4s ease infinite}
.sc-skel-head{height:64px}.sc-skel-card{height:96px}.sc-skel-block{height:140px}
@keyframes sc-skel-pulse{0%{background-position:200% 0}100%{background-position:-200% 0}}
@media(prefers-reduced-motion:reduce){.sc-skel{animation:none}}
.sc-toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);z-index:1100;display:flex;align-items:center;gap:10px;
  max-width:min(560px,92vw);padding:10px 14px;border-radius:var(--dsw-radius-md);font-size:12px;box-shadow:var(--dsw-shadow-lv2);
  color:var(--dsw-alias-state-error-primary);background:color-mix(in srgb,var(--dsw-alias-state-error-primary) 10%,var(--dsw-alias-bg-layer-2));
  border:.5px solid color-mix(in srgb,var(--dsw-alias-state-error-primary) 30%,var(--dsw-alias-border-l2))}
.sc-ai-entry{display:inline-flex;align-items:center;gap:6px;padding:5px 10px;border-radius:999px;border:.5px solid var(--dsw-alias-border-l2);background:transparent;color:var(--dsw-alias-label-secondary);font:inherit;font-size:12px;cursor:pointer}
.sc-ai-entry:hover{background:var(--dsw-alias-interactive-bg-hover);color:var(--dsw-alias-label-primary)}
.sc-ai-entry:focus-visible{outline:2px solid var(--dsw-alias-state-business-primary);outline-offset:2px}
.sc-batch-drawer,.sc-archive{border:.5px solid var(--dsw-alias-border-l2);border-radius:var(--dsw-radius-md);background:var(--dsw-alias-bg-layer-2);padding:10px 12px;margin-top:12px}
.sc-batch-drawer>summary,.sc-archive>summary{list-style:none;display:flex;align-items:center;gap:8px;flex-wrap:wrap;cursor:pointer;font-size:13px;color:var(--dsw-alias-label-primary)}
.sc-batch-drawer>summary::-webkit-details-marker,.sc-archive>summary::-webkit-details-marker{display:none}
.sc-batch-drawer[open]>summary,.sc-archive[open]>summary{margin-bottom:10px}
.sc-batch-drawer .sc-plan{margin-top:8px}
.sc-drawer-hint{flex:1 1 auto;min-width:0;font-size:12px;color:var(--dsw-alias-label-secondary)}
.sc-subtabs{display:flex;gap:4px;flex-wrap:wrap;border-bottom:.5px solid var(--dsw-alias-border-l2);margin-bottom:2px}
.sc-subtab{appearance:none;border:none;border-bottom:2px solid transparent;background:transparent;font:inherit;font-size:13px;color:var(--dsw-alias-label-secondary);padding:8px 12px;cursor:pointer}
.sc-subtab:hover{color:var(--dsw-alias-label-primary);background:var(--dsw-alias-interactive-bg-hover)}
.sc-subtab:focus-visible{outline:2px solid var(--dsw-alias-state-business-primary);outline-offset:-2px}
.sc-subtab.active{color:var(--dsw-alias-label-primary);border-bottom-color:var(--dsw-alias-state-business-primary);font-weight:650}
.sc-spotlight{display:flex;align-items:flex-start;justify-content:space-between;gap:12px;flex-wrap:wrap;padding:12px 14px;border-radius:var(--dsw-radius-md);border:.5px solid var(--dsw-alias-state-business-primary);background:color-mix(in srgb,var(--dsw-alias-state-business-primary) 8%,var(--dsw-alias-bg-layer-2))}
.sc-spotlight.progress{border-color:var(--dsw-alias-border-l3);background:var(--dsw-alias-bg-layer-2)}
.sc-spotlight.ok{border-color:var(--dsw-alias-state-success-primary);background:color-mix(in srgb,var(--dsw-alias-state-success-primary) 8%,var(--dsw-alias-bg-layer-2))}
.sc-spotlight.danger{border-color:var(--dsw-alias-state-error-primary);background:color-mix(in srgb,var(--dsw-alias-state-error-primary) 8%,var(--dsw-alias-bg-layer-2))}
.sc-spotlight-main{flex:1 1 280px;min-width:0;display:flex;flex-direction:column;gap:6px}
.sc-spotlight-title{font-size:13px;font-weight:650;color:var(--dsw-alias-label-primary);white-space:normal;word-break:break-word}
.sc-spotlight .sc-actions{margin-left:auto;align-items:center}
.sc-type-chips{display:flex;gap:6px;flex-wrap:wrap}
.sc-chip-btn{font:inherit;font-size:12px;padding:4px 10px;border-radius:999px;border:.5px solid var(--dsw-alias-border-l2);background:transparent;color:var(--dsw-alias-label-secondary);cursor:pointer}
.sc-chip-btn:hover{background:var(--dsw-alias-interactive-bg-hover);color:var(--dsw-alias-label-primary)}
.sc-chip-btn:focus-visible{outline:2px solid var(--dsw-alias-state-business-primary);outline-offset:2px}
.sc-chip-btn.active{background:var(--dsw-alias-bg-layer-3);color:var(--dsw-alias-label-primary);border-color:var(--dsw-alias-state-business-primary);font-weight:650}
.sc-list-head{display:flex;align-items:center;gap:8px 10px;flex-wrap:wrap;padding:9px 12px;border:.5px solid var(--dsw-alias-border-l2);border-radius:var(--dsw-radius-md);background:var(--dsw-alias-bg-layer-2)}
.sc-list-pick{cursor:pointer;font-size:13px}
.sc-list-picked{margin-left:auto}
.sc-list-foot{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-top:4px}
.sc-pager{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.sc-pager-size{display:inline-flex;align-items:center;gap:6px}
.sc-pager-actions{display:flex;align-items:center;gap:4px;flex-wrap:wrap}
.sc-page{min-width:28px;height:26px;padding:0 6px;border-radius:var(--dsw-radius-sm);border:.5px solid var(--dsw-alias-border-l2);background:transparent;color:var(--dsw-alias-label-secondary);font:inherit;font-size:12px;cursor:pointer}
.sc-page:hover{background:var(--dsw-alias-interactive-bg-hover);color:var(--dsw-alias-label-primary)}
.sc-page:focus-visible{outline:2px solid var(--dsw-alias-state-business-primary);outline-offset:2px}
.sc-page.active{background:var(--dsw-alias-bg-layer-3);color:var(--dsw-alias-label-primary);border-color:var(--dsw-alias-state-business-primary);font-weight:650;cursor:default}
.sc-pager-gap{min-width:18px;text-align:center;color:var(--dsw-alias-label-secondary);font-size:12px}
@media(max-width:520px){.sc-inner{padding:16px 12px 32px}.sc-kv-grid{grid-template-columns:1fr}.sc-head{align-items:stretch}.sc-nodes{grid-template-columns:1fr}.sc-stat-value{font-size:20px} .sc-finding-head{flex-wrap:wrap}.sc-finding-title{white-space:normal}}
@media(pointer:coarse){.sc-btn{min-height:38px}.sc-btn.sm{min-height:36px}.sc-icon-btn{width:36px;height:36px}.sc-tab{padding:10px 12px} .sc-order-btn{width:32px;height:32px;font-size:13px}.sc-pick input{width:20px;height:20px}}
`

    const SEV_TONE = { critical: 'danger', high: 'danger', medium: 'warn', low: 'brand', unknown: 'muted', info: 'muted' }
    const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, unknown: 4, info: 5 }
    const MAX_SELECTION = 500
    const MAX_REPAIR_BATCH = 20
    const PAGE_SIZES = [20, 50, 100]
    const JOB_PAGE_SIZES = [10, 20, 50, 100]
    const NODE_PAGE_SIZES = [12, 24, 48, 96]
    const ARCHIVE_PAGE_SIZE = 10
    const HISTORY_PLANS_PER_PAGE = 10
    const BATCHES_PER_PAGE = 5
    const BLOCKED_RECENT_MS = 24 * 3600 * 1000
    const STATUS_TONE = {
      queued: 'brand', running: 'brand', succeeded: 'ok', partial: 'warn', failed: 'danger',
      planned: 'brand', applying: 'brand', applied: 'brand', verified: 'ok',
      completed: 'ok', stopped: 'danger', verifying: 'brand', verification_failed: 'danger', rolled_back: 'warn',
      still_present: 'danger', unsupported: 'muted', stale: 'warn', expired: 'muted',
      ok: 'ok', missing_dependency: 'warn', skipped: 'warn', error: 'danger', pending: 'muted', missing: 'warn',
    }

    function applyStyle() {
      let el = document.getElementById(STYLE_ID)
      if (!el) {
        el = document.createElement('style')
        el.id = STYLE_ID
        document.head.appendChild(el)
      }
      el.textContent = CSS
      return () => {
        const cur = document.getElementById(STYLE_ID)
        if (cur) cur.remove()
      }
    }

    async function rpc(action, payload = {}) {
      const response = await fetch(API_PATH, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ action, ...payload }),
      })
      const data = await response.json().catch(() => ({}))
      if (!response.ok || !data.ok) throw new Error(data.error || `HTTP ${response.status}`)
      return data.data
    }

    function tf(t, key, params = {}) {
      let out = t(key)
      for (const [k, v] of Object.entries(params)) {
        out = out.replaceAll(`{${k}}`, String(v))
      }
      return out
    }

    function fmtTime(iso, fallback = '—') {
      if (!iso) return fallback
      const d = new Date(iso)
      if (Number.isNaN(d.getTime())) return fallback
      try {
        return new Intl.DateTimeFormat(undefined, {
          month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit',
        }).format(d)
      } catch {
        return d.toLocaleString()
      }
    }

    function fmtDuration(startIso, endIso) {
      if (!startIso) return '—'
      const a = new Date(startIso).getTime()
      const b = endIso ? new Date(endIso).getTime() : Date.now()
      if (!Number.isFinite(a) || !Number.isFinite(b) || b < a) return '—'
      const s = Math.round((b - a) / 1000)
      if (s < 60) return `${s}s`
      const m = Math.floor(s / 60)
      return `${m}m ${s % 60}s`
    }

    function fmtUptime(sec) {
      if (!Number.isFinite(sec)) return '—'
      const d = Math.floor(sec / 86400)
      const hrs = Math.floor((sec % 86400) / 3600)
      const mins = Math.floor((sec % 3600) / 60)
      if (d > 0) return `${d}d ${hrs}h`
      if (hrs > 0) return `${hrs}h ${mins}m`
      return `${mins}m`
    }

    function fmtMemory(mem) {
      if (!mem || !Number.isFinite(mem.totalMb)) return '—'
      if (mem.totalMb >= 2048) {
        return `${(mem.availableMb / 1024).toFixed(1)} / ${(mem.totalMb / 1024).toFixed(1)} GB`
      }
      return `${mem.availableMb} / ${mem.totalMb} MB`
    }

    function stripAnsi(text) {
      return String(text || '').replace(/\x1b\[[0-9;]*[A-Za-z]/g, '')
    }

    function firewallText(t, value) {
      if (value === 'active') return t('common.active')
      if (value === 'inactive') return t('common.inactive')
      if (value === 'not-installed') return t('common.notInstalled')
      if (value === 'failed') return t('common.failed')
      if (value === 'activating') return t('common.activating')
      return t('common.unknown')
    }

    function firewallTone(value) {
      if (value === 'active') return 'ok'
      if (value === 'failed') return 'danger'
      if (value === 'inactive' || value === 'not-installed') return 'warn'
      return 'muted'
    }

    function isRiskySshSetting(key, val) {
      const k = String(key || '').toLowerCase()
      const v = String(val || '').toLowerCase()
      if (k === 'permitemptypasswords' && v === 'yes') return 'danger'
      if (k === 'permitrootlogin' && v === 'yes') return 'warn'
      if (k === 'passwordauthentication' && v === 'yes') return 'warn'
      if (k === 'x11forwarding' && v === 'yes') return 'muted'
      return null
    }

    function engineLabel(t, engine) {
      const key = `engine.${engine}`
      const translated = t(key)
      return translated === key ? String(engine || '—') : translated
    }

    function activePlanForFinding(plans, findingId) {
      if (!Array.isArray(plans)) return null
      return plans.find((p) => {
        const ids = Array.isArray(p.findingIds) && p.findingIds.length ? p.findingIds : [p.findingId]
        return ids.includes(findingId) && ['planned', 'applying', 'applied', 'verification_failed'].includes(p.status)
      }) || null
    }

    function NavIcon({ size = 16 }) {
      return h('svg', {
        width: size, height: size, viewBox: '0 0 24 24', fill: 'none',
        stroke: 'currentColor', strokeWidth: 1.8, strokeLinecap: 'round', strokeLinejoin: 'round',
        'aria-hidden': 'true',
      },
      h('path', { d: 'M12 3l7 3v5c0 4.5-3 8.4-7 10-4-1.6-7-5.5-7-10V6l7-3z' }),
      h('rect', { x: 8.5, y: 8.5, width: 7, height: 2.6, rx: 0.7 }),
      h('rect', { x: 8.5, y: 12.9, width: 7, height: 2.6, rx: 0.7 }))
    }

    function Badge({ tone = 'muted', children, title }) {
      return h('span', { className: `sc-badge sc-tone-${tone}`, title }, children)
    }

    function Button({ variant = 'secondary', size, className = '', children, ...props }) {
      const cls = ['sc-btn', variant !== 'secondary' ? variant : '', size ? size : '', className].filter(Boolean).join(' ')
      return h('button', { type: 'button', className: cls, ...props }, children)
    }

    function Section({ title, subtitle, actions, children }) {
      return h('section', { className: 'sc-card' },
        h('div', { className: 'sc-sec-head' },
          h('div', null,
            h('h2', { className: 'sc-sec-title' }, title),
            subtitle ? h('p', { className: 'sc-sec-sub' }, subtitle) : null),
          actions ? h('div', { className: 'sc-actions' }, actions) : null),
        children)
    }

    function StepStrip({ t, steps }) {
      if (!Array.isArray(steps) || !steps.length) return null
      const problems = steps.filter((s) => s.message && !['ok', 'running', 'pending'].includes(s.status))
      return h(React.Fragment, null,
        h('div', { className: 'sc-steps' },
          steps.map((s) => h('div', {
            key: s.id,
            className: `sc-step sc-step--${s.status || 'pending'}`,
            title: s.message || '',
          },
          h('span', { className: 'sc-step-dot' }),
          h('span', null, t(`step.${s.id}`)),
          h('span', { className: 'sc-tiny' }, t(`stepStatus.${s.status || 'pending'}`))))),
        problems.length ? h('div', { className: 'sc-step-errors sc-tiny', role: 'status' },
          problems.map((s) => h('div', { key: `${s.id}-msg` }, `${t(`step.${s.id}`)}：${s.message}`))) : null)
    }

    function Modal({
      t, title, children, confirmLabel, onConfirm, onClose,
      danger, busy, requireCheck, checkLabel, error,
    }) {
      const [checked, setChecked] = useState(false)
      const [elapsed, setElapsed] = useState(0)
      const dialogRef = useRef(null)
      const onCloseRef = useRef(onClose)
      const busyRef = useRef(busy)
      const previousFocusRef = useRef(null)
      onCloseRef.current = onClose
      busyRef.current = busy

      useEffect(() => {
        if (!busy) { setElapsed(0); return undefined }
        const started = Date.now()
        const timer = setInterval(() => setElapsed(Math.round((Date.now() - started) / 1000)), 1000)
        return () => clearInterval(timer)
      }, [busy])

      useEffect(() => {
        previousFocusRef.current = document.activeElement
        dialogRef.current?.focus()
        const onKey = (e) => {
          if (e.key === 'Escape' && !busyRef.current) onCloseRef.current()
          if (e.key === 'Tab' && dialogRef.current) {
            const focusable = [...dialogRef.current.querySelectorAll(
              'button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href]',
            )].filter((el) => el.offsetParent !== null)
            if (!focusable.length) return
            const first = focusable[0]
            const last = focusable[focusable.length - 1]
            if (e.shiftKey && (document.activeElement === first || document.activeElement === dialogRef.current)) {
              e.preventDefault(); last.focus()
            } else if (!e.shiftKey && document.activeElement === last) {
              e.preventDefault(); first.focus()
            }
          }
        }
        window.addEventListener('keydown', onKey)
        return () => {
          window.removeEventListener('keydown', onKey)
          const previous = previousFocusRef.current
          if (previous && typeof previous.focus === 'function') {
            try { previous.focus() } catch { /* ignore */ }
          }
        }
      }, [])

      return h('div', {
        className: 'sc-modal-backdrop',
        onMouseDown: (e) => { if (e.target === e.currentTarget && !busy) onClose() },
      },
      h('div', {
        ref: dialogRef,
        className: 'sc-modal',
        role: 'dialog',
        'aria-modal': 'true',
        'aria-label': title,
        tabIndex: -1,
      },
      h('div', { className: 'sc-modal-head' },
        h('h3', { className: 'sc-modal-title' }, title),
        h('button', {
          type: 'button', className: 'sc-icon-btn', onClick: onClose, disabled: busy,
          'aria-label': t('common.close'),
        }, '×')),
      h('div', { className: 'sc-modal-body' },
        children,
        error ? h('div', { className: 'sc-banner err', role: 'alert' }, error) : null,
        busy ? h('div', { className: 'sc-tiny' }, tf(t, 'modal.busyHint', { s: elapsed })) : null,
        requireCheck ? h('label', { className: 'sc-check' },
          h('input', { type: 'checkbox', checked, onChange: (e) => setChecked(e.target.checked), disabled: busy }),
          h('span', null, checkLabel)) : null),
      h('div', { className: 'sc-modal-actions' },
        h(Button, { onClick: onClose, disabled: busy }, t('common.cancel')),
        onConfirm ? h(Button, {
          variant: danger ? 'danger' : 'primary',
          disabled: busy || (requireCheck && !checked),
          onClick: onConfirm,
        }, busy ? t('common.working') : confirmLabel) : null)))
    }

    function PlanDetails({ t, plan }) {
      const changes = Array.isArray(plan.changes) ? plan.changes : []
      const isConfig = plan.kind === 'sysctl'
      return h(React.Fragment, null,
        changes.length ? h('div', null,
          h('div', { className: 'sc-field-label', style: { marginBottom: 4 } }, t('remediation.changes')),
          h('div', { className: 'sc-table-wrap' },
            h('table', { className: 'sc-table' },
              h('thead', null,
                h('tr', null,
                  h('th', null, t(isConfig ? 'remediation.setting' : 'remediation.package')),
                  h('th', null, t('remediation.from')),
                  h('th', null, t('remediation.to')))),
              h('tbody', null,
                changes.map((c) => h('tr', { key: `${c.name}-${c.to}` },
                  h('td', null, h('span', { className: 'sc-code' }, c.name)),
                  h('td', null, h('span', { className: 'sc-code' }, c.from || '—')),
                  h('td', null, h('span', { className: 'sc-code' }, c.to || '—')))))))) : null,
        plan.cves?.length ? h('div', null,
          h('div', { className: 'sc-field-label', style: { marginBottom: 4 } },
            `${t('remediation.cves')}（${plan.cves.length}）`),
          h('div', { className: 'sc-chips' },
            plan.cves.slice(0, 16).map((cve) => h('span', { key: cve, className: 'sc-chip' }, cve)),
            plan.cves.length > 16 ? h('span', { className: 'sc-chip' }, `+${plan.cves.length - 16}`) : null)) : null,
        plan.commandPreview ? h('div', null,
          h('div', { className: 'sc-field-label', style: { marginBottom: 4 } }, t('remediation.command')),
          h('pre', { className: 'sc-pre' }, plan.commandPreview)) : null,
        plan.impact?.text ? h('div', null,
          h('div', { className: 'sc-field-label', style: { marginBottom: 2 } }, t('remediation.impact')),
          h('p', { className: 'sc-detail-p' }, plan.impact.text)) : null,
        plan.rollback ? h('div', null,
          h('div', { className: 'sc-field-label', style: { marginBottom: 2 } }, t('remediation.rollback')),
          h('p', { className: 'sc-detail-p sc-muted' }, plan.rollback)) : null,
        plan.expiresAt && plan.status === 'planned' ? h('div', { className: 'sc-tiny' },
          `${t('remediation.expires')}：${fmtTime(plan.expiresAt)}`) : null)
    }

    function AckNoteField({ t, inputRef }) {
      const [value, setValue] = useState('')
      return h('label', { className: 'sc-field' },
        h('span', { className: 'sc-field-label' }, t('modal.ackNoteLabel')),
        h('textarea', {
          className: 'sc-input', rows: 3, maxLength: 500, value,
          placeholder: t('modal.ackNotePlaceholder'),
          style: { width: '100%', minHeight: 72, resize: 'vertical' },
          onChange: (e) => {
            setValue(e.target.value)
            if (inputRef) inputRef.value = e.target.value
          },
        }))
    }

    function BatchDetails({ t, batch, pendingOnly = false, plans = [], showPlanDetails = false }) {
      const all = batch.items || []
      const items = pendingOnly ? all.filter((item) => item.status === 'pending') : all
      return h('div', { className: 'sc-batch-items' },
        items.map((item) => {
          const plan = plans.find((p) => p.id === item.planId)
          return h('div', { key: item.id, className: 'sc-batch-item' },
          h('span', { className: 'sc-order-badge' }, String(all.indexOf(item) + 1)),
          h(Badge, { tone: STATUS_TONE[item.status] || 'muted' }, t(`batch.itemStatus.${item.status}`)),
          h('span', { className: 'sc-batch-item-title' }, item.title || item.planId),
          h('span', { className: 'sc-finding-node' }, item.nodeAlias),
          item.error ? h('span', { className: 'sc-batch-item-error' }, item.error) : null,
          showPlanDetails && plan ? h('div', { className: 'sc-compact', style: { flex: '1 1 100%', display: 'flex', flexDirection: 'column', gap: 6 } },
            h('span', { className: 'sc-code' },
              plan.kind === 'sysctl'
                ? (plan.settings || []).slice(0, 4).map((st) => `${st.key} ${st.current || '—'}→${st.desired || '—'}`).join('；')
                  + ((plan.settings || []).length > 4 ? ` …+${plan.settings.length - 4}` : '')
                : (plan.changes || []).slice(0, 4).map((c) => `${c.name} ${c.from || '—'}→${c.to || '—'}`).join('；')
                  + ((plan.changes || []).length > 4 ? ` …+${plan.changes.length - 4}` : '')),
            h('div', { className: 'sc-badges' },
              plan.kind === 'sysctl' ? h(Badge, { tone: 'muted' }, tf(t, 'batch.compactSettings', { n: (plan.settings || []).length })) : null,
              plan.restart?.rebootRequired ? h(Badge, { tone: 'danger' }, t('batch.compactReboot')) : null,
              !plan.restart?.rebootRequired && plan.restart?.services?.length ? h(Badge, { tone: 'warn' }, tf(t, 'batch.compactServices', { n: plan.restart.services.length })) : null,
              plan.rollback ? h(Badge, { tone: 'muted' }, t('batch.compactRollback')) : null),
            h('details', { className: 'sc-details' },
              h('summary', null, t('remediation.planDetails')),
              h(PlanDetails, { t, plan }))) : null)
        }))
    }

    function SummaryCards({ t, totals, onOpenFilter }) {
      const hi = (totals.critical || 0) + (totals.high || 0)
      const cards = [
        {
          label: t('totals.nodes'),
          value: `${totals.activeNodes}/${totals.nodes}`,
          sub: tf(t, 'totals.nodesSub', { scanned: totals.scannedNodes || 0 }),
          tone: 'brand',
        },
        {
          label: t('totals.high'),
          value: String(hi),
          sub: tf(t, 'totals.highSub', { critical: totals.critical || 0, high: totals.high || 0, kev: totals.kevCount || 0 }),
          tone: hi > 0 ? 'danger' : 'ok',
          open: { severity: 'attention', category: 'all', actionableOnly: false },
        },
        {
          label: t('totals.medium'),
          value: String(totals.medium || 0),
          sub: tf(t, 'totals.mediumSub', { low: totals.low || 0, unknown: totals.unknown || 0 }),
          tone: (totals.medium || 0) > 0 ? 'warn' : 'ok',
          open: { severity: 'medium', category: 'all', actionableOnly: false },
        },
        {
          label: t('totals.actionable'),
          value: String(totals.actionable || 0),
          sub: tf(t, 'totals.actionableSub', { unfixed: totals.unfixedTotal || 0 }),
          tone: (totals.actionable || 0) > 0 ? 'brand' : 'muted',
          open: { severity: 'all', category: 'all', actionableOnly: true },
        },
        {
          label: t('totals.schedule'),
          value: String(totals.scheduledNodes || 0),
          sub: tf(t, 'totals.scheduleSub', { queued: totals.queuedJobs || 0, running: totals.runningJobs || 0 }),
          tone: (totals.runningJobs || 0) > 0 ? 'brand' : 'muted',
        },
      ]
      return h('div', { className: 'sc-stats' },
        cards.map((c) => {
          const body = [
            h('div', { className: 'sc-stat-label' }, c.label),
            h('div', { className: 'sc-stat-value' }, c.value),
            h('div', { className: 'sc-stat-sub' }, c.sub),
          ]
          if (c.open) {
            return h('button', {
              key: c.label, type: 'button', className: `sc-stat sc-stat-btn tone-${c.tone}`,
              title: t('findings.title'),
              onClick: () => onOpenFilter?.(c.open),
            }, body)
          }
          return h('div', { key: c.label, className: `sc-stat tone-${c.tone}` }, body)
        }))
    }

    function AttentionBar({ t, overview, totals, onGoRemediation, onGoBatches, onGoJobs }) {
      const plans = overview.plans || []
      const batches = overview.batches || []
      const items = []
      const planned = plans.filter((p) => p.status === 'planned').length
      const recheck = plans.filter((p) => p.status === 'verification_failed').length
      const resumable = batches.filter((b) => ['stopped', 'partial'].includes(b.status)
        && (b.items || []).some((i) => i.status === 'pending')).length
      const running = (totals.runningJobs || 0) + (totals.queuedJobs || 0)
        + batches.filter((b) => b.status === 'running').length
      if (planned) items.push({ key: 'plans', label: tf(t, 'attention.plans', { n: planned }), tone: 'warn', go: onGoRemediation })
      if (recheck) items.push({ key: 'recheck', label: tf(t, 'attention.recheck', { n: recheck }), tone: 'warn', go: onGoRemediation })
      if (resumable) items.push({ key: 'batches', label: tf(t, 'attention.batches', { n: resumable }), tone: 'danger', go: onGoBatches || onGoRemediation })
      if (running) items.push({ key: 'running', label: tf(t, 'attention.running', { n: running }), tone: 'brand', go: onGoJobs })
      if (overview.ai?.busyNodeId) items.push({ key: 'ai', label: t('attention.aiBusy'), tone: 'brand', go: null })
      if (!items.length) return null
      return h('div', { className: 'sc-attention', role: 'status' },
        h('span', { className: 'sc-field-label' }, t('attention.title')),
        items.map((item) => item.go
          ? h(Button, { key: item.key, size: 'sm', variant: 'ghost', onClick: item.go }, item.label)
          : h(Badge, { key: item.key, tone: item.tone }, item.label)))
    }

    function NodeCard({ node, t, activeJob, busy, onSelect, onScan, onToggle }) {
      const snap = node.snapshot
      const facts = snap?.facts
      const summary = snap?.summary
      const rootDisk = (facts?.disk || []).find((d) => d.mount === '/') || facts?.disk?.[0]
      const hostLine = [node.user ? `${node.user}@${node.hostname}` : node.hostname, node.port && node.port !== 22 ? `:${node.port}` : ''].join('')
      const nodeBusy = Boolean(busy) || node.scanning || node.queued

      return h('div', { className: `sc-node${node.enabled ? '' : ' off'}` },
        h('div', { className: 'sc-node-head' },
          h('div', { style: { minWidth: 0 } },
            h('div', { className: 'sc-node-title' },
              h('span', { className: `sc-dot${node.scanning ? ' run' : node.enabled ? ' on' : ''}` }),
              h('span', null, node.alias)),
            h('div', { className: 'sc-node-host' }, hostLine)),
          h(Badge, { tone: node.enabled ? 'ok' : 'muted' },
            node.enabled ? t('overview.nodeState.on') : t('overview.nodeState.off'))),
        h('div', { className: 'sc-node-os' },
          facts?.os?.prettyName || t('overview.noSnapshot')),
        facts ? h('div', { className: 'sc-kv-grid' },
          h('div', { className: 'sc-kv-row' },
            h('span', { className: 'sc-kv-k' }, t('node.cpu')),
            h('span', { className: 'sc-kv-v' }, tf(t, 'node.cores', { n: facts.cpu?.count ?? '—' }))),
          h('div', { className: 'sc-kv-row' },
            h('span', { className: 'sc-kv-k' }, t('node.memory')),
            h('span', { className: 'sc-kv-v' }, fmtMemory(facts.memory))),
          h('div', { className: 'sc-kv-row' },
            h('span', { className: 'sc-kv-k' }, t('node.disk')),
            h('span', { className: 'sc-kv-v' }, rootDisk ? `${rootDisk.usePercent}% (${rootDisk.availableGb}G)` : '—')),
          h('div', { className: 'sc-kv-row' },
            h('span', { className: 'sc-kv-k' }, t('node.load')),
            h('span', { className: 'sc-kv-v' }, Array.isArray(facts.load) ? facts.load.join(' / ') : '—')),
          h('div', { className: 'sc-kv-row' },
            h('span', { className: 'sc-kv-k' }, t('node.packages')),
            h('span', { className: 'sc-kv-v' }, String(facts.packageCount ?? '—'))),
          h('div', { className: 'sc-kv-row' },
            h('span', { className: 'sc-kv-k' }, t('node.hardeningIndex')),
            h('span', { className: 'sc-kv-v' }, snap?.baseline?.hardeningIndex ?? '—'))) : null,
        summary ? h('div', { className: 'sc-badges' },
          summary.critical > 0 ? h(Badge, { tone: 'danger' }, `${t('sev.critical')} ${summary.critical}`) : null,
          summary.high > 0 ? h(Badge, { tone: 'danger' }, `${t('sev.high')} ${summary.high}`) : null,
          summary.medium > 0 ? h(Badge, { tone: 'warn' }, `${t('sev.medium')} ${summary.medium}`) : null,
          summary.low > 0 ? h(Badge, { tone: 'brand' }, `${t('sev.low')} ${summary.low}`) : null,
          summary.actionable > 0 ? h(Badge, { tone: 'info' }, `${t('totals.actionable')} ${summary.actionable}`) : null,
          (summary.critical === 0 && summary.high === 0 && summary.medium === 0 && summary.low === 0)
            ? h(Badge, { tone: 'ok' }, t('common.none')) : null)
          : h('div', { className: 'sc-badges' }, h(Badge, { tone: 'muted' }, t('overview.noSnapshot'))),
        h('div', { className: 'sc-node-meta' },
          h('span', null, `${t('overview.lastScan')}：${fmtTime(node.lastScanAt, t('common.never'))}`),
          h('span', null, node.schedule?.enabled && node.enabled
            ? tf(t, 'overview.scheduleNext', { time: fmtTime(node.schedule.nextRunAt) })
            : t('overview.scheduleOff'))),
        (node.scanning || node.queued) && activeJob
          ? h('div', null,
            h('div', { className: 'sc-badges', style: { marginBottom: 6 } },
              h(Badge, { tone: 'brand' }, node.scanning ? t('overview.scanning') : t('overview.queued'))),
            h(StepStrip, { t, steps: activeJob.steps }))
          : h('div', { className: 'sc-actions' },
            node.enabled ? h(Button, {
              variant: 'primary', size: 'sm', disabled: nodeBusy,
              onClick: () => onScan(node, 'standard'),
            }, t('overview.standard')) : null,
            h(Button, { size: 'sm', onClick: () => onSelect(node.id) }, t('overview.viewDetail')),
            h(Button, {
              variant: 'ghost', size: 'sm', disabled: nodeBusy,
              onClick: () => onToggle(node, !node.enabled),
            }, node.enabled ? t('overview.pause') : t('overview.resume'))))
    }

    function AiConsentPanel({ t, ai, busy, onConsent, onClose }) {
      const [expanded, setExpanded] = useState(() => Boolean(ai && !ai.consentValid))
      if (!ai) return null
      const consent = ai.consent || {}
      const model = ai.defaultModel
      const providerChanged = Boolean(consent.granted && model && consent.provider && consent.provider !== model.provider)
      const needsConsent = !ai.consentValid
      return h(Section, {
        title: needsConsent ? t('ai.consentTitle') : t('ai.manageTitle'),
        subtitle: t('ai.subtitle'),
        actions: onClose ? h(Button, { size: 'sm', variant: 'ghost', onClick: onClose }, t('common.dismiss')) : null,
      },
        h('div', { className: 'sc-badges' },
          model
            ? h(Badge, { tone: 'info' }, `${t('ai.defaultModel')}: ${model.provider} / ${model.model}`)
            : h(Badge, { tone: 'warn' }, t('ai.noModel')),
          ai.available ? h(Badge, { tone: 'ok' }, t('ai.available')) : h(Badge, { tone: 'muted' }, t('ai.unavailable')),
          ai.consentValid ? h(Badge, { tone: 'ok' }, t('ai.enabled')) : h(Badge, { tone: 'warn' }, t('ai.notEnabled'))),
        providerChanged ? h('div', { className: 'sc-tiny', style: { color: 'var(--dsw-alias-state-warn-primary)' } }, t('ai.consentInvalidNote')) : null,
        consent.granted && consent.grantedAt && !providerChanged
          ? h('div', { className: 'sc-tiny' }, tf(t, 'ai.consentGranted', { time: fmtTime(consent.grantedAt) }))
          : null,
        consent.granted && consent.provider
          ? h('div', { className: 'sc-tiny' }, tf(t, 'ai.consentProviderAt', { provider: consent.provider, model: consent.model || '—' }))
          : null,
        h('div', { className: 'sc-actions' },
          !ai.consentValid
            ? h(Button, {
              variant: 'primary', size: 'sm', disabled: Boolean(busy) || !ai.available,
              title: !ai.available ? t('ai.noModel') : '',
              onClick: () => onConsent(true),
            }, providerChanged ? t('ai.reconfirm') : t('ai.confirm'))
            : h(Button, {
              size: 'sm', variant: 'ghost', disabled: Boolean(busy),
              onClick: () => onConsent(false),
            }, t('ai.revoke')),
          h(Button, {
            size: 'sm', variant: 'ghost',
            'aria-expanded': expanded,
            onClick: () => setExpanded((v) => !v),
          }, expanded ? t('ai.collapseNotice') : t('ai.expandNotice'))),
        expanded ? h(React.Fragment, null,
          h('p', { className: 'sc-detail-p' }, t('ai.noticeSent')),
          h('p', { className: 'sc-detail-p' }, t('ai.noticeNotSent')),
          h('div', { className: 'sc-tiny' }, t('ai.noticeProvider')),
          h('div', { className: 'sc-tiny' }, t('ai.consentScope'))) : null,
        h('div', { className: 'sc-tiny' }, t('ai.advisoryOnly')))
    }

    function AiSettingsDialog({ t, ai, busy, onConsent, onClose }) {
      const [expanded, setExpanded] = useState(false)
      const dialogRef = useRef(null)
      const onCloseRef = useRef(onClose)
      onCloseRef.current = onClose
      useEffect(() => {
        const previous = document.activeElement
        dialogRef.current?.focus()
        const onKey = (e) => { if (e.key === 'Escape') onCloseRef.current() }
        window.addEventListener('keydown', onKey)
        return () => {
          window.removeEventListener('keydown', onKey)
          if (previous && typeof previous.focus === 'function') { try { previous.focus() } catch { /* ignore */ } }
        }
      }, [])
      if (!ai) return null
      const consent = ai.consent || {}
      const model = ai.defaultModel
      const providerChanged = Boolean(consent.granted && model && consent.provider && consent.provider !== model.provider)
      const needsConsent = !ai.consentValid
      return h('div', {
        className: 'sc-modal-backdrop',
        onMouseDown: (e) => { if (e.target === e.currentTarget) onClose() },
      },
      h('div', {
        id: 'sc-ai-dialog', ref: dialogRef,
        className: 'sc-modal', role: 'dialog', 'aria-modal': 'true',
        'aria-labelledby': 'sc-ai-dialog-title', tabIndex: -1,
      },
      h('div', { className: 'sc-modal-head' },
        h('h3', { className: 'sc-modal-title', id: 'sc-ai-dialog-title' },
          needsConsent ? t('ai.consentTitle') : t('ai.manageTitle')),
        h('button', {
          type: 'button', className: 'sc-icon-btn', onClick: onClose, 'aria-label': t('common.close'),
        }, '×')),
      h('div', { className: 'sc-modal-body' },
        h('p', { className: 'sc-detail-p' }, t('ai.subtitle')),
        h('div', { className: 'sc-badges' },
          model
            ? h(Badge, { tone: 'info' }, `${t('ai.defaultModel')}: ${model.provider} / ${model.model}`)
            : h(Badge, { tone: 'warn' }, t('ai.noModel')),
          ai.available ? h(Badge, { tone: 'ok' }, t('ai.available')) : h(Badge, { tone: 'muted' }, t('ai.unavailable')),
          ai.consentValid ? h(Badge, { tone: 'ok' }, t('ai.enabled')) : h(Badge, { tone: 'warn' }, t('ai.notEnabled'))),
        providerChanged ? h('div', { className: 'sc-tiny', style: { color: 'var(--dsw-alias-state-warn-primary)' } }, t('ai.consentInvalidNote')) : null,
        consent.granted && consent.grantedAt && !providerChanged
          ? h('div', { className: 'sc-tiny' }, tf(t, 'ai.consentGranted', { time: fmtTime(consent.grantedAt) })) : null,
        consent.granted && consent.provider
          ? h('div', { className: 'sc-tiny' }, tf(t, 'ai.consentProviderAt', { provider: consent.provider, model: consent.model || '—' })) : null,
        h('div', { className: 'sc-actions' },
          h(Button, {
            size: 'sm', variant: 'ghost', 'aria-expanded': expanded,
            onClick: () => setExpanded((v) => !v),
          }, expanded ? t('ai.collapseNotice') : t('ai.expandNotice'))),
        expanded ? h(React.Fragment, null,
          h('p', { className: 'sc-detail-p' }, t('ai.noticeSent')),
          h('p', { className: 'sc-detail-p' }, t('ai.noticeNotSent')),
          h('div', { className: 'sc-tiny' }, t('ai.noticeProvider')),
          h('div', { className: 'sc-tiny' }, t('ai.consentScope'))) : null,
        h('div', { className: 'sc-tiny' }, t('ai.advisoryOnly'))),
      h('div', { className: 'sc-modal-actions' },
        needsConsent
          ? h(Button, {
            variant: 'primary', size: 'sm', disabled: Boolean(busy) || !ai.available,
            title: !ai.available ? t('ai.noModel') : '',
            onClick: () => onConsent(true),
          }, providerChanged ? t('ai.reconfirm') : t('ai.confirm'))
          : h(Button, {
            variant: 'danger', size: 'sm', disabled: Boolean(busy),
            onClick: () => onConsent(false),
          }, t('ai.revoke')),
        h(Button, { size: 'sm', onClick: onClose }, t('common.close')))))
    }

    function AiAdvicePanel({ t, node, ai, busy, plans, onAnalyze, onClear, onOpenRemediationPlan, onJumpToFinding, onGoConsent }) {
      if (!ai) return null
      const advice = node.ai
      const result = advice?.status === 'ok' ? advice.result : null
      const stale = Boolean(result && advice.basedOnCollectedAt && node.snapshot?.collectedAt
        && advice.basedOnCollectedAt !== node.snapshot.collectedAt)
      const nodeBusy = Boolean(busy) || Boolean(ai.busyNodeId)
      const canAnalyze = Boolean(ai.consentValid && ai.available && node.snapshot && !ai.busyNodeId)
      const toneOfRisk = (level) => level === 'none' ? 'ok' : (SEV_TONE[level] || 'muted')
      const summaryBadges = []
      if (result) {
        summaryBadges.push(h(Badge, { key: 'risk', tone: toneOfRisk(result.riskLevel) },
          `${t('ai.riskLevel')}: ${result.riskLevel === 'unknown' ? '—' : t(`sev.${result.riskLevel === 'none' ? 'info' : result.riskLevel}`)}`))
        if (advice.model) summaryBadges.push(h(Badge, { key: 'model', tone: 'info' }, `${t('ai.modelUsed')}: ${advice.model.provider} / ${advice.model.model}`))
        if (advice.elapsedMs) summaryBadges.push(h(Badge, { key: 'elapsed', tone: 'muted' }, `${t('ai.elapsed')}: ${(advice.elapsedMs / 1000).toFixed(1)}s`))
        if (advice.usage) summaryBadges.push(h(Badge, { key: 'usage', tone: 'muted' },
          tf(t, 'ai.usageValue', { input: advice.usage.inputTokens || 0, output: advice.usage.outputTokens || 0 })))
        if (stale) summaryBadges.push(h(Badge, { key: 'stale', tone: 'warn' }, t('ai.snapshotUpdated')))
      }
      if (ai.busyNodeId === node.id) summaryBadges.push(h(Badge, { key: 'busy', tone: 'brand' }, t('ai.busy')))
      const reason = !ai.available ? t('ai.reasonNoModel')
        : !ai.consentValid ? t('ai.needConsent')
          : !node.snapshot ? t('ai.reasonNoSnapshot') : null
      return h(Section, { title: t('ai.adviceTitle'), subtitle: t('ai.adviceSub') },
        reason ? h('div', { className: 'sc-tiny' }, reason) : null,
        reason && !ai.consentValid && ai.available ? h('div', { className: 'sc-actions' },
          h(Button, { size: 'sm', variant: 'primary', disabled: Boolean(busy), onClick: () => onGoConsent?.() }, t('ai.goConsent'))) : null,
        h('div', { className: 'sc-actions' },
          canAnalyze ? h(Button, {
            variant: 'primary', size: 'sm', disabled: nodeBusy,
            title: ai.busyNodeId && ai.busyNodeId !== node.id ? t('ai.busy') : '',
            onClick: () => onAnalyze(node),
          }, result ? t('ai.reanalyze') : t('ai.analyze')) : null,
          advice ? h(Button, {
            size: 'sm', variant: 'ghost', disabled: nodeBusy,
            onClick: () => onClear(node),
          }, t('ai.clear')) : null),
        advice?.status === 'error'
          ? h('div', { className: 'sc-banner err', role: 'alert' }, `${t('ai.errorTitle')}：${advice.error || ''}`)
          : null,
        result
          ? h(React.Fragment, null,
            h('div', { className: 'sc-badges' }, summaryBadges),
            h('div', { className: 'sc-field-label', style: { marginTop: 8 } }, t('ai.summary')),
            h('p', { className: 'sc-detail-p' }, result.summary),
            result.priorities?.length
              ? h(React.Fragment, null,
                h('div', { className: 'sc-field-label' }, t('ai.priorities')),
                h('div', { className: 'sc-ai-list' },
                  result.priorities.map((entry, index) => {
                    const plan = entry.findingId ? activePlanForFinding(plans, entry.findingId) : null
                    return h('div', { key: index, style: { display: 'flex', gap: 8, alignItems: 'stretch' } },
                      h('button', {
                        type: 'button', className: 'sc-ai-line',
                        style: { flex: '1 1 auto', minWidth: 0 },
                        title: t('ai.jumpFinding'),
                        onClick: () => { if (entry.findingId) onJumpToFinding?.(entry.findingId, node.id) },
                      },
                      h(Badge, { tone: 'muted' }, `#${entry.index}`),
                      h('span', { className: 'sc-ai-line-text' },
                        `${entry.refTitle || ''}${entry.refSeverity ? ` · ${t(`sev.${entry.refSeverity}`)}` : ''}${entry.why ? ` — ${entry.why}` : ''}`),
                      h(Badge, { tone: entry.confidence === 'high' ? 'ok' : entry.confidence === 'medium' ? 'warn' : 'muted' },
                        t(`ai.confidence.${entry.confidence || 'low'}`))),
                      plan ? h(Button, {
                        size: 'sm', style: { alignSelf: 'center' },
                        onClick: () => onOpenRemediationPlan?.(plan.id),
                      }, t('ai.viewPlan')) : null)
                  })))
              : null,
            result.recommendations?.length
              ? h(React.Fragment, null,
                h('div', { className: 'sc-field-label', style: { marginTop: 8 } }, t('ai.recommendations')),
                h('div', { className: 'sc-ai-list' },
                  result.recommendations.map((rec, index) => h('div', { key: index, className: 'sc-ai-line' },
                    h(Badge, { tone: rec.priority === 'P0' ? 'danger' : rec.priority === 'P1' ? 'warn' : 'muted' }, rec.priority || 'P2'),
                    h('span', { className: 'sc-ai-line-text' },
                      `${rec.title}${rec.detail ? ` — ${rec.detail}` : ''}`),
                    h(Badge, { tone: rec.actionType === 'existing_plan' ? 'info' : 'muted' },
                      t(`ai.action.${rec.actionType || 'manual_guidance'}`))))))
              : null,
            result.caveats?.length
              ? h(React.Fragment, null,
                h('div', { className: 'sc-field-label', style: { marginTop: 8 } }, t('ai.caveats')),
                h('div', { className: 'sc-ai-list' },
                  result.caveats.map((text, index) => h('div', { key: index, className: 'sc-ai-line' },
                    h('span', { className: 'sc-ai-line-text' }, text)))))
              : null,
            h('div', { className: 'sc-tiny', style: { marginTop: 8 } },
              `${t('ai.basedOn')}：${fmtTime(advice.basedOnCollectedAt)} · ${t('ai.analyzedAt')}：${fmtTime(advice.analyzedAt)} · ${t('ai.storedLocally')}`))
          : (!advice && !reason ? h('p', { className: 'sc-detail-p sc-muted' }, t('ai.empty')) : null))
    }

    function NodeDetail({
      node, t, activeJob, busy, onBack, onScan, onSaveSchedule,
      onPrepare, onSaveModules, onToggle, onRemove, onViewFindings,
      ai, onAiConsent, onAiAnalyze, onAiClear,
      aiPlans, onOpenRemediationPlan, onJumpToFinding, onGoConsent,
      onSuggestPolicy, onApplyPolicyDraft, onDismissPolicyDraft, onSavePolicy,
    }) {
      const [detailTab, setDetailTab] = useState('overview')
      const schedule = node.schedule || { enabled: false, frequency: 'daily', time: '03:30', weekday: 1, profile: 'standard' }
      const modulePolicy = node.modules || {}
      const MODULE_ORDER = ['facts', 'login', 'web', 'baseline', 'vuln', 'config', 'malware']
      const [draftModules, setDraftModules] = useState(() => ({ ...modulePolicy }))
      const [draft, setDraft] = useState(() => ({
        enabled: Boolean(schedule.enabled),
        frequency: schedule.frequency || 'daily',
        time: schedule.time || '03:30',
        weekday: Number.isInteger(schedule.weekday) ? schedule.weekday : 1,
        profile: schedule.profile === 'full' ? 'full' : 'standard',
      }))

      useEffect(() => { setDetailTab('overview') }, [node.id])
      useEffect(() => {
        setDraft({
          enabled: Boolean(schedule.enabled),
          frequency: schedule.frequency || 'daily',
          time: schedule.time || '03:30',
          weekday: Number.isInteger(schedule.weekday) ? schedule.weekday : 1,
          profile: schedule.profile === 'full' ? 'full' : 'standard',
        })
      }, [node.id, schedule.enabled, schedule.frequency, schedule.time, schedule.weekday, schedule.profile])
      useEffect(() => { setDraftModules({ ...modulePolicy }) }, [node.id, JSON.stringify(modulePolicy)])

      const snap = node.snapshot
      const facts = snap?.facts
      const rootDisk = (facts?.disk || []).find((d) => d.mount === '/') || facts?.disk?.[0]
      const nodeBusy = Boolean(busy) || node.scanning || node.queued
      const priorityFindings = useMemo(() => (snap?.findings || [])
        .filter((f) => f.severity !== 'info' && !f.acknowledged)
        .slice(0, 6), [snap])
      const loginInfo = snap?.loginInfo || null
      const webInfo = snap?.webInfo || null
      const moduleInfo = snap?.moduleInfo || null
      const coverage = node.policyCoverage || moduleInfo?.adaptive?.coverage || null
      const platformInfo = node.platform || snap?.platform || null
      const policyDraft = node.aiPolicyDraft || null

      const renderPolicyDraft = (draft, pending) => h('div', {
        className: 'sc-card', style: { padding: 12, display: 'flex', flexDirection: 'column', gap: 8 },
      },
      h('div', { className: 'sc-actions', style: { justifyContent: 'space-between' } },
        h('strong', null, t(pending ? 'cov.ai.draftTitle' : 'cov.ai.appliedTitle')),
        h(Badge, { tone: pending ? 'warn' : 'ok' }, pending ? t('cov.ai.pending') : t('cov.ai.applied'))),
      h('p', { className: 'sc-detail-p', style: { margin: 0 } }, draft.summary || ''),
      (draft.classifications || []).length ? h('div', null,
        h('div', { className: 'sc-field-label' }, t('cov.ai.classifications')),
        h('ul', { className: 'sc-ul' },
          draft.classifications.map((c, i) => h('li', { key: i },
            `${c.component}${c.version ? ` ${c.version}` : ''} → ${c.suggestedEcosystem || '—'}${c.product ? ` · ${c.product}` : ''}`,
            c.reason ? `（${c.reason}）` : '')))) : null,
      (draft.policyChanges || []).length ? h('div', null,
        h('div', { className: 'sc-field-label' }, t('cov.ai.policyChanges')),
        h('ul', { className: 'sc-ul' },
          draft.policyChanges.map((c, i) => h('li', { key: i },
            `${c.policyId} → ${t(c.enabled ? 'cov.on' : 'cov.off')}${c.reason ? `（${c.reason}）` : ''}`)))) : null,
      (draft.notes || []).length ? h('div', null,
        h('div', { className: 'sc-field-label' }, t('cov.ai.notes')),
        h('ul', { className: 'sc-ul' }, draft.notes.map((n, i) => h('li', { key: i }, n)))) : null,
      pending ? h(React.Fragment, null,
        h('div', { className: 'sc-actions' },
          h(Button, { size: 'sm', disabled: Boolean(busy) || nodeBusy, onClick: () => onApplyPolicyDraft && onApplyPolicyDraft(node, draft) }, t('cov.ai.apply')),
          h(Button, { size: 'sm', variant: 'ghost', disabled: Boolean(busy) || nodeBusy, onClick: () => onDismissPolicyDraft && onDismissPolicyDraft(node) }, t('cov.ai.dismiss'))),
        h('div', { className: 'sc-tiny sc-muted' }, t('cov.ai.applyHint')))
        : (Array.isArray(draft.appliedChanges) && draft.appliedChanges.length
          ? h('div', { className: 'sc-tiny' }, draft.appliedChanges.map((c) => `${c.policyId} → ${t(c.enabled ? 'cov.on' : 'cov.off')}`).join('；'))
          : null))

      const serviceForPort = (entry) => {
        if (!coverage) return null
        const port = Number(entry?.port)
        const proc = String(entry?.process || '').toLowerCase()
        const services = (coverage.detectedServices || []).filter((svc) => (svc.ports || []).includes(port))
        if (proc) {
          const byProc = services.find((svc) => (svc.processes || []).some((p) => {
            const q = String(p).toLowerCase()
            return proc === q || proc.startsWith(`${q}-`) || proc.startsWith(`${q}.`)
          }))
          if (byProc) return byProc
        }
        return services[0] || null
      }

      const renderPlatformStrip = () => {
        if (!platformInfo && !coverage) return null
        const gaps = coverage?.gaps || []
        return h('div', { className: 'sc-card', style: { padding: 12, display: 'flex', flexDirection: 'column', gap: 6 } },
          h('div', { className: 'sc-badges' },
            platformInfo ? h(Badge, { tone: platformInfo.supportTier === 'tier1' ? 'ok' : platformInfo.supportTier === 'tier2' ? 'warn' : 'danger' },
              `${t('cov.tier')}：${platformInfo.supportLabel || platformInfo.supportTier || '—'}`) : null,
            platformInfo?.manager ? h(Badge, { tone: 'muted' }, `${t('cov.manager')}：${platformInfo.manager}`) : null,
            platformInfo?.vulnCoverage ? h(Badge, { tone: platformInfo.vulnCoverage === 'advisory' ? 'ok' : platformInfo.vulnCoverage === 'update-only' ? 'warn' : 'muted' },
              `${t('cov.vulnCoverage')}：${platformInfo.id === 'debian' || platformInfo.id === 'ubuntu' ? t('cov.vuln.advisory') : t(`cov.vuln.${platformInfo.vulnCoverage}`)}`) : null,
            coverage ? (gaps.length
              ? h(Badge, { tone: 'warn' }, tf(t, 'cov.gapsCount', { n: gaps.length }))
              : h(Badge, { tone: 'ok' }, t('cov.noGaps'))) : null),
          platformInfo?.supportTier === 'unsupported' && platformInfo.supportReason ? h('div', { className: 'sc-tiny' }, platformInfo.supportReason) : null,
          platformInfo && platformInfo.supportTier !== 'unsupported' && platformInfo.vulnReason ? h('div', { className: 'sc-tiny sc-muted' }, platformInfo.vulnReason) : null,
          (platformInfo?.limitations || []).length ? h('div', { className: 'sc-tiny sc-muted' }, `${t('cov.limitations')}：${platformInfo.limitations.join('；')}`) : null,
          !coverage ? h('div', { className: 'sc-tiny sc-muted' }, t('cov.stale')) : null)
      }

      const renderDeployedSection = () => {
        const targets = coverage?.componentTargets || []
        const targetByEco = new Map(targets.map((item) => [item.ecosystem, item]))
        const rows = []
        for (const [index, rt] of (facts?.runtimes || []).entries()) {
          rows.push({
            key: `rt-${rt.productId || rt.name}-${index}`,
            name: rt.vendor ? `${rt.name} · ${rt.vendor}` : rt.name,
            version: rt.version,
            kind: `${t('cov.typeRuntime')}${rt.productId ? ` · ${rt.productId}` : ''}`,
            coverage: rt.managedBy ? t('cov.coveredOs') : t('cov.coveredLifecycle'),
            coverageTone: rt.managedBy ? 'ok' : 'warn',
            coverageTitle: rt.managedBy
              ? tf(t, 'node.rtManagedPkg', { pkg: rt.managedBy.package, version: rt.managedBy.version })
              : t('node.rtManagedNone'),
            location: rt.binary || '—',
          })
        }
        for (const [index, c] of (snap?.components || []).entries()) {
          const target = targetByEco.get(c.ecosystem)
          const covered = c.coverage === 'osv' && (!target || target.enabled)
          const eco = c.ecosystem ? (target?.ecosystemLabel || c.ecosystem) : ''
          rows.push({
            key: `comp-${c.name}-${c.version}-${index}`,
            name: c.name,
            version: c.version,
            kind: `${t('cov.typeComponent')}${eco ? ` · ${eco}` : ''}`,
            coverage: covered ? 'OSV' : (c.coverage === 'osv' && target && target.enabled === false ? t('cov.target.disabled') : t('cov.uncovered')),
            coverageTone: covered ? 'ok' : 'muted',
            coverageTitle: covered ? t('node.cov.osv') : (c.coverageNote || ''),
            location: c.path || c.source || '—',
          })
        }
        const ecoChips = [
          ...targets.map((target) => h('span', { key: target.ecosystem, className: 'sc-chip', title: (target.sample || []).join('、') },
            `${target.ecosystemLabel || target.ecosystem} · ${tf(t, 'cov.target.count', { n: target.count })} · ${target.enabled ? 'OSV' : t('cov.target.disabled')}`)),
          ...(coverage?.unsupportedEcosystems || []).map((item) => h('span', { key: `u-${item.ecosystem}`, className: 'sc-chip', title: item.reason },
            `${item.ecosystem} · ${tf(t, 'cov.target.count', { n: item.count })} · ${t('cov.uncovered')}`)),
        ]
        return h(Section, { title: t('cov.deployedTitle'), subtitle: t('cov.deployedSub') },
          ecoChips.length ? h('div', { className: 'sc-chips' }, ecoChips) : null,
          (coverage?.gaps || []).length ? h('div', { className: 'sc-tiny', style: { color: 'var(--dsw-alias-state-warn-primary)' } },
            `${t('cov.gaps')}：${coverage.gaps.join('；')}`) : null,
          rows.length
            ? h('div', { className: 'sc-table-wrap', style: { marginTop: 8 } },
              h('table', { className: 'sc-table' },
                h('thead', null, h('tr', null,
                  h('th', null, t('node.compName')),
                  h('th', null, t('node.compVersion')),
                  h('th', null, t('node.compEco')),
                  h('th', null, t('node.compCoverage')),
                  h('th', null, t('node.compPath')))),
                h('tbody', null, rows.map((row) => h('tr', { key: row.key },
                  h('td', null, row.name),
                  h('td', null, h('span', { className: 'sc-code' }, row.version)),
                  h('td', null, row.kind),
                  h('td', null, h(Badge, { tone: row.coverageTone, title: row.coverageTitle || '' }, row.coverage)),
                  h('td', null, h('span', { className: 'sc-code' }, row.location)))))))
            : h('p', { className: 'sc-detail-p sc-muted' }, t('cov.deployedEmpty')))
      }

      const renderPortsSection = () => h(Section, { title: t('node.ports'), subtitle: t('cov.portsSub') },
        facts?.ports?.length
          ? h('div', { className: 'sc-table-wrap' },
            h('table', { className: 'sc-table' },
              h('thead', null, h('tr', null,
                h('th', null, t('node.portProto')),
                h('th', null, t('node.portAddr')),
                h('th', null, t('node.portNum')),
                h('th', null, t('node.portProc')),
                h('th', null, t('node.compEco')))),
              h('tbody', null, facts.ports.map((entry, index) => {
                const svc = serviceForPort(entry)
                return h('tr', { key: `${entry.protocol}-${entry.address}-${entry.port}-${index}` },
                  h('td', null, h('span', { className: 'sc-code' }, entry.protocol)),
                  h('td', null, h('span', { className: 'sc-code' }, entry.address)),
                  h('td', null, h('span', { className: 'sc-code' }, String(entry.port))),
                  h('td', null, entry.process || '—'),
                  h('td', null, svc ? h(Badge, { tone: 'muted' }, svc.label) : '—'))
              }))))
          : h('p', { className: 'sc-detail-p sc-muted' }, t('node.portsEmpty')),
        (facts?.servicesRunning?.length || facts?.servicesEnabled?.length) ? h('details', { className: 'sc-details', style: { marginTop: 8 } },
          h('summary', null, `${t('node.services')}（${(facts.servicesRunning || []).length}）`),
          (facts.servicesRunning || []).length
            ? h('div', { className: 'sc-chips', style: { marginTop: 8 } },
              facts.servicesRunning.map((name) => h('span', { key: name, className: 'sc-chip' }, name)))
            : h('p', { className: 'sc-detail-p sc-muted' }, t('node.servicesEmpty')),
          (facts.servicesEnabled || []).length ? h('details', { className: 'sc-details', style: { marginTop: 8 } },
            h('summary', null, tf(t, 'node.servicesEnabled', { n: facts.servicesEnabled.length })),
            h('div', { className: 'sc-chips', style: { marginTop: 8 } },
              facts.servicesEnabled.map((name) => h('span', { key: name, className: 'sc-chip' }, name)))) : null) : null)

      const renderPolicySwitches = () => {
        if (!coverage) return null
        const targetPolicyIds = new Set((coverage.componentTargets || []).map((item) => item.policyId))
        const relevant = (coverage.policies || []).filter((policy) => policy.id.startsWith('base.')
          || (policy.id.startsWith('comp.') && targetPolicyIds.has(policy.id)))
        if (!relevant.length) return null
        return h(Section, { title: t('cov.policies'), subtitle: t('cov.policiesNote') },
          h('div', { className: 'sc-actions', style: { gap: 6 } },
            relevant.map((policy) => h(Button, {
              key: policy.id, size: 'sm', variant: policy.enabled ? 'secondary' : 'ghost',
              disabled: Boolean(busy) || nodeBusy,
              title: `${t(`cov.level.${policy.level}`)} · ${policy.id}${policy.description ? ` · ${policy.description}` : ''}`,
              onClick: () => onSavePolicy && onSavePolicy(node, { [policy.id]: !policy.enabled }),
            }, `${policy.title || policy.id} · ${t(policy.enabled ? 'cov.on' : 'cov.off')}`))),
          h('div', { className: 'sc-tiny sc-muted', style: { marginTop: 6 } }, t('cov.policiesHint')))
      }

      const renderAiSuggestionSection = () => h(Section, { title: t('cov.aiSectionTitle'), subtitle: t('cov.ai.explain') },
        h('div', { className: 'sc-actions' },
          h(Button, {
            size: 'sm',
            disabled: Boolean(busy) || nodeBusy || !(ai && ai.consentValid) || ai?.busyNodeId === node.id,
            onClick: () => onSuggestPolicy && onSuggestPolicy(node),
          }, ai?.busyNodeId === node.id ? t('cov.ai.suggesting') : t(policyDraft ? 'cov.ai.resuggest' : 'cov.ai.suggest')),
          !(ai && ai.consentValid) ? h('span', { className: 'sc-muted' }, t('cov.ai.needConsent')) : null),
        policyDraft
          ? (policyDraft.status === 'pending'
            ? renderPolicyDraft(policyDraft, true)
            : h('div', { className: 'sc-tiny sc-muted', style: { marginTop: 6 } },
              `${t('cov.ai.appliedTitle')}：${fmtTime(policyDraft.appliedAt)}`
              + (Array.isArray(policyDraft.appliedChanges) && policyDraft.appliedChanges.length
                ? ` · ${policyDraft.appliedChanges.map((c) => `${c.policyId} → ${t(c.enabled ? 'cov.on' : 'cov.off')}`).join('；')}` : '')))
          : null)

      const subTabs = [
        ['overview', t('node.tab.overview')],
        ['security', t('node.tab.security')],
        ['exposure', t('node.tab.exposure')],
        ['schedule', t('node.tab.schedule')],
      ]

      return h('div', { style: { display: 'flex', flexDirection: 'column', gap: 14 } },
        h('div', { className: 'sc-card' },
          h('div', { className: 'sc-detail-head' },
            h('div', { style: { display: 'flex', flexDirection: 'column', gap: 4, minWidth: 0 } },
              h('div', { className: 'sc-actions' },
                h(Button, { variant: 'ghost', size: 'sm', onClick: onBack }, `← ${t('node.back')}`),
                h(Badge, { tone: node.enabled ? 'ok' : 'muted' },
                  node.enabled ? t('overview.nodeState.on') : t('overview.nodeState.off')),
                platformInfo ? h(Badge, { tone: platformInfo.supportTier === 'tier1' ? 'ok' : platformInfo.supportTier === 'tier2' ? 'warn' : 'danger' },
                  `${platformInfo.supportLabel || platformInfo.supportTier}${platformInfo.manager ? ` · ${platformInfo.manager}` : ''}`) : null),
              h('div', { className: 'sc-title-row', style: { marginTop: 4 } },
                h('h2', { className: 'sc-h1', style: { fontSize: 17 } }, node.alias),
                h('span', { className: 'sc-node-host' },
                  `${node.user ? `${node.user}@` : ''}${node.hostname}:${node.port || 22}`)),
              facts?.os?.prettyName ? h('div', { className: 'sc-muted' },
                `${facts.os.prettyName} · ${facts.kernel || ''} · ${facts.arch || ''}`) : null),
            h('div', { className: 'sc-actions' },
              node.enabled ? h(React.Fragment, null,
                h(Button, { size: 'sm', disabled: nodeBusy, onClick: () => onScan(node, 'quick') }, t('node.scanQuick')),
                h(Button, { variant: 'primary', size: 'sm', disabled: nodeBusy, onClick: () => onScan(node, 'standard') }, t('node.scanStandard')),
                h(Button, { size: 'sm', disabled: nodeBusy, onClick: () => onScan(node, 'full') }, t('node.scanFull')))
                : h(Button, { variant: 'primary', size: 'sm', disabled: nodeBusy, onClick: () => onToggle(node, true) }, t('overview.resume')))),
          (node.scanning || node.queued) && activeJob
            ? h('div', null,
              h('div', { className: 'sc-badges', style: { marginBottom: 6 } },
                h(Badge, { tone: 'brand' }, node.scanning ? t('overview.scanning') : t('overview.queued'))),
              h(StepStrip, { t, steps: activeJob.steps }))
            : null,
          h('div', { className: 'sc-subtabs', role: 'tablist' },
            subTabs.map(([id, label]) => h('button', {
              key: id, type: 'button',
              id: `sc-node-subtab-${id}`,
              role: 'tab', 'aria-selected': detailTab === id,
              'aria-controls': `sc-node-panel-${detailTab}`,
              className: `sc-subtab${detailTab === id ? ' active' : ''}`,
              onClick: () => setDetailTab(id),
            }, label)))),

        h('div', { role: 'tabpanel', id: `sc-node-panel-${detailTab}`, 'aria-labelledby': `sc-node-subtab-${detailTab}` },
        detailTab === 'overview' ? (!snap
          ? h('div', { className: 'sc-empty' },
            h('div', { className: 'sc-empty-title' }, t('node.noSnapshotTitle')),
            h('div', null, t('node.noSnapshotSub')))
          : h('div', { style: { display: 'flex', flexDirection: 'column', gap: 14 } },
            h(Section, {
              title: t('node.resources'),
              subtitle: `${facts?.os?.prettyName || '—'} · ${tf(t, 'node.packageCountMeta', { n: facts?.packageCount ?? '—' })} · ${tf(t, 'node.lastScanMeta', { time: fmtTime(snap.collectedAt), profile: t(`profile.${snap.profile || 'standard'}`) })}`,
            },
            h('div', { className: 'sc-tiles' },
              h('div', { className: 'sc-tile' },
                h('div', { className: 'sc-tile-label' }, t('node.cpu')),
                h('div', { className: 'sc-tile-value' }, tf(t, 'node.cores', { n: facts?.cpu?.count ?? '—' })),
                h('div', { className: 'sc-tile-sub', title: facts?.cpu?.model || '' }, facts?.cpu?.model || '—')),
              h('div', { className: 'sc-tile' },
                h('div', { className: 'sc-tile-label' }, t('node.memory')),
                h('div', { className: 'sc-tile-value' }, fmtMemory(facts?.memory)),
                h('div', { className: 'sc-tile-sub' }, facts?.memory?.swapTotalMb ? `Swap ${facts.memory.swapFreeMb}/${facts.memory.swapTotalMb} MB` : 'Swap —')),
              h('div', { className: 'sc-tile' },
                h('div', { className: 'sc-tile-label' }, t('node.disk')),
                h('div', { className: 'sc-tile-value' }, rootDisk ? `${rootDisk.totalGb} GB` : '—'),
                h('div', { className: 'sc-tile-sub' }, rootDisk ? tf(t, 'node.diskSub', { free: rootDisk.availableGb, used: rootDisk.usePercent }) : '—')),
              h('div', { className: 'sc-tile' },
                h('div', { className: 'sc-tile-label' }, t('node.load')),
                h('div', { className: 'sc-tile-value' }, Array.isArray(facts?.load) ? facts.load.join(' / ') : '—'),
                h('div', { className: 'sc-tile-sub' }, `${t('node.uptime')} ${fmtUptime(facts?.uptimeSeconds)}`)))),
            h(Section, {
              title: t('node.topFindings'),
              actions: h('div', { className: 'sc-actions' },
                ['critical', 'high', 'medium'].filter((k) => (snap.summary?.[k] || 0) > 0).map((k) => h(Badge, { key: k, tone: SEV_TONE[k] || 'muted' }, `${t(`sev.${k}`)} ${snap.summary[k]}`)),
                h(Button, { size: 'sm', onClick: () => onViewFindings(node.id) }, t('node.viewAllFindings'))),
            },
            priorityFindings.length
              ? h('div', { className: 'sc-finding-list' },
                priorityFindings.map((f) => h('button', {
                  key: f.id, type: 'button', className: 'sc-mini-row',
                  onClick: () => onViewFindings(node.id),
                },
                h(Badge, { tone: SEV_TONE[f.severity] || 'muted' }, t(`sev.${f.severity}`)),
                h('span', { className: 'sc-mini-title' }, f.title))))
              : h('p', { className: 'sc-detail-p sc-muted' }, t('node.noFindings'))),
            h(AiAdvicePanel, { t, node, ai, busy, plans: aiPlans, onAnalyze: onAiAnalyze, onClear: onAiClear, onOpenRemediationPlan, onJumpToFinding, onGoConsent }))) : null,

        detailTab === 'security' ? h('div', { style: { display: 'flex', flexDirection: 'column', gap: 14 } },
          h(Section, { title: t('node.baseline') },
            snap.baseline ? h('div', { style: { display: 'flex', alignItems: 'center', gap: 14, flexWrap: 'wrap' } },
              h('div', { className: 'sc-stat-value' }, snap.baseline.hardeningIndex ?? '—'),
              h('div', { className: 'sc-muted' }, tf(t, 'node.baselineSummary', {
                warnings: snap.baseline.warningCount ?? 0,
                suggestions: snap.baseline.suggestionCount ?? 0,
                tests: snap.baseline.testsExecuted ?? 0,
              })))
              : h('p', { className: 'sc-detail-p sc-muted' }, t('node.baselineMissing')),
            snap.resolved?.length ? h('div', { className: 'sc-tiny' }, tf(t, 'node.resolvedCount', { n: snap.resolved.length })) : null,
            snap.engines ? h('div', { className: 'sc-badges' },
              Object.entries(snap.engines).map(([eng, status]) =>
                h(Badge, { key: eng, tone: STATUS_TONE[status] || 'muted' },
                  `${engineLabel(t, eng)}: ${t(`engine.status.${status}`)}`))) : null),
          h(Section, { title: t('node.loginLogs'), subtitle: t('node.loginLogsSub') },
            loginInfo
              ? h(React.Fragment, null,
                h('div', { className: 'sc-tiles' },
                  h('div', { className: 'sc-tile' },
                    h('div', { className: 'sc-tile-label' }, t('node.loginFailed')),
                    h('div', { className: 'sc-tile-value' }, String(loginInfo.totalFailed ?? 0))),
                  h('div', { className: 'sc-tile' },
                    h('div', { className: 'sc-tile-label' }, t('node.loginAccepted')),
                    h('div', { className: 'sc-tile-value' }, String(loginInfo.totalAccepted ?? 0))),
                  h('div', { className: 'sc-tile' },
                    h('div', { className: 'sc-tile-label' }, t('node.loginWindow')),
                    h('div', { className: 'sc-tile-value' }, tf(t, 'node.loginWindowDays', { n: loginInfo.windowDays ?? 7 }))),
                  h('div', { className: 'sc-tile' },
                    h('div', { className: 'sc-tile-label' }, t('node.loginSource')),
                    h('div', { className: 'sc-tile-value' }, loginInfo.source || '—'))),
                h('div', { className: 'sc-tiny' },
                  `${t('node.loginKnownCountries')}：${(loginInfo.knownCountries || []).join('、') || t('node.loginNone')}`),
                loginInfo.failedByIp?.length ? h('div', null,
                  h('div', { className: 'sc-field-label', style: { marginBottom: 4 } }, t('node.loginTopFailed')),
                  h('div', { className: 'sc-table-wrap' },
                    h('table', { className: 'sc-table' },
                      h('thead', null, h('tr', null,
                        h('th', null, t('node.loginIp')),
                        h('th', null, t('node.loginCount')),
                        h('th', null, t('node.loginLocation')),
                        h('th', null, t('node.loginUsers')))),
                      h('tbody', null,
                        loginInfo.failedByIp.slice(0, 8).map((row) => h('tr', { key: row.ip },
                          h('td', null, h('span', { className: 'sc-code' }, row.ip)),
                          h('td', null, String(row.count)),
                          h('td', null, row.geo?.country
                            ? `${row.geo.country}${row.geo.city ? ` · ${row.geo.city}` : ''}`
                            : '—'),
                          h('td', null, (row.users || []).slice(0, 4).join('、') || '—'))))))
                ) : null,
                loginInfo.acceptedByIp?.length ? h('div', null,
                  h('div', { className: 'sc-field-label', style: { marginBottom: 4 } }, t('node.loginTopAccepted')),
                  h('div', { className: 'sc-table-wrap' },
                    h('table', { className: 'sc-table' },
                      h('thead', null, h('tr', null,
                        h('th', null, t('node.loginIp')),
                        h('th', null, t('node.loginCount')),
                        h('th', null, t('node.loginLocation')),
                        h('th', null, t('node.loginUsers')))),
                      h('tbody', null,
                        loginInfo.acceptedByIp.slice(0, 8).map((row) => h('tr', { key: row.ip },
                          h('td', null, h('span', { className: 'sc-code' }, row.ip)),
                          h('td', null, String(row.count)),
                          h('td', null, row.geo?.country
                            ? `${row.geo.country}${row.geo.city ? ` · ${row.geo.city}` : ''}`
                            : '—'),
                          h('td', null, (row.users || []).slice(0, 4).join('、') || '—'))))))
                ) : null,
                loginInfo.suppressedBruteCount ? h('div', { className: 'sc-tiny' },
                  tf(t, 'node.loginBruteCapped', { n: loginInfo.suppressedBruteCount })) : null,
                h('div', { className: 'sc-tiny' }, t('node.loginGeoNote')))
              : h('p', { className: 'sc-detail-p sc-muted' }, t('node.loginLogsEmpty'))),
          h(Section, { title: t('node.webLogs'), subtitle: t('node.webLogsSub') },
            webInfo
              ? h(React.Fragment, null,
                h('div', { className: 'sc-tiles' },
                  h('div', { className: 'sc-tile' },
                    h('div', { className: 'sc-tile-label' }, t('node.loginWindow')),
                    h('div', { className: 'sc-tile-value' }, tf(t, 'node.loginWindowDays', { n: webInfo.windowDays ?? 7 }))),
                  h('div', { className: 'sc-tile' },
                    h('div', { className: 'sc-tile-label' }, t('node.webFiles')),
                    h('div', { className: 'sc-tile-value' }, String(webInfo.scannedFiles ?? 0))),
                  h('div', { className: 'sc-tile' },
                    h('div', { className: 'sc-tile-label' }, t('node.webMatched')),
                    h('div', { className: 'sc-tile-value' }, String(webInfo.matchedEvents ?? 0))),
                  h('div', { className: 'sc-tile' },
                    h('div', { className: 'sc-tile-label' }, t('node.webAuthFail')),
                    h('div', { className: 'sc-tile-value' }, String(webInfo.authFailureTotal ?? 0)))),
                h('div', { className: 'sc-tiny' },
                  `${t('node.loginSource')}：${(webInfo.sources || []).slice(0, 8).join('、') || '—'}`),
                webInfo.patterns?.length ? h('div', null,
                  h('div', { className: 'sc-field-label', style: { marginBottom: 4 } }, t('node.webPattern')),
                  h('div', { className: 'sc-table-wrap' },
                    h('table', { className: 'sc-table' },
                      h('thead', null, h('tr', null,
                        h('th', null, t('node.webPattern')),
                        h('th', null, t('node.webCount')))),
                      h('tbody', null,
                        webInfo.patterns.map((row) => {
                          const key = `web.pattern.${row.id}`
                          const translated = t(key)
                          return h('tr', { key: row.id },
                            h('td', null, translated === key ? row.id : translated),
                            h('td', null, String(row.count)))
                        }))))) : null,
                webInfo.authFailByIp?.length ? h('div', null,
                  h('div', { className: 'sc-field-label', style: { marginBottom: 4 } }, t('node.webAuthTop')),
                  h('div', { className: 'sc-table-wrap' },
                    h('table', { className: 'sc-table' },
                      h('thead', null, h('tr', null,
                        h('th', null, t('node.loginIp')),
                        h('th', null, t('node.webCount')),
                        h('th', null, t('node.webSuccess')),
                        h('th', null, t('node.loginLocation')))),
                      h('tbody', null,
                        webInfo.authFailByIp.slice(0, 8).map((row) => h('tr', { key: row.ip },
                          h('td', null, h('span', { className: 'sc-code' }, row.ip)),
                          h('td', null, String(row.failCount ?? 0)),
                          h('td', null, String(row.successCount ?? 0)),
                          h('td', null, row.geo?.country
                            ? `${row.geo.country}${row.geo.city ? ` · ${row.geo.city}` : ''}`
                            : '—'))))))
                  ) : null,
                h('div', { className: 'sc-tiny' }, t('node.webGeoNote')))
              : h('p', { className: 'sc-detail-p sc-muted' }, t('node.webLogsEmpty'))),
          h('details', { className: 'sc-details' },
            h('summary', null, t('node.sshd')),
            h('div', { className: 'sc-tiny sc-muted', style: { margin: '6px 0' } }, t('node.sshdSub')),
            facts?.sshd?.effective && Object.keys(facts.sshd.effective).length
              ? h('div', { className: 'sc-table-wrap' },
                h('table', { className: 'sc-table' },
                  h('thead', null, h('tr', null,
                    h('th', null, t('node.sshdKey')),
                    h('th', null, t('node.sshdVal')),
                    h('th', null, ''))),
                  h('tbody', null,
                    Object.entries(facts.sshd.effective).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => {
                      const risk = isRiskySshSetting(k, v)
                      return h('tr', { key: k },
                        h('td', null, h('span', { className: 'sc-code' }, k)),
                        h('td', null, h('span', { className: 'sc-code' }, String(v))),
                        h('td', null, risk ? h(Badge, { tone: risk }, t('node.sshdWarn')) : null))
                    }))))
              : h('p', { className: 'sc-detail-p sc-muted' },
                tf(t, 'node.sshdUnavailable', { reason: facts?.sshd?.error || t('common.unknown') }))),
          h(Section, { title: t('node.accounts') },
            h('div', { className: 'sc-tiles' },
              h('div', { className: 'sc-tile' },
                h('div', { className: 'sc-tile-label' }, t('node.uidZero')),
                h('div', { className: 'sc-tile-value' }, String(facts?.accounts?.uidZeroAccounts ?? '—'))),
              h('div', { className: 'sc-tile' },
                h('div', { className: 'sc-tile-label' }, t('node.privileged')),
                h('div', { className: 'sc-tile-value' }, String(facts?.accounts?.privilegedAccounts ?? '—'))),
              h('div', { className: 'sc-tile' },
                h('div', { className: 'sc-tile-label' }, t('node.sudoMembers')),
                h('div', { className: 'sc-tile-value' }, String(facts?.accounts?.sudoGroupMembers ?? '—'))),
              h('div', { className: 'sc-tile' },
                h('div', { className: 'sc-tile-label' }, t('node.authKeys')),
                h('div', { className: 'sc-tile-value' }, String(facts?.accounts?.authorizedKeys ?? '—'))))),
          h(Section, { title: t('node.firewall') },
            h('div', { className: 'sc-badges' },
              ['ufw', 'firewalld', 'fail2ban'].map((name) => {
                const val = facts?.firewall?.[name] || 'unknown'
                return h(Badge, { key: name, tone: firewallTone(val) }, `${name}: ${firewallText(t, val)}`)
              })))) : null,

        detailTab === 'exposure' ? h('div', { style: { display: 'flex', flexDirection: 'column', gap: 14 } },
          renderPlatformStrip(),
          renderDeployedSection(),
          renderPortsSection(),
          renderAiSuggestionSection()) : null,

        detailTab === 'schedule' ? h('div', { style: { display: 'flex', flexDirection: 'column', gap: 14 } },
          h(Section, { title: t('node.scheduleTitle'), subtitle: t('node.scheduleHint') },
            h('label', { className: 'sc-check' },
              h('input', {
                type: 'checkbox',
                checked: draft.enabled,
                disabled: nodeBusy,
                onChange: (e) => setDraft((d) => ({ ...d, enabled: e.target.checked })),
              }),
              h('span', null, t('node.scheduleEnable'))),
            h('div', { className: 'sc-form-grid' },
              h('label', { className: 'sc-field' },
                h('span', { className: 'sc-field-label' }, t('node.scheduleFrequency')),
                h('select', {
                  className: 'sc-select', value: draft.frequency, disabled: nodeBusy,
                  onChange: (e) => setDraft((d) => ({ ...d, frequency: e.target.value })),
                },
                ['hourly', 'every6h', 'every12h', 'daily', 'weekly'].map((f) =>
                  h('option', { key: f, value: f }, t(`freq.${f}`))))),
              h('label', { className: 'sc-field' },
                h('span', { className: 'sc-field-label' }, t('node.scheduleProfile')),
                h('select', {
                  className: 'sc-select', value: draft.profile, disabled: nodeBusy,
                  onChange: (e) => setDraft((d) => ({ ...d, profile: e.target.value })),
                },
                h('option', { value: 'standard' }, t('profile.standard')),
                h('option', { value: 'full' }, t('profile.full')))),
              (draft.frequency === 'daily' || draft.frequency === 'weekly')
                ? h('label', { className: 'sc-field' },
                  h('span', { className: 'sc-field-label' }, t('node.scheduleTime')),
                  h('input', {
                    className: 'sc-select', type: 'time', value: draft.time, disabled: nodeBusy,
                    onChange: (e) => setDraft((d) => ({ ...d, time: e.target.value })),
                  })) : null,
              draft.frequency === 'weekly'
                ? h('label', { className: 'sc-field' },
                  h('span', { className: 'sc-field-label' }, t('node.scheduleWeekday')),
                  h('select', {
                    className: 'sc-select', value: String(draft.weekday), disabled: nodeBusy,
                    onChange: (e) => setDraft((d) => ({ ...d, weekday: Number(e.target.value) })),
                  },
                  [0, 1, 2, 3, 4, 5, 6].map((d) => h('option', { key: d, value: String(d) }, t(`weekday.${d}`))))) : null),
            h('div', { className: 'sc-node-meta' },
              h('span', null, `${t('node.scheduleNext')}：${schedule.enabled && node.enabled ? fmtTime(schedule.nextRunAt) : t('node.scheduleNotEnabled')}`),
              !node.enabled ? h('span', { style: { color: 'var(--dsw-alias-state-warn-primary)' } }, t('node.schedulePausedHint')) : null),
            h('div', { className: 'sc-actions' },
              h(Button, { variant: 'primary', size: 'sm', disabled: nodeBusy, onClick: () => onSaveSchedule(node, draft) }, t('node.scheduleSave')))),

          h(Section, { title: t('node.depsTitle'), subtitle: t('node.depsText') },
            facts?.tools ? h('div', { className: 'sc-badges' },
              Object.entries(facts.tools).map(([tool, info]) =>
                h(Badge, { key: tool, tone: info?.installed ? 'ok' : 'warn' },
                  `${tool}: ${info?.installed ? (info.version || t('common.installed')) : t('common.missing')}`))) : null,
            node.lastPrepare ? h('div', { className: 'sc-muted' },
              `${tf(t, 'node.depsPrepared', { time: fmtTime(node.lastPrepare.at) })} · ${node.lastPrepare.status === 'ok' ? t('node.depsOk') : `${t('node.depsError')}: ${node.lastPrepare.message || node.lastPrepare.error || ''}`}`) : null,
            h('div', { className: 'sc-actions' },
              h(Button, { size: 'sm', disabled: nodeBusy || !node.enabled, onClick: () => onPrepare(node) }, t('node.depsButton')))),

          h(Section, { title: t('node.modulesTitle'), subtitle: t('node.modulesSub') },
            h('div', { className: 'sc-chips' },
              MODULE_ORDER.filter((id) => moduleInfo?.modules?.[id]?.active && !moduleInfo?.stale).map((id) =>
                h('span', { key: id, className: 'sc-chip' }, t(`modules.${id}`)))),
            moduleInfo?.stale ? h('div', { className: 'sc-tiny' }, t('node.modulesStale')) : null,
            h('div', { className: 'sc-form-grid' },
              MODULE_ORDER.map((id) => h('label', { key: id, className: 'sc-field' },
                h('span', { className: 'sc-field-label' },
                  `${t(`modules.${id}`)}${id === 'facts' || moduleInfo?.stale ? '' : ` · ${moduleInfo?.modules?.[id]?.reason || ''}`}`),
                h('select', {
                  className: 'sc-select', value: id === 'facts' ? 'on' : (draftModules[id] || 'auto'),
                  disabled: nodeBusy || id === 'facts',
                  'aria-label': t(`modules.${id}`),
                  onChange: (e) => setDraftModules((d) => ({ ...d, [id]: e.target.value })),
                },
                id === 'facts' ? h('option', { value: 'on' }, t('node.modulesOn')) : null,
                h('option', { value: 'auto' }, t('node.modulesAuto')),
                h('option', { value: 'on' }, t('node.modulesOn')),
                h('option', { value: 'off' }, t('node.modulesOff')))))),
            moduleInfo?.adaptive ? h('div', null,
              h('div', { className: 'sc-tiny' },
                `${t('node.modulesAdaptive')}：${t('node.modulesEcosystems')} ${(moduleInfo.adaptive.ecosystems || []).join('、') || t('node.modulesNone')}；`
                + `${t('node.modulesLifecycle')} ${(moduleInfo.adaptive.lifecycleProducts || []).join('、') || t('node.modulesNone')}`),
              (moduleInfo.adaptive.signaturePacks || []).length ? h('div', { className: 'sc-tiny' }, t('node.modulesPacksNote')) : null) : null,
            h('div', { className: 'sc-actions' },
              h(Button, { variant: 'primary', size: 'sm', disabled: nodeBusy, onClick: () => onSaveModules(node, draftModules) }, t('node.modulesSave')))),

          renderPolicySwitches(),

          h('details', { className: 'sc-details' },
            h('summary', null, t('node.scopeTitle')),
            h('ul', { className: 'sc-ul' },
              h('li', null, t('node.scopeLine1')),
              h('li', null, t('node.scopeLine2')),
              h('li', null, t('node.scopeLine3')),
              snap?.vulnInfo?.osvSourcePackagesTotal ? h('li', null, snap.vulnInfo.osvUsnSourcePackages !== undefined
                ? tf(t, 'node.vulnScopeUsn', {
                  queried: snap.vulnInfo.osvSourcePackagesQueried ?? 0,
                  total: snap.vulnInfo.osvSourcePackagesTotal ?? 0,
                  usn: snap.vulnInfo.osvUsnSourcePackages ?? 0,
                  fallback: snap.vulnInfo.osvFallbackSourcePackages ?? 0,
                })
                : tf(t, 'node.vulnScope', {
                  queried: snap.vulnInfo.osvSourcePackagesQueried ?? 0,
                  total: snap.vulnInfo.osvSourcePackagesTotal ?? 0,
                  fallback: snap.vulnInfo.osvFallbackSourcePackages ?? 0,
                })) : null,
              snap?.malwareInfo?.yara ? h('li', null, tf(t, 'node.yaraLast', {
                files: snap.malwareInfo.yara.scannedFiles ?? 0,
                matches: snap.malwareInfo.yara.totalMatches ?? 0,
                scope: snap.malwareInfo.yara.scanScope || '',
              })) : null,
              snap?.malwareInfo?.rkhunter ? h('li', null, tf(t, 'node.rkhunterLast', {
                warnings: snap.malwareInfo.rkhunter.warnings ?? 0,
                tests: snap.malwareInfo.rkhunter.tests || '',
              })) : null)),

          h(Section, { title: t('node.dangerTitle'), subtitle: t('node.removeHint') },
            h('div', { className: 'sc-actions' },
              h(Button, { variant: 'danger', size: 'sm', disabled: nodeBusy, onClick: () => onRemove(node) }, t('node.remove'))))) : null))
    }

    function pageNumbers(page, pages) {
      if (pages <= 7) return Array.from({ length: pages }, (_, i) => i + 1)
      const out = [1]
      if (page > 3) out.push('…')
      for (let n = Math.max(2, page - 1); n <= Math.min(pages - 1, page + 1); n += 1) out.push(n)
      if (page < pages - 2) out.push('…')
      out.push(pages)
      return out
    }

    function Pager({ t, page, pages, onPage, pageSize, onPageSize, pageSizes = PAGE_SIZES }) {
      if (pages <= 0) return null
      const nums = pageNumbers(page, pages)
      return h('nav', { className: 'sc-pager', 'aria-label': t('common.pagination') },
        pageSize && onPageSize ? h('label', { className: 'sc-tiny sc-pager-size' },
          h('span', null, t('common.perPage')),
          h('select', {
            className: 'sc-select', value: pageSize, 'aria-label': t('common.perPage'),
            onChange: (e) => onPageSize(Number(e.target.value)),
          }, pageSizes.map((n) => h('option', { key: n, value: n }, String(n))))) : null,
        h('div', { className: 'sc-pager-actions' },
          h(Button, {
            size: 'sm', variant: 'ghost', disabled: page <= 1,
            'aria-label': t('common.prevPage'), title: t('common.prevPage'),
            onClick: () => onPage(page - 1),
          }, '‹'),
          nums.map((n, i) => (n === '…'
            ? h('span', { key: `gap-${i}`, className: 'sc-pager-gap', 'aria-hidden': 'true' }, '…')
            : h('button', {
              key: n, type: 'button',
              className: `sc-page${n === page ? ' active' : ''}`,
              'aria-current': n === page ? 'page' : undefined,
              'aria-label': tf(t, 'common.pageN', { n }),
              disabled: n === page,
              onClick: () => onPage(n),
            }, String(n)))),
          h(Button, {
            size: 'sm', variant: 'ghost', disabled: page >= pages,
            'aria-label': t('common.nextPage'), title: t('common.nextPage'),
            onClick: () => onPage(page + 1),
          }, '›')))
    }

    function FindingsTab({
      t, overview, filters, setFilters, busy, hasActiveJobs, onGeneratePlan, onOpenRemediation,
      onCreateBatch, onSmartBatch, onAcknowledge, onUnacknowledge, onAcknowledgeBatch, onUnacknowledgeBatch, selectionResetToken,
      focusFindingId, onFocusConsumed,
    }) {
      const [expandedId, setExpandedId] = useState(null)
      const [page, setPage] = useState(1)
      const [pageSize, setPageSize] = useState(PAGE_SIZES[0])
      const [archiveOpen, setArchiveOpen] = useState(false)
      const [archiveVisible, setArchiveVisible] = useState(ARCHIVE_PAGE_SIZE)
      const [selectedIds, setSelectedIds] = useState([])
      const listTopRef = useRef(null)

      useEffect(() => {
        setSelectedIds([])
      }, [selectionResetToken])

      useEffect(() => {
        setPage(1)
        setArchiveVisible(ARCHIVE_PAGE_SIZE)
      }, [
        filters.nodeId, filters.severity, filters.category, filters.query,
        filters.actionableOnly, filters.onlyNew, filters.sort, pageSize,
      ])

      const allFindings = useMemo(() => {
        const out = []
        for (const node of overview.nodes || []) {
          for (const f of node.snapshot?.findings || []) {
            out.push({ ...f, nodeId: node.id, nodeAlias: node.alias, nodeEnabled: node.enabled })
          }
        }
        return out
      }, [overview.nodes])

      const groupCounts = useMemo(() => {
        const apt = new Map()
        const config = new Map()
        for (const f of allFindings) {
          if (f.category === 'vulnerability' && isPkgRemediation(f.remediation) && f.remediation.sourcePackage) {
            const key = `${f.nodeId}|${f.engine}|${remediationManagerOf(f.remediation) || 'package'}|${f.remediation.sourcePackage}`
            apt.set(key, (apt.get(key) || 0) + 1)
          }
          if (isSysctlRemediation(f.remediation)) config.set(f.nodeId, (config.get(f.nodeId) || 0) + 1)
        }
        return { apt, config }
      }, [allFindings])

      const acknowledgedTotal = useMemo(() => allFindings.filter((f) => f.acknowledged).length, [allFindings])
      const selectedAll = useMemo(() => selectedIds
        .map((id) => allFindings.find((f) => f.id === id))
        .filter(Boolean), [selectedIds, allFindings])
      const selectedRepair = useMemo(() => selectedAll.filter((f) => {
        if (!f.nodeEnabled || f.acknowledged) return false
        if (!isAutoRemediation(f.remediation)) return false
        const plan = activePlanForFinding(overview.plans, f.id)
        return !plan || plan.status === 'planned'
      }), [selectedAll, overview.plans])
      const selectedAcknowledge = useMemo(() => selectedAll.filter((f) => !f.acknowledged), [selectedAll])
      const selectedUnacknowledge = useMemo(() => selectedAll.filter((f) => f.acknowledged), [selectedAll])
      const repairGroupKey = (f) => (isSysctlRemediation(f.remediation)
        ? `sysctl|${f.nodeId}`
        : `${remediationManagerOf(f.remediation) || 'package'}|${f.nodeId}|${f.engine}|${f.remediation?.sourcePackage || f.id}`)
      const selectedRepairGroups = useMemo(() => {
        const keys = new Set()
        for (const f of selectedRepair) keys.add(repairGroupKey(f))
        return keys.size
      }, [selectedRepair])
      const selectedRepairOverLimit = selectedRepairGroups > MAX_REPAIR_BATCH
      useEffect(() => {
        const visible = new Set(allFindings
          .filter((f) => !f.acknowledged || archiveOpen)
          .map((f) => f.id))
        setSelectedIds((prev) => {
          const next = prev.filter((id) => visible.has(id))
          return next.length === prev.length ? prev : next
        })
      }, [allFindings, archiveOpen])

      const toggleSelect = (finding) => {
        setSelectedIds((prev) => {
          if (prev.includes(finding.id)) return prev.filter((id) => id !== finding.id)
          if (prev.length >= MAX_SELECTION) return prev
          return [...prev, finding.id]
        })
      }
      const moveSelected = (id, delta) => {
        setSelectedIds((prev) => {
          const ordered = selectedRepair.map((finding) => finding.id)
          const index = ordered.indexOf(id)
          const target = index + delta
          if (index < 0 || target < 0 || target >= ordered.length) return prev
          const swapId = ordered[target]
          const next = [...prev]
          const left = next.indexOf(id)
          const right = next.indexOf(swapId)
          ;[next[left], next[right]] = [next[right], next[left]]
          return next
        })
      }
      const filteredPair = useMemo(() => {
        const q = String(filters.query || '').trim().toLowerCase()
        const matches = allFindings.filter((f) => {
          if (filters.nodeId !== 'all' && f.nodeId !== filters.nodeId) return false
          if (filters.severity === 'attention') {
            if (!['critical', 'high', 'medium'].includes(f.severity) && !f.kev) return false
          } else if (filters.severity !== 'all' && filters.severity !== filters.severity) {
            return false
          }
          if (filters.category !== 'all' && f.category !== filters.category) return false
          if (filters.actionableOnly && !(isPkgRemediation(f.remediation) || isSysctlRemediation(f.remediation))) return false
          if (filters.onlyNew && f.isNew !== true) return false
          if (q) {
            const hay = [f.title, f.cve, f.package, f.evidence, f.detail, f.nodeAlias].filter(Boolean).join(' ').toLowerCase()
            if (!hay.includes(q)) return false
          }
          return true
        })
        const sort = filters.sort || 'severity'
        matches.sort((a, b) => {
          if (sort === 'package') {
            const pa = String(a.package || a.component?.name || '')
            const pb = String(b.package || b.component?.name || '')
            const byPackage = pa.localeCompare(pb)
            if (byPackage !== 0) return byPackage
          } else if (sort === 'title') {
            return String(a.title).localeCompare(String(b.title))
          }
          const kevA = a.kev ? 1 : 0
          const kevB = b.kev ? 1 : 0
          if (kevA !== kevB) return kevB - kevA
          const bySeverity = (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9)
          if (bySeverity !== 0) return bySeverity
          const epssA = Number(a.epss?.score || 0)
          const epssB = Number(b.epss?.score || 0)
          if (epssA !== epssB) return epssB - epssA
          return String(a.title).localeCompare(String(b.title))
        })
        return {
          active: matches.filter((f) => !f.acknowledged),
          archived: matches.filter((f) => f.acknowledged),
        }
      }, [allFindings, filters])
      const filtered = filteredPair.active
      const archivedFiltered = filteredPair.archived
      const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize))
      const safePage = Math.min(Math.max(1, page), totalPages)
      const pageStart = (safePage - 1) * pageSize
      const shown = filtered.slice(pageStart, pageStart + pageSize)
      const pageFrom = filtered.length ? pageStart + 1 : 0
      const pageTo = pageStart + shown.length
      const shownArchived = archivedFiltered.slice(0, archiveVisible)
      const goToPage = (next) => {
        setPage(Math.min(Math.max(1, next), totalPages))
        listTopRef.current?.scrollIntoView?.({ block: 'start', behavior: 'smooth' })
      }

      useEffect(() => {
        if (!focusFindingId) return undefined
        const id = focusFindingId
        setExpandedId(id)
        const idx = filtered.findIndex((f) => f.id === id)
        if (idx >= 0) {
          setPage(Math.floor(idx / pageSize) + 1)
        } else {
          const archivedIdx = archivedFiltered.findIndex((f) => f.id === id)
          if (archivedIdx >= 0) {
            setArchiveOpen(true)
            setArchiveVisible((c) => Math.max(c, archivedIdx + 1))
          }
        }
        onFocusConsumed?.()
        const timer = setTimeout(() => {
          document.querySelector(`[data-finding-id="${id}"]`)?.scrollIntoView({ block: 'center' })
        }, 180)
        return () => clearTimeout(timer)
      }, [focusFindingId])
      const selectedSet = useMemo(() => new Set(selectedIds), [selectedIds])
      const allFilteredSelected = filtered.length > 0 && filtered.every((finding) => selectedSet.has(finding.id))
      const toggleSelectMany = (ids) => {
        const idSet = new Set(ids)
        const allSelected = ids.length > 0 && ids.every((id) => selectedSet.has(id))
        setSelectedIds((prev) => {
          if (allSelected) return prev.filter((id) => !idSet.has(id))
          const seen = new Set(prev)
          const next = [...prev]
          for (const id of ids) {
            if (next.length >= MAX_SELECTION) break
            if (seen.has(id)) continue
            seen.add(id)
            next.push(id)
          }
          return next
        })
      }
      const toggleSelectAll = () => toggleSelectMany(filtered.map((finding) => finding.id))
      const toggleSelectPage = () => toggleSelectMany(shown.map((finding) => finding.id))
      const toggleSelectArchive = () => toggleSelectMany(archivedFiltered.map((finding) => finding.id))
      const pageAllSelected = shown.length > 0 && shown.every((finding) => selectedSet.has(finding.id))
      const archiveAllSelected = archivedFiltered.length > 0
        && archivedFiltered.every((finding) => selectedSet.has(finding.id))

      const repairableFiltered = useMemo(() => filtered.filter((f) => {
        if (!f.nodeEnabled || f.acknowledged) return false
        if (!isAutoRemediation(f.remediation)) return false
        const plan = activePlanForFinding(overview.plans, f.id)
        return !plan || plan.status === 'planned'
      }), [filtered, overview.plans])
      const filteredIdSet = useMemo(() => new Set(
        [...filtered, ...(archiveOpen ? archivedFiltered : [])].map((f) => f.id),
      ), [filtered, archivedFiltered, archiveOpen])
      const outOfFilterCount = selectedIds.filter((id) => !filteredIdSet.has(id)).length
      const firstGroups = (list, limit) => {
        const groups = new Set()
        const ids = []
        for (const f of list) {
          const key = repairGroupKey(f)
          if (!groups.has(key)) {
            if (groups.size >= limit) continue
            groups.add(key)
          }
          ids.push(f.id)
        }
        return ids
      }
      const selectTopRepairable = () => {
        setSelectedIds(firstGroups(repairableFiltered, MAX_REPAIR_BATCH))
      }
      const trimToRepairLimit = () => {
        setSelectedIds(firstGroups(selectedRepair, MAX_REPAIR_BATCH))
      }
      const smartAllIds = repairableFiltered.slice(0, MAX_SELECTION).map((f) => f.id)
      const repairableGroupCount = useMemo(() => new Set(repairableFiltered.map(repairGroupKey)).size, [repairableFiltered])

      const renderFinding = (f) => {
        const expanded = expandedId === f.id
        const plan = activePlanForFinding(overview.plans, f.id)
        const fixable = isAutoRemediation(f.remediation)
        let groupSize = 1
        if (isPkgRemediation(f.remediation)) {
          groupSize = groupCounts.apt.get(`${f.nodeId}|${f.engine}|${remediationManagerOf(f.remediation) || 'package'}|${f.remediation.sourcePackage || ''}`) || 1
        } else if (isSysctlRemediation(f.remediation)) {
          groupSize = groupCounts.config.get(f.nodeId) || 1
        }
        const planLabel = isSysctlRemediation(f.remediation)
          ? t('findings.planConfig')
          : groupSize > 1 ? tf(t, 'findings.planGroup', { n: groupSize }) : t('findings.plan')
        const selected = selectedIds.includes(f.id)
        const orderIndex = selectedRepair.findIndex((item) => item.id === f.id)
        const canSelect = selected || selectedIds.length < MAX_SELECTION
        return h('div', { key: f.id, 'data-finding-id': f.id, className: `sc-finding${selected ? ' sc-finding-picked' : ''}` },
          h('div', { className: 'sc-finding-head-row' },
            h('div', { className: 'sc-pick' },
              h('label', {
                className: 'sc-pick-label',
                title: canSelect ? t('findings.batchSelect') : tf(t, 'findings.batchMax', { n: MAX_SELECTION }),
              },
                h('input', {
                  type: 'checkbox', checked: selected, disabled: !canSelect,
                  'aria-label': t('findings.batchSelect'),
                  onChange: () => toggleSelect(f),
                }),
                selected && orderIndex >= 0 ? h('span', { className: 'sc-order-badge' }, String(orderIndex + 1)) : null),
              selected && orderIndex >= 0 && selectedRepair.length > 1 ? h('span', { className: 'sc-pick-move' },
                h('button', {
                  type: 'button', className: 'sc-order-btn', disabled: orderIndex === 0,
                  title: t('findings.batchMoveUp'), 'aria-label': t('findings.batchMoveUp'),
                  onClick: () => moveSelected(f.id, -1),
                }, '↑'),
                h('button', {
                  type: 'button', className: 'sc-order-btn', disabled: orderIndex === selectedRepair.length - 1,
                  title: t('findings.batchMoveDown'), 'aria-label': t('findings.batchMoveDown'),
                  onClick: () => moveSelected(f.id, 1),
                }, '↓')) : null),
            h('button', {
              type: 'button', className: 'sc-finding-head',
              'aria-expanded': expanded,
              onClick: () => setExpandedId(expanded ? null : f.id),
            },
            h('span', { className: 'sc-tiny' }, expanded ? '▾' : '▸'),
            h(Badge, {
              tone: SEV_TONE[f.severity] || 'muted',
              title: f.severityBasis || '',
            }, t(`sev.${f.severity}`)),
            h('span', { className: 'sc-finding-title', title: f.title }, f.title),
            f.acknowledged ? h(Badge, { tone: 'muted' }, t('findings.acknowledged')) : null,
            f.isNew ? h(Badge, { tone: 'brand' }, t('findings.new')) : null,
            f.kev ? h(Badge, { tone: 'danger', title: tf(t, 'findings.kevDetail', { date: f.kev.dateAdded || '—' }) }, t('findings.kev')) : null,
            f.epss && f.epss.score >= 0.1 ? h(Badge, { tone: 'warn', title: t('findings.epssTitle') }, tf(t, 'findings.epss', { p: (f.epss.score * 100).toFixed(0) })) : null,
            f.stale ? h(Badge, { tone: 'warn', title: t('findings.staleHint') }, t('findings.stale')) : null,
            f.disabledModule ? h(Badge, { tone: 'muted' }, t('findings.lastResult')) : null,
            h('span', { className: 'sc-finding-node' }, f.nodeAlias))),
          expanded ? h('div', { className: 'sc-finding-body' },
            h('div', { style: { fontWeight: 600, whiteSpace: 'pre-wrap' } }, f.title),
            h('div', { className: 'sc-badges' },
              h(Badge, { tone: 'muted' }, `${t('findings.engine')}: ${engineLabel(t, f.engine)}`),
              f.acknowledged ? h(Badge, { tone: 'muted' }, t('findings.acknowledged')) : null,
              f.package ? h(Badge, { tone: 'muted' }, `${t('findings.package')}: ${f.package}`) : null,
              f.installedVersion ? h(Badge, { tone: 'muted' }, `${t('findings.installed')}: ${f.installedVersion}`) : null,
              f.fixedVersion ? h(Badge, { tone: 'ok' }, `${t('findings.fixed')}: ${f.fixedVersion}`) : null,
              f.severityEstimated ? h(Badge, { tone: 'warn', title: f.severityBasis || '' }, t('findings.estimated')) : null,
              f.kev ? h(Badge, { tone: 'danger' }, tf(t, 'findings.kevDetail', { date: f.kev.dateAdded || '—' })) : null,
              f.kev?.ransomware ? h(Badge, { tone: 'danger' }, t('findings.kevRansomware')) : null,
              f.epss ? h(Badge, { tone: f.epss.score >= 0.1 ? 'warn' : 'muted', title: t('findings.epssTitle') }, tf(t, 'findings.epss', { p: (f.epss.score * 100).toFixed(1) })) : null),
            f.acknowledged ? h('div', { className: 'sc-tiny' },
              `${t('findings.ackNote')}${f.ackNote ? `：${f.ackNote}` : ''}`) : null,
            f.stale ? h('div', { className: 'sc-tiny', style: { color: 'var(--dsw-alias-state-warn-primary)' } }, t('findings.staleHint')) : null,
            f.detail ? h('p', { className: 'sc-detail-p' }, f.detail) : null,
            f.evidence ? h('div', null,
              h('span', { className: 'sc-field-label' }, `${t('findings.evidence')}：`),
              h('span', { className: 'sc-muted' }, f.evidence)) : null,
            f.severityBasis ? h('div', { className: 'sc-tiny' }, `${t('findings.basis')}：${f.severityBasis}`) : null,
            f.links?.length ? h('div', { className: 'sc-actions' },
              h('span', { className: 'sc-field-label' }, `${t('findings.links')}：`),
              f.links.map((lk, i) => h('a', {
                key: `${lk.url}-${i}`, className: 'sc-link', href: lk.url,
                target: '_blank', rel: 'noreferrer',
              }, lk.label || lk.url))) : null,
            f.remediation?.guidance?.steps?.length ? h('div', null,
              h('div', { className: 'sc-field-label' }, t('findings.upgradeGuide')),
              f.remediation.guidance.summary ? h('p', { className: 'sc-detail-p' }, f.remediation.guidance.summary) : null,
              h('ul', { className: 'sc-ul' },
                f.remediation.guidance.steps.map((step, i) => h('li', { key: `${i}-${step}` }, step)))) : null,
            h('div', { className: 'sc-sep' }),
            h('div', { className: 'sc-actions', style: { justifyContent: 'space-between' } },
              h('span', { className: 'sc-muted' },
                `${t('findings.remediation')}：`,
                fixable
                  ? (f.nodeEnabled
                    ? (isSysctlRemediation(f.remediation) ? 'sysctl' : (groupSize > 1 ? tf(t, 'findings.remediationGroup', { n: groupSize }) : (remediationManagerOf(f.remediation) || 'package')))
                    : t('findings.nodePausedHint'))
                  : (f.remediation?.reason || t('findings.manualFix'))),
              h('div', { className: 'sc-actions' },
                fixable
                  ? (plan
                    ? h(Button, { size: 'sm', onClick: () => onOpenRemediation(plan.id) }, t('findings.openPlan'))
                    : h(Button, {
                      variant: 'primary', size: 'sm',
                      disabled: Boolean(busy) || !f.nodeEnabled || hasActiveJobs,
                      title: hasActiveJobs ? t('remediation.waitJobs') : '',
                      onClick: () => onGeneratePlan(f),
                    }, planLabel))
                  : null,
                f.acknowledged
                  ? h(Button, {
                    size: 'sm', variant: 'ghost', disabled: Boolean(busy) || hasActiveJobs,
                    title: hasActiveJobs ? t('remediation.waitJobs') : '',
                    onClick: () => onUnacknowledge(f),
                  }, t('findings.unacknowledge'))
                  : h(Button, {
                    size: 'sm', variant: 'ghost', disabled: Boolean(busy) || hasActiveJobs,
                    title: hasActiveJobs ? t('remediation.waitJobs') : t('findings.acknowledgeHint'),
                    onClick: () => onAcknowledge(f),
                  }, t('findings.acknowledge'))))) : null)
      }

      return h(Section, { title: t('findings.title'), subtitle: t('findings.subtitle') },
        h('div', { className: 'sc-filters', ref: listTopRef },
          h('select', {
            className: 'sc-select', value: filters.nodeId, 'aria-label': t('filter.node'),
            onChange: (e) => setFilters({ nodeId: e.target.value }),
          },
          h('option', { value: 'all' }, t('findings.nodeAll')),
          (overview.nodes || []).map((n) => h('option', { key: n.id, value: n.id }, n.alias))),
          h('select', {
            className: 'sc-select', value: filters.severity, 'aria-label': t('filter.severity'),
            onChange: (e) => setFilters({ severity: e.target.value }),
          },
          h('option', { value: 'attention' }, t('findings.severityAttention')),
          h('option', { value: 'all' }, t('findings.severityAll')),
          ['critical', 'high', 'medium', 'low', 'unknown', 'info'].map((s) =>
            h('option', { key: s, value: s }, t(`sev.${s}`)))),
          h('select', {
            className: 'sc-select', value: filters.category, 'aria-label': t('filter.category'),
            onChange: (e) => setFilters({ category: e.target.value }),
          },
          h('option', { value: 'all' }, t('findings.categoryAll')),
          ['vulnerability', 'web', 'login', 'baseline', 'hardening', 'configuration', 'malware', 'rootkit'].map((c) =>
            h('option', { key: c, value: c }, t(`findings.cat.${c}`)))),
          h('input', {
            className: 'sc-input', type: 'search', value: filters.query,
            placeholder: t('findings.search'),
            'aria-label': t('filter.search'),
            onChange: (e) => setFilters({ query: e.target.value }),
          }),
          h('label', { className: 'sc-check-inline' },
            h('input', {
              type: 'checkbox', checked: Boolean(filters.actionableOnly),
              onChange: (e) => setFilters({ actionableOnly: e.target.checked }),
            }),
            t('findings.actionableOnly')),
          h('label', { className: 'sc-check-inline' },
            h('input', {
              type: 'checkbox', checked: Boolean(filters.onlyNew),
              onChange: (e) => setFilters({ onlyNew: e.target.checked }),
            }),
            t('findings.onlyNew')),
          h('label', { className: 'sc-check-inline' },
            h('span', { className: 'sc-field-label' }, t('findings.sortLabel')),
            h('select', {
              className: 'sc-select', value: filters.sort || 'severity',
              'aria-label': t('findings.sortLabel'),
              onChange: (e) => setFilters({ sort: e.target.value }),
            },
            h('option', { value: 'severity' }, t('findings.sort.severity')),
            h('option', { value: 'package' }, t('findings.sort.package')),
            h('option', { value: 'title' }, t('findings.sort.title')))),
          h(Button, {
            size: 'sm', variant: 'ghost',
            onClick: () => setFilters({
              nodeId: 'all', severity: 'attention', category: 'all', query: '',
              actionableOnly: false, onlyNew: false, sort: 'severity',
            }),
          }, t('findings.reset')),
          h('span', { className: 'sc-tiny' }, tf(t, 'findings.showingRange', {
            from: pageFrom, to: pageTo, matched: filtered.length, all: allFindings.length,
          })),
          acknowledgedTotal
            ? h('span', { className: 'sc-tiny' }, tf(t, 'findings.ackHidden', { n: acknowledgedTotal })) : null),
        selectedAll.length ? h('div', { className: 'sc-batch-bar' },
          h('div', { className: 'sc-batch-bar-head' },
            h('div', { className: 'sc-badges' },
              h('strong', null, tf(t, 'findings.selectedSummary', { n: selectedAll.length })),
              selectedRepair.length
                ? h(Badge, { tone: 'brand' }, tf(t, 'findings.selectedRepair', { n: selectedRepair.length })) : null,
              selectedAcknowledge.length - selectedRepair.length > 0
                ? h(Badge, { tone: 'muted' }, tf(t, 'findings.selectedAckOnly', { n: selectedAcknowledge.length - selectedRepair.length })) : null,
              selectedUnacknowledge.length
                ? h(Badge, { tone: 'muted' }, tf(t, 'findings.selectedAcknowledged', { n: selectedUnacknowledge.length })) : null),
            h('div', { className: 'sc-actions' },
              h(Button, {
                size: 'sm', variant: 'primary',
                disabled: Boolean(busy) || hasActiveJobs || selectedIds.length === 0,
                title: [hasActiveJobs ? t('remediation.waitJobs') : '', t('findings.smartBatchHint')].filter(Boolean).join(' '),
                onClick: () => onSmartBatch?.(selectedIds),
              }, tf(t, 'findings.smartBatch', { n: selectedIds.length })),
              h(Button, {
                size: 'sm', variant: selectedRepair.length > 0 ? 'secondary' : 'ghost',
                disabled: Boolean(busy) || hasActiveJobs || selectedRepair.length === 0 || selectedRepairOverLimit,
                title: selectedRepairOverLimit
                  ? tf(t, 'findings.repairLimit', { n: MAX_REPAIR_BATCH })
                  : hasActiveJobs ? t('remediation.waitJobs')
                    : selectedRepair.length === 0 ? t('findings.repairNothing') : '',
                onClick: () => onCreateBatch(selectedRepair.map((finding) => finding.id)),
              }, tf(t, 'findings.batchRepair', { n: selectedRepair.length })),
              h(Button, {
                size: 'sm',
                variant: selectedRepair.length === 0 && selectedAcknowledge.length > 0 ? 'primary' : 'ghost',
                disabled: Boolean(busy) || hasActiveJobs || selectedAcknowledge.length === 0,
                title: hasActiveJobs ? t('remediation.waitJobs') : '',
                onClick: () => onAcknowledgeBatch(selectedAcknowledge.map((finding) => finding.id)),
              }, tf(t, 'findings.batchAcknowledge', { n: selectedAcknowledge.length })),
              selectedUnacknowledge.length ? h(Button, {
                size: 'sm', variant: 'ghost', disabled: Boolean(busy) || hasActiveJobs,
                title: hasActiveJobs ? t('remediation.waitJobs') : '',
                onClick: () => onUnacknowledgeBatch(selectedUnacknowledge.map((finding) => finding.id)),
              }, tf(t, 'findings.batchUnacknowledge', { n: selectedUnacknowledge.length })) : null,
              h(Button, {
                size: 'sm', variant: 'ghost',
                onClick: () => setSelectedIds([]),
              }, t('findings.batchClear')))),
          selectedRepairOverLimit
            ? h('div', { className: 'sc-tiny', style: { color: 'var(--dsw-alias-state-warn-primary)' } },
              tf(t, 'findings.repairLimit', { n: MAX_REPAIR_BATCH })) : null,
          selectedRepairOverLimit ? h('div', { className: 'sc-actions' },
            h(Button, { size: 'sm', variant: 'ghost', onClick: trimToRepairLimit },
              tf(t, 'findings.keepRepairTop', { n: MAX_REPAIR_BATCH }))) : null,
          outOfFilterCount ? h('div', { className: 'sc-tiny' },
            `${tf(t, 'findings.outOfFilter', { n: outOfFilterCount })} `,
            h(Button, {
              size: 'sm', variant: 'ghost',
              onClick: () => setSelectedIds((prev) => prev.filter((id) => filteredIdSet.has(id))),
            }, t('findings.removeOutOfFilter'))) : null,
          selectedAcknowledge.length > selectedRepair.length
            ? h('div', { className: 'sc-tiny' },
              tf(t, 'findings.mixedSelectionHint', { n: selectedAcknowledge.length - selectedRepair.length })) : null,
          selectedRepair.length > 1
            ? h('div', { className: 'sc-tiny' }, t('findings.orderHint')) : null,
          selectedIds.length >= MAX_SELECTION
            ? h('div', { className: 'sc-tiny' }, tf(t, 'findings.batchMax', { n: MAX_SELECTION })) : null)
          : null,
        filtered.length > 0 ? h('div', { className: 'sc-list-head' },
          h('label', { className: 'sc-check-inline sc-list-pick' },
            h('input', {
              type: 'checkbox', checked: pageAllSelected,
              disabled: shown.length === 0,
              onChange: toggleSelectPage,
            }),
            h('strong', null, tf(t, 'findings.selectPage', { n: shown.length }))),
          h(Button, {
            size: 'sm', variant: allFilteredSelected ? 'primary' : 'ghost',
            disabled: (!allFilteredSelected && selectedIds.length >= MAX_SELECTION),
            title: !allFilteredSelected && selectedIds.length >= MAX_SELECTION
              ? tf(t, 'findings.batchMax', { n: MAX_SELECTION }) : '',
            onClick: toggleSelectAll,
          }, allFilteredSelected
            ? t('findings.unselectAllResults')
            : tf(t, 'findings.selectAllResults', { n: filtered.length })),
          h(Button, {
            size: 'sm', variant: 'ghost', disabled: repairableFiltered.length === 0,
            onClick: selectTopRepairable,
          }, tf(t, 'findings.selectRepairTop', { n: Math.min(MAX_REPAIR_BATCH, repairableGroupCount) })),
          h(Button, {
            size: 'sm', variant: 'primary',
            disabled: Boolean(busy) || hasActiveJobs || smartAllIds.length === 0,
            title: [hasActiveJobs ? t('remediation.waitJobs') : '', t('findings.smartBatchHint')].filter(Boolean).join(' '),
            onClick: () => onSmartBatch?.(smartAllIds),
          }, tf(t, 'findings.smartAll', { n: smartAllIds.length })),
          selectedIds.length ? h('span', { className: 'sc-tiny sc-list-picked' },
            tf(t, 'findings.selectedSummary', { n: selectedIds.length })) : null) : null,
        shown.length === 0
          ? h('div', { className: 'sc-empty' },
            h('div', { className: 'sc-empty-title' }, t('findings.empty')),
            h('div', null, t('findings.emptyHint')),
            h('div', { className: 'sc-actions', style: { justifyContent: 'center', marginTop: 10 } },
              h(Button, {
                size: 'sm', variant: 'ghost',
                onClick: () => setFilters({
                  nodeId: 'all', severity: 'attention', category: 'all', query: '',
                  actionableOnly: false, onlyNew: false, sort: 'severity',
                }),
              }, t('findings.emptyReset')),
              acknowledgedTotal > 0 ? h(Button, {
                size: 'sm', variant: 'ghost',
                onClick: () => setArchiveOpen(true),
              }, tf(t, 'findings.emptyShowAck', { n: acknowledgedTotal })) : null))
          : h('div', { className: 'sc-finding-list' },
            shown.map(renderFinding)),
        filtered.length > 0
          ? h('div', { className: 'sc-list-foot' },
            h('span', { className: 'sc-tiny' }, tf(t, 'common.pageInfo', { page: safePage, pages: totalPages })),
            h(Pager, { t, page: safePage, pages: totalPages, onPage: goToPage, pageSize, onPageSize: setPageSize }))
          : null,
        acknowledgedTotal > 0
          ? h('details', {
            className: 'sc-archive',
            open: archiveOpen,
            onToggle: (e) => setArchiveOpen(e.currentTarget.open),
          },
            h('summary', null,
              h('strong', null, tf(t, 'findings.archiveTitle', { n: acknowledgedTotal })),
              h('span', { className: 'sc-drawer-hint' }, archiveOpen ? '' : t('findings.archiveHint'))),
            archivedFiltered.length === 0
              ? h('div', { className: 'sc-tiny', style: { padding: '6px 2px' } }, t('findings.archiveNoMatch'))
              : h(React.Fragment, null,
                h('div', { className: 'sc-list-head' },
                  h(Button, {
                    size: 'sm', variant: archiveAllSelected ? 'primary' : 'ghost',
                    disabled: selectedIds.length >= MAX_SELECTION && !archiveAllSelected,
                    title: selectedIds.length >= MAX_SELECTION && !archiveAllSelected
                      ? tf(t, 'findings.batchMax', { n: MAX_SELECTION }) : '',
                    onClick: toggleSelectArchive,
                  }, archiveAllSelected ? t('findings.unselectArchive') : tf(t, 'findings.selectArchive', { n: archivedFiltered.length })),
                  h('span', { className: 'sc-tiny' }, tf(t, 'findings.archiveCount', { total: acknowledgedTotal, matched: archivedFiltered.length }))),
                h('div', { className: 'sc-finding-list' }, shownArchived.map(renderFinding)),
                archivedFiltered.length > shownArchived.length
                  ? h('div', { className: 'sc-actions', style: { justifyContent: 'center' } },
                    h(Button, { size: 'sm', onClick: () => setArchiveVisible((c) => c + ARCHIVE_PAGE_SIZE) },
                      `${t('findings.more')} (${archivedFiltered.length - shownArchived.length})`)) : null))
          : null)
    }

    function JobsTab({ t, overview, onGoOverview, onGoRemediation }) {
      const [nodeFilter, setNodeFilter] = useState('all')
      const [jobPage, setJobPage] = useState(1)
      const [jobPageSize, setJobPageSize] = useState(10)
      const jobs = (overview.jobs || []).filter((j) => nodeFilter === 'all' || j.nodeId === nodeFilter)
      const jobPages = Math.max(1, Math.ceil(jobs.length / jobPageSize))
      const safeJobPage = Math.min(Math.max(1, jobPage), jobPages)
      const pagedJobs = jobs.slice((safeJobPage - 1) * jobPageSize, safeJobPage * jobPageSize)
      useEffect(() => { setJobPage(1) }, [nodeFilter, jobPageSize])
      const activeBatches = (overview.batches || [])
        .filter((b) => ['running', 'planned', 'partial', 'stopped'].includes(b.status)).slice(0, 6)
      const busyAiNode = overview.ai?.busyNodeId
        ? ((overview.nodes || []).find((n) => n.id === overview.ai.busyNodeId)?.alias || overview.ai.busyNodeId)
        : null
      return h(Section, {
        title: t('jobs.title'),
        subtitle: t('jobs.subtitle'),
        actions: h('select', {
          className: 'sc-select', value: nodeFilter, 'aria-label': t('filter.node'),
          onChange: (e) => setNodeFilter(e.target.value),
        },
        h('option', { value: 'all' }, t('jobs.nodeAll')),
        (overview.nodes || []).map((n) => h('option', { key: n.id, value: n.id }, n.alias))),
      },
      busyAiNode ? h('div', { className: 'sc-attention', role: 'status' },
        h(Badge, { tone: 'brand' }, t('jobs.aiSection')),
        h('span', { className: 'sc-tiny' }, busyAiNode)) : null,
      activeBatches.length ? h('div', null,
        h('div', { className: 'sc-field-label' }, t('jobs.batchSection')),
        h('div', { className: 'sc-finding-list' },
          activeBatches.map((batch) => h('div', { key: batch.id, className: 'sc-mini-row' },
            h(Badge, { tone: STATUS_TONE[batch.status] || 'muted' }, t(`batch.status.${batch.status}`)),
            h('span', { className: 'sc-mini-title' }, tf(t, 'batch.count', { n: (batch.items || []).length })),
            h('span', { className: 'sc-finding-node' }, batch.items?.[0]?.nodeAlias || ''),
            h(Button, { size: 'sm', variant: 'ghost', onClick: () => onGoRemediation?.() }, t('tabs.remediation')))))) : null,
      jobs.length === 0
        ? h('div', { className: 'sc-empty' },
          h('div', { className: 'sc-empty-title' }, t('jobs.empty')),
          h('div', null, t('jobs.emptyHint')),
          h('div', { className: 'sc-actions', style: { justifyContent: 'center', marginTop: 10 } },
            h(Button, { size: 'sm', variant: 'ghost', onClick: () => onGoOverview?.() }, t('jobs.goOverview'))))
        : h('div', null,
          h('div', { className: 'sc-tiny sc-muted', style: { marginBottom: 8 } }, tf(t, 'jobs.totalShown', { shown: pagedJobs.length, total: jobs.length })),
          h('div', { className: 'sc-finding-list' },
          pagedJobs.map((job) => h('div', { key: job.id, className: 'sc-node' },
            h('div', { className: 'sc-node-head' },
              h('div', { className: 'sc-badges' },
                h(Badge, { tone: STATUS_TONE[job.status] || 'muted' }, t(`jobs.status.${job.status}`)),
                h('strong', null, job.nodeAlias),
                h(Badge, { tone: 'muted' }, t(`profile.${job.profile || 'standard'}`)),
                h(Badge, { tone: 'muted' }, t(`jobs.trigger.${job.trigger || 'manual'}`))),
              h('span', { className: 'sc-tiny' },
                `${t('jobs.duration')} ${fmtDuration(job.startedAt || job.createdAt, job.finishedAt)}`)),
            h('div', { className: 'sc-node-meta' },
              h('span', null, `${t('jobs.started')}：${fmtTime(job.startedAt || job.createdAt)}`),
              job.finishedAt ? h('span', null, `${t('jobs.finished')}：${fmtTime(job.finishedAt)}`) : null),
            job.summary ? h('div', { className: 'sc-tiny' }, tf(t, 'jobs.summaryLine', {
              critical: job.summary.critical || 0,
              high: job.summary.high || 0,
              medium: job.summary.medium || 0,
              actionable: job.summary.actionable || 0,
            })) : null,
            h(StepStrip, { t, steps: job.steps }),
            job.error ? h('div', { className: 'sc-banner err' }, `${t('jobs.error')}：${job.error}`) : null))),
          jobs.length > 10 ? h(Pager, {
            t, page: safeJobPage, pages: jobPages, pageSize: jobPageSize, pageSizes: JOB_PAGE_SIZES,
            onPage: setJobPage, onPageSize: (n) => { setJobPageSize(n); setJobPage(1) },
          }) : null))
    }

    function RemediationTab({
      t, overview, busy, hasActiveJobs, openPlanId, setOpenPlanId, focusPlanId, setFocusPlanId, focusBatchId, setFocusBatchId,
      onApprove, onRecheck, onRollback, onGoFindings, onApproveBatch, onResumeBatch, onReplan,
    }) {
      const plans = overview.plans || []
      const batches = overview.batches || []
      const byCreatedDesc = (a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || ''))
      const isResumable = (batch) => ['stopped', 'partial'].includes(batch.status)
        && (batch.items || []).some((item) => item.status === 'pending')
      const runningBatch = batches.some((item) => item.status === 'running')
      const activePlanStatuses = ['applying', 'applied', 'verification_failed', 'still_present']
      const todoPlans = plans.filter((p) => p.status === 'planned').sort(byCreatedDesc)
      const activePlans = plans.filter((p) => activePlanStatuses.includes(p.status)).sort(byCreatedDesc)
      const historyPlans = plans.filter((p) => p.status !== 'planned' && !activePlanStatuses.includes(p.status)).sort(byCreatedDesc)
      const todoBatches = batches.filter((b) => b.status === 'planned' || isResumable(b)).sort(byCreatedDesc)
      const activeBatches = batches.filter((b) => b.status === 'running').sort(byCreatedDesc)
      const historyBatches = batches
        .filter((b) => b.status !== 'planned' && b.status !== 'running' && !isResumable(b))
        .sort(byCreatedDesc)
      const workCount = todoPlans.length + todoBatches.length + activePlans.length + activeBatches.length
      const historyCount = historyPlans.length + historyBatches.length
      const [tab, setTab] = useState(workCount > 0 ? 'work' : 'history')
      const [historyKind, setHistoryKind] = useState('all')
      const [historyPage, setHistoryPage] = useState(1)
      const [batchHistoryPage, setBatchHistoryPage] = useState(1)
      const initializedRef = useRef(false)
      useEffect(() => {
        if (!initializedRef.current) {
          initializedRef.current = true
          if (openPlanId && plans.some((p) => p.id === openPlanId)) return
          const first = plans.find((p) => p.status === 'planned')
          if (first) setOpenPlanId(first.id)
          return
        }
        if (openPlanId && !plans.some((p) => p.id === openPlanId)) {
          const first = plans.find((p) => p.status === 'planned') || null
          setOpenPlanId(first ? first.id : null)
        }
      }, [plans, openPlanId, setOpenPlanId])
      const historyTotalPages = Math.max(1, Math.ceil(historyPlans.length / HISTORY_PLANS_PER_PAGE))
      const historySafePage = Math.min(Math.max(1, historyPage), historyTotalPages)
      const historyStart = (historySafePage - 1) * HISTORY_PLANS_PER_PAGE
      const shownHistoryPlans = historyPlans.slice(historyStart, historyStart + HISTORY_PLANS_PER_PAGE)
      const batchHistoryTotalPages = Math.max(1, Math.ceil(historyBatches.length / BATCHES_PER_PAGE))
      const batchHistorySafePage = Math.min(Math.max(1, batchHistoryPage), batchHistoryTotalPages)
      const batchHistoryStart = (batchHistorySafePage - 1) * BATCHES_PER_PAGE
      const shownHistoryBatches = historyBatches.slice(batchHistoryStart, batchHistoryStart + BATCHES_PER_PAGE)
      const focusPlan = focusPlanId ? plans.find((p) => p.id === focusPlanId) || null : null
      const focusBatch = !focusPlan && focusBatchId ? batches.find((b) => b.id === focusBatchId) || null : null

      const renderActiveBatch = (batch) => h('div', { key: batch.id, className: 'sc-plan' },
        h('div', { className: 'sc-plan-head', style: { cursor: 'default' } },
          h('div', { className: 'sc-badges' },
            h(Badge, { tone: STATUS_TONE[batch.status] || 'muted' }, t(`batch.status.${batch.status}`)),
            batch.source === 'smart' ? h(Badge, { tone: batch.ai?.used ? 'brand' : 'muted' }, t('batch.smartBadge')) : null,
            h('strong', null, tf(t, 'batch.count', { n: (batch.items || []).length })),
            h('span', { className: 'sc-finding-node' }, batch.items?.[0]?.nodeAlias || '')),
          h('span', { className: 'sc-tiny' }, fmtTime(batch.createdAt))),
        h('div', { className: 'sc-plan-body' },
          h('div', { className: 'sc-node-meta' },
            h('span', null, `${t('batch.created')}：${fmtTime(batch.createdAt)}`),
            batch.approvedAt ? h('span', null, `${t('batch.approved')}：${fmtTime(batch.approvedAt)}`) : null,
            batch.startedAt ? h('span', null, `${t('batch.started')}：${fmtTime(batch.startedAt)}`) : null,
            batch.finishedAt ? h('span', null, `${t('batch.finished')}：${fmtTime(batch.finishedAt)}`) : null),
          batch.error ? h('div', { className: 'sc-banner err' }, batch.error) : null,
          batch.ai?.used && batch.ai.summary ? h('div', { className: 'sc-ai-line' },
            h('div', { className: 'sc-ai-line-text' },
              h('div', { className: 'sc-field-label' }, t('batch.aiAdvice')),
              h('div', null, batch.ai.summary),
              batch.ai.notes?.length ? h('ul', { className: 'sc-ul', style: { marginTop: 4 } },
                batch.ai.notes.map((note, i) => h('li', { key: `${i}-${note}` }, note))) : null)) : null,
          batch.source === 'smart' && batch.ai && !batch.ai.used
            ? h('div', { className: 'sc-tiny' }, tf(t, 'batch.aiFallback', { reason: batch.ai.reason || '—' })) : null,
          h('div', { className: 'sc-field-label' }, t('batch.order')),
          h(BatchDetails, { t, batch, plans }),
          batch.status === 'planned' ? h('div', { className: 'sc-actions' },
            h(Button, {
              variant: 'primary', size: 'sm',
              disabled: Boolean(busy) || hasActiveJobs || runningBatch,
              title: hasActiveJobs ? t('remediation.waitJobs') : '',
              onClick: () => onApproveBatch(batch),
            }, t('batch.approve'))) : null,
          ['stopped', 'partial'].includes(batch.status) && (batch.items || []).some((item) => item.status === 'pending')
            ? h(React.Fragment, null,
              h('div', { className: 'sc-tiny' }, t('batch.failedResumeNote')),
              h('div', { className: 'sc-actions' },
                h(Button, {
                  size: 'sm',
                  disabled: Boolean(busy) || hasActiveJobs || runningBatch,
                  title: hasActiveJobs ? t('remediation.waitJobs') : '',
                  onClick: () => onResumeBatch(batch),
                }, t('batch.resume')))) : null))

      const renderPlanCard = (plan) => {
        const open = openPlanId === plan.id
        const expired = plan.status === 'planned' && plan.expiresAt
          && new Date(plan.expiresAt).getTime() < Date.now()
        let restartText = null
        if (plan.restart) {
          const r = plan.restart
          if (r.rebootRequired) {
            restartText = `${t('remediation.rebootRequired')}${r.rebootPackages?.length ? `（${r.rebootPackages.slice(0, 6).join('、')}）` : ''}`
          } else if (r.services?.length) {
            restartText = `${t('remediation.servicesToRestart')}：${r.services.slice(0, 8).join('、')}${r.services.length > 8 ? ' …' : ''}`
          } else {
            restartText = r.needrestartAvailable ? t('remediation.noRestartNeeded') : t('remediation.needrestartUnavailable')
          }
        }
        return h('div', { key: plan.id, className: 'sc-plan' },
          h('button', {
            type: 'button', className: 'sc-plan-head',
            'aria-expanded': open,
            onClick: () => setOpenPlanId(open ? null : plan.id),
          },
          h('div', { className: 'sc-badges' },
            h('span', { className: 'sc-tiny' }, open ? '▾' : '▸'),
            h(Badge, { tone: STATUS_TONE[plan.status] || 'muted' }, t(`remediation.status.${plan.status}`)),
            h('strong', null, plan.title || plan.findingTitle || plan.id),
            h('span', { className: 'sc-finding-node' }, plan.nodeAlias)),
          h('span', { className: 'sc-tiny' }, fmtTime(plan.createdAt))),
          open ? h('div', { className: 'sc-plan-body' },
            h('div', { className: 'sc-node-meta' },
              h('span', null, `${t('remediation.created')}：${fmtTime(plan.createdAt)}`),
              plan.approvedAt ? h('span', null, `${t('remediation.approved')}：${fmtTime(plan.approvedAt)}`) : null,
              plan.finishedAt ? h('span', null, `${t('remediation.finished')}：${fmtTime(plan.finishedAt)}`) : null),
            plan.unsupportedReason ? h('div', { className: 'sc-banner' },
              `${t('remediation.reason')}：${plan.unsupportedReason}`) : null,
            plan.status === 'unsupported' ? h('div', { className: 'sc-tiny' }, t('remediation.unsupportedHint')) : null,
            plan.dependencyChanges?.length ? h('div', { className: 'sc-tiny' },
              `${t('remediation.dependencies')}（${plan.dependencyChanges.length}）：`,
              plan.dependencyChanges.map((c) => `${c.name} ${c.from || '—'} → ${c.to || '—'}`).join('；')) : null,
            plan.newPackages?.length ? h('div', { className: 'sc-tiny' },
              `${t('remediation.newPackages')}（${plan.newPackages.length}）：`,
              plan.newPackages.map((item) => `${item.name} ${item.to || '—'}`).join('；')) : null,
            plan.error ? h('div', { className: 'sc-banner err' }, plan.error) : null,
            plan.status === 'applied' ? h('div', { className: 'sc-banner' },
              plan.kind === 'sysctl' ? t('remediation.waitingRescanSysctl') : t('remediation.waitingRescan')) : null,
            plan.verificationNote ? h('div', {
              className: `sc-banner${plan.status === 'verified' ? ' ok' : ['still_present', 'verification_failed'].includes(plan.status) ? ' err' : ''}`,
            }, `${t('remediation.verification')}：${plan.verificationNote}`) : null,
            plan.impact?.restartHint && ['applied', 'verified', 'still_present'].includes(plan.status)
              ? h('div', { className: 'sc-banner' }, t('remediation.restartNote')) : null,
            restartText ? h('div', {
              className: `sc-banner${plan.restart?.rebootRequired ? ' err' : ''}`,
            }, `${t('remediation.restartCheck')}：${restartText}`) : null,
            h(PlanDetails, { t, plan }),
            plan.backupPath ? h('div', { className: 'sc-tiny' },
              `${t('remediation.backup')}：`, h('span', { className: 'sc-code' }, plan.backupPath)) : null,
            plan.outputTail ? h('div', null,
              h('div', { className: 'sc-field-label', style: { marginBottom: 4 } }, t('remediation.output')),
              h('pre', { className: 'sc-pre' }, stripAnsi(plan.outputTail))) : null,
            plan.status === 'planned' ? h('div', { className: 'sc-actions' },
              h(Button, {
                variant: 'primary', size: 'sm',
                disabled: Boolean(busy) || hasActiveJobs || Boolean(expired),
                title: expired ? t('remediation.expiredLocal') : hasActiveJobs ? t('remediation.waitJobs') : '',
                onClick: () => onApprove(plan),
              }, t('remediation.approve')),
              expired ? h('span', { className: 'sc-tiny', style: { color: 'var(--dsw-alias-state-warn-primary)' } },
                t('remediation.expiredLocal')) : null) : null,
            ['unsupported', 'stale', 'expired'].includes(plan.status) || expired ? h('div', { className: 'sc-actions' },
              h(Button, {
                size: 'sm', variant: plan.status === 'unsupported' ? 'primary' : undefined,
                disabled: Boolean(busy) || hasActiveJobs,
                title: hasActiveJobs ? t('remediation.waitJobs') : '',
                onClick: () => onReplan?.(plan),
              }, t('remediation.replan'))) : null,
            plan.status === 'verification_failed' ? h('div', { className: 'sc-actions' },
              h(Button, {
                size: 'sm', disabled: Boolean(busy) || hasActiveJobs,
                title: hasActiveJobs ? t('remediation.waitJobs') : '',
                onClick: () => onRecheck(plan),
              }, t('remediation.recheck'))) : null,
            plan.kind === 'sysctl' && ['verified', 'still_present'].includes(plan.status)
              ? h('div', { className: 'sc-actions' },
                h(Button, {
                  variant: 'danger', size: 'sm', disabled: Boolean(busy) || hasActiveJobs,
                  title: hasActiveJobs ? t('remediation.waitJobs') : '',
                  onClick: () => onRollback(plan),
                }, t('remediation.rollbackNow'))) : null) : null)
      }


      const focusPlanExpired = Boolean(focusPlan && focusPlan.status === 'planned' && focusPlan.expiresAt
        && new Date(focusPlan.expiresAt).getTime() < Date.now())

      const renderSpotlight = () => {
        if (focusPlan) {
          const status = focusPlan.status
          const hintKey = status === 'planned' ? 'remediation.spotlightPlannedHint'
            : ['applying', 'applied'].includes(status) ? 'remediation.spotlightAppliedHint'
              : ['verification_failed', 'still_present'].includes(status) ? 'remediation.spotlightRecheckHint'
                : ['verified', 'rolled_back'].includes(status) ? 'remediation.spotlightDoneHint'
                  : 'remediation.spotlightBlockedHint'
          const tone = ['failed', 'stale', 'expired', 'unsupported'].includes(status) ? ' danger'
            : ['verified', 'rolled_back'].includes(status) ? ' ok'
              : ['applied', 'applying', 'verification_failed', 'still_present'].includes(status) ? ' progress' : ''
          return h('div', { className: `sc-spotlight${tone}`, role: 'status' },
            h('div', { className: 'sc-spotlight-main' },
              h('div', { className: 'sc-badges' },
                h(Badge, { tone: 'brand' }, t('remediation.spotlightPlan')),
                h(Badge, { tone: STATUS_TONE[status] || 'muted' }, t(`remediation.status.${status}`)),
                focusPlan.nodeAlias ? h('span', { className: 'sc-finding-node' }, focusPlan.nodeAlias) : null),
              h('div', { className: 'sc-spotlight-title' }, focusPlan.title || focusPlan.id),
              h('div', { className: 'sc-tiny' }, t(hintKey))),
            h('div', { className: 'sc-actions' },
              status === 'planned' ? h(Button, {
                variant: 'primary', size: 'sm',
                disabled: Boolean(busy) || hasActiveJobs || focusPlanExpired,
                title: focusPlanExpired ? t('remediation.expiredLocal') : hasActiveJobs ? t('remediation.waitJobs') : '',
                onClick: () => onApprove(focusPlan),
              }, t('remediation.approve')) : null,
              status === 'verification_failed' ? h(Button, {
                size: 'sm', disabled: Boolean(busy) || hasActiveJobs,
                title: hasActiveJobs ? t('remediation.waitJobs') : '',
                onClick: () => onRecheck(focusPlan),
              }, t('remediation.recheck')) : null,
              ['unsupported', 'stale', 'expired'].includes(status) ? h(Button, {
                size: 'sm', variant: status === 'unsupported' ? 'primary' : undefined,
                disabled: Boolean(busy) || hasActiveJobs,
                title: hasActiveJobs ? t('remediation.waitJobs') : '',
                onClick: () => onReplan?.(focusPlan),
              }, t('remediation.replan')) : null,
              ['verified', 'rolled_back', 'failed', 'unsupported', 'stale', 'expired'].includes(status) && historyCount > 0
                ? h(Button, { size: 'sm', variant: 'ghost', onClick: () => setTab('history') }, t('remediation.viewHistory')) : null,
              h('button', {
                type: 'button', className: 'sc-icon-btn', 'aria-label': t('common.dismiss'), title: t('common.dismiss'),
                onClick: () => setFocusPlanId(null),
              }, '×')))
        }
        if (!focusBatch) return null
        const status = focusBatch.status
        const resumable = isResumable(focusBatch)
        const hintKey = status === 'planned' ? 'remediation.spotlightBatchPlannedHint'
          : status === 'running' ? 'remediation.spotlightBatchRunningHint'
            : resumable ? 'remediation.spotlightBatchResumeHint'
              : 'remediation.spotlightBatchDoneHint'
        const tone = status === 'planned' ? '' : (resumable || status === 'running') ? ' progress' : ' ok'
        return h('div', { className: `sc-spotlight${tone}`, role: 'status' },
          h('div', { className: 'sc-spotlight-main' },
            h('div', { className: 'sc-badges' },
              h(Badge, { tone: 'brand' }, t('remediation.spotlightBatch')),
              h(Badge, { tone: STATUS_TONE[status] || 'muted' }, t(`batch.status.${status}`)),
              focusBatch.source === 'smart' ? h(Badge, { tone: focusBatch.ai?.used ? 'brand' : 'muted' }, t('batch.smartBadge')) : null,
              h('strong', null, tf(t, 'batch.count', { n: (focusBatch.items || []).length }))),
            focusBatch.ai?.used && focusBatch.ai.summary
              ? h('div', { className: 'sc-spotlight-title' }, `${t('batch.aiAdvice')}：${focusBatch.ai.summary}`) : null,
            h('div', { className: 'sc-tiny' }, t(hintKey))),
          h('div', { className: 'sc-actions' },
            status === 'planned' ? h(Button, {
              variant: 'primary', size: 'sm',
              disabled: Boolean(busy) || hasActiveJobs || runningBatch,
              title: hasActiveJobs ? t('remediation.waitJobs') : '',
              onClick: () => onApproveBatch(focusBatch),
            }, t('batch.approve')) : null,
            resumable ? h(Button, {
              size: 'sm', disabled: Boolean(busy) || hasActiveJobs || runningBatch,
              title: hasActiveJobs ? t('remediation.waitJobs') : '',
              onClick: () => onResumeBatch(focusBatch),
            }, t('batch.resume')) : null,
            !['planned', 'running'].includes(status) && !resumable && historyCount > 0
              ? h(Button, { size: 'sm', variant: 'ghost', onClick: () => setTab('history') }, t('remediation.viewHistory')) : null,
            h('button', {
              type: 'button', className: 'sc-icon-btn', 'aria-label': t('common.dismiss'), title: t('common.dismiss'),
              onClick: () => setFocusBatchId(null),
            }, '×')))
      }

      const renderWorkPanel = () => {
        if (workCount === 0) {
          return h('div', { className: 'sc-empty' },
            h('div', { className: 'sc-empty-title' }, t('remediation.workEmpty')),
            h('div', { style: { marginBottom: 10 } },
              historyCount > 0 ? t('remediation.workEmptyHistoryHint') : t('remediation.todoEmptyHint')),
            historyCount > 0
              ? h(Button, { size: 'sm', onClick: () => setTab('history') }, t('remediation.viewHistory'))
              : h(Button, { size: 'sm', onClick: onGoFindings }, t('remediation.openFindings')))
        }
        const groups = [
          { key: 'todoBatches', items: todoBatches, render: renderActiveBatch, label: 'remediation.groupTodoBatches' },
          { key: 'todoPlans', items: todoPlans, render: renderPlanCard, label: 'remediation.groupTodoPlans' },
          { key: 'activeBatches', items: activeBatches, render: renderActiveBatch, label: 'remediation.groupActiveBatches' },
          { key: 'activePlans', items: activePlans, render: renderPlanCard, label: 'remediation.groupActivePlans' },
        ].filter((group) => group.items.length > 0)
        return h(React.Fragment, null,
          groups.map((group, index) => h('div', { key: group.key, style: { marginTop: index === 0 ? 0 : 12 } },
            h('div', { className: 'sc-field-label' }, tf(t, group.label, { n: group.items.length })),
            h('div', { className: 'sc-finding-list' }, group.items.map(group.render)))))
      }

      const renderHistoryPanel = () => {
        if (historyCount === 0) {
          return h('div', { className: 'sc-empty' },
            h('div', { className: 'sc-empty-title' }, t('remediation.historyEmpty')))
        }
        const chips = [
          ['all', tf(t, 'remediation.historyFilterAll', { n: historyCount })],
          ['plan', tf(t, 'remediation.historyFilterPlan', { n: historyPlans.length })],
          ['batch', tf(t, 'remediation.historyFilterBatch', { n: historyBatches.length })],
        ]
        const showPlans = historyKind !== 'batch' && historyPlans.length > 0
        const showBatches = historyKind !== 'plan' && historyBatches.length > 0
        return h(React.Fragment, null,
          h('div', { className: 'sc-type-chips', role: 'group', 'aria-label': t('remediation.historyFilterLabel') },
            chips.map(([id, label]) => h('button', {
              key: id, type: 'button', className: `sc-chip-btn${historyKind === id ? ' active' : ''}`,
              'aria-pressed': historyKind === id,
              onClick: () => { setHistoryKind(id); setHistoryPage(1); setBatchHistoryPage(1) },
            }, label))),
          showPlans ? h('div', { style: { marginTop: 10 } },
            h('div', { className: 'sc-field-label' }, tf(t, 'remediation.groupHistoryPlans', { n: historyPlans.length })),
            h('div', { className: 'sc-finding-list' }, shownHistoryPlans.map(renderPlanCard)),
            historyTotalPages > 1 ? h('div', { className: 'sc-list-foot' },
              h('span', { className: 'sc-tiny' }, tf(t, 'common.pageInfo', { page: historySafePage, pages: historyTotalPages })),
              h(Pager, { t, page: historySafePage, pages: historyTotalPages, onPage: setHistoryPage })) : null) : null,
          showBatches ? h('div', { style: { marginTop: showPlans ? 12 : 10 } },
            h('div', { className: 'sc-field-label' }, tf(t, 'remediation.groupHistoryBatches', { n: historyBatches.length })),
            h('div', { className: 'sc-finding-list' }, shownHistoryBatches.map(renderActiveBatch)),
            batchHistoryTotalPages > 1 ? h('div', { className: 'sc-list-foot' },
              h('span', { className: 'sc-tiny' }, tf(t, 'common.pageInfo', { page: batchHistorySafePage, pages: batchHistoryTotalPages })),
              h(Pager, { t, page: batchHistorySafePage, pages: batchHistoryTotalPages, onPage: setBatchHistoryPage })) : null) : null,
          !showPlans && !showBatches
            ? h('div', { className: 'sc-tiny', style: { padding: '8px 2px' } }, t('remediation.historyEmptyKind')) : null)
      }

      const tabs = [
        ['work', tf(t, 'remediation.tabWork', { n: workCount })],
        ['history', tf(t, 'remediation.tabHistory', { n: historyCount })],
      ]

      return h(Section, { title: t('remediation.title'), subtitle: t('remediation.subtitle') },
        renderSpotlight(),
        plans.length === 0 && batches.length === 0
          ? h('div', { className: 'sc-empty' },
            h('div', { className: 'sc-empty-title' }, t('remediation.empty')),
            h('div', { style: { marginBottom: 10 } }, t('remediation.emptyHint')),
            h(Button, { size: 'sm', onClick: onGoFindings }, t('remediation.openFindings')))
          : h(React.Fragment, null,
            h('div', {
              className: 'sc-subtabs', role: 'tablist', 'aria-label': t('remediation.tabsLabel'),
              onKeyDown: (e) => {
                if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return
                e.preventDefault()
                const ids = tabs.map(([id]) => id)
                const idx = ids.indexOf(tab)
                const next = ids[(idx + (e.key === 'ArrowRight' ? 1 : ids.length - 1)) % ids.length]
                setTab(next)
                document.getElementById(`sc-rem-tab-${next}`)?.focus()
              },
            },
            tabs.map(([id, label]) => h('button', {
              key: id, type: 'button', role: 'tab',
              id: `sc-rem-tab-${id}`, 'aria-selected': tab === id, 'aria-controls': `sc-rem-panel-${id}`,
              className: `sc-subtab${tab === id ? ' active' : ''}`,
              onClick: () => setTab(id),
            }, label))),
            h('div', { role: 'tabpanel', id: `sc-rem-panel-${tab}`, 'aria-labelledby': `sc-rem-tab-${tab}` },
              tab === 'work' ? renderWorkPanel() : renderHistoryPanel())))
    }

    function SmartAuditPage({ t }) {
      const [overview, setOverview] = useState(null)
      const [loading, setLoading] = useState(true)
      const [error, setError] = useState('')
      const [notice, setNotice] = useState('')
      const [busy, setBusy] = useState('')
      const [tab, setTab] = useState('overview')
      const [selectedNodeId, setSelectedNodeId] = useState(null)
      const [openPlanId, setOpenPlanId] = useState(null)
      const [selectionResetToken, setSelectionResetToken] = useState(0)
      const [filters, setFiltersState] = useState({
        nodeId: 'all', severity: 'attention', category: 'all', query: '',
        actionableOnly: false, onlyNew: false, sort: 'severity',
      })
      const [modal, setModal] = useState(null)
      const [pollError, setPollError] = useState(false)
      const [focusFindingId, setFocusFindingId] = useState(null)
      const [aiPanelOpen, setAiPanelOpen] = useState(false)
      const [focusPlanId, setFocusPlanId] = useState(null)
      const [focusBatchId, setFocusBatchId] = useState(null)
      const [defaultEnrollInput, setDefaultEnrollInput] = useState('')
      const [nodePage, setNodePage] = useState(1)
      const [nodePageSize, setNodePageSize] = useState(NODE_PAGE_SIZES[0])
      const seqRef = useRef(0)
      const busyRef = useRef('')
      useEffect(() => {
        setDefaultEnrollInput((overview?.settings?.defaultEnrollAliases || []).join(', '))
      }, [overview?.settings?.defaultEnrollAliases?.join('|')])

      const setFilters = useCallback((patch) => setFiltersState((prev) => ({ ...prev, ...patch })), [])

      const loadOverview = useCallback(async () => {
        const seq = ++seqRef.current
        setLoading(true)
        setError('')
        try {
          const res = await rpc('bootstrap')
          if (seq === seqRef.current) setOverview(res.overview)
        } catch (err) {
          if (seq === seqRef.current) setError(err?.message || String(err))
        } finally {
          if (seq === seqRef.current) setLoading(false)
        }
      }, [])

      useEffect(() => { void loadOverview() }, [loadOverview])

      const hasActiveJobs = Boolean(overview && ((overview.totals?.runningJobs || 0) > 0
        || (overview.totals?.queuedJobs || 0) > 0
        || (overview.totals?.runningBatches || 0) > 0
        || (overview.batches || []).some((batch) => batch.status === 'running')))
      useEffect(() => {
        if (!hasActiveJobs || busy) return
        let live = true
        let timer = null
        const poll = async () => {
          if (!live) return
          if (busyRef.current) {
            timer = setTimeout(poll, 1000)
            return
          }
          const seq = ++seqRef.current
          try {
            const res = await rpc('bootstrap')
            if (live && seq === seqRef.current) {
              setOverview(res.overview)
              setPollError(false)
            }
          } catch {
            if (live) setPollError(true)
          } finally {
            if (live) timer = setTimeout(poll, 2000)
          }
        }
        timer = setTimeout(poll, 500)
        return () => { live = false; if (timer) clearTimeout(timer) }
      }, [hasActiveJobs, busy])

      const act = useCallback(async (action, payload, busyKey, onSuccess) => {
        const seq = ++seqRef.current
        busyRef.current = busyKey
        setBusy(busyKey)
        setError('')
        try {
          const res = await rpc(action, payload)
          if (seq === seqRef.current) {
            if (res?.overview) setOverview(res.overview)
            if (res?.notice) setNotice(res.notice)
            setPollError(false)
            if (onSuccess) onSuccess(res)
          }
          return true
        } catch (err) {
          setError(err?.message || String(err))
          try {
            const latest = await rpc('bootstrap')
            if (seq === seqRef.current && latest?.overview) setOverview(latest.overview)
          } catch { /* keep the original error */ }
          return false
        } finally {
          busyRef.current = ''
          setBusy('')
        }
      }, [])

      const activeJobForNode = useCallback((nodeId) => (overview?.jobs || []).find(
        (j) => j.nodeId === nodeId && (j.status === 'running' || j.status === 'queued'),
      ) || null, [overview])

      const allNodes = overview?.nodes || []
      const nodePages = Math.max(1, Math.ceil(allNodes.length / nodePageSize))
      const safeNodePage = Math.min(Math.max(1, nodePage), nodePages)
      const pagedNodes = allNodes.slice((safeNodePage - 1) * nodePageSize, safeNodePage * nodePageSize)

      const requestRemove = (node) => {
        setError('')
        setModal({
          id: `remove-${node.id}`,
          title: t('modal.removeTitle'),
          confirmLabel: t('modal.removeButton'),
          danger: true,
          content: h('p', { className: 'sc-detail-p' }, tf(t, 'modal.removeBody', { alias: node.alias })),
          onConfirm: async () => {
            const ok = await act('nodes.remove', { id: node.id }, `remove-${node.id}`, () => {
              if (selectedNodeId === node.id) setSelectedNodeId(null)
            })
            if (ok) setModal(null)
          },
        })
      }

      const requestPrepare = (node) => {
        setError('')
        setModal({
          id: `prepare-${node.id}`,
          title: t('modal.prepareTitle'),
          confirmLabel: t('modal.prepareButton'),
          content: h('p', { className: 'sc-detail-p' }, tf(t, 'modal.prepareBody', { alias: node.alias })),
          onConfirm: async () => {
            const ok = await act('node.prepare', { nodeId: node.id }, `prepare-${node.id}`)
            if (ok) setModal(null)
          },
        })
      }

      const requestApprove = (plan) => {
        setError('')
        const isSysctl = plan.kind === 'sysctl'
        setModal({
          id: `approve-${plan.id}`,
          title: isSysctl ? t('modal.approveSysctlTitle') : t('modal.approveTitle'),
          confirmLabel: isSysctl ? t('modal.approveSysctlButton') : t('modal.approveButton'),
          requireCheck: true,
          checkLabel: isSysctl ? t('modal.approveSysctlCheckbox') : t('modal.checkbox'),
          content: h(React.Fragment, null,
            h('p', { className: 'sc-detail-p' }, isSysctl ? t('modal.approveSysctlIntro') : t('modal.approveIntro')),
            h('div', { className: 'sc-badges' },
              h('strong', null, plan.title || plan.findingTitle || plan.id),
              h(Badge, { tone: 'muted' }, plan.nodeAlias)),
            h(PlanDetails, { t, plan })),
          onConfirm: async () => {
            const ok = await act('remediation.approve', { planId: plan.id }, `approve-${plan.id}`)
            if (ok) setModal(null)
          },
        })
      }

      const requestRollback = (plan) => {
        setError('')
        setModal({
          id: `rollback-${plan.id}`,
          title: t('modal.rollbackTitle'),
          confirmLabel: t('modal.rollbackButton'),
          danger: true,
          requireCheck: true,
          checkLabel: t('modal.rollbackCheckbox'),
          content: h(React.Fragment, null,
            h('p', { className: 'sc-detail-p' }, t('modal.rollbackIntro')),
            h('div', { className: 'sc-badges' },
              h('strong', null, plan.title || plan.id),
              h(Badge, { tone: 'muted' }, plan.nodeAlias)),
            h(PlanDetails, { t, plan })),
          onConfirm: async () => {
            const ok = await act('remediation.rollback', { planId: plan.id }, `rollback-${plan.id}`)
            if (ok) setModal(null)
          },
        })
      }

      const requestBatchApprove = (batch, resume = false) => {
        setError('')
        setModal({
          id: `batch-${resume ? 'resume' : 'approve'}-${batch.id}`,
          title: t(resume ? 'modal.batchResumeTitle' : 'modal.batchTitle'),
          confirmLabel: t(resume ? 'modal.batchResumeButton' : 'modal.batchButton'),
          requireCheck: true,
          checkLabel: t(resume ? 'modal.batchResumeCheckbox' : 'modal.batchCheckbox'),
          content: h(React.Fragment, null,
            h('p', { className: 'sc-detail-p' }, t(resume ? 'modal.batchResumeIntro' : 'modal.batchIntro')),
            h('div', { className: 'sc-badges' },
              h('strong', null, tf(t, 'batch.count', { n: (batch.items || []).length })),
              h(Badge, { tone: 'muted' }, t(`batch.status.${batch.status}`))),
            h(BatchDetails, { t, batch, pendingOnly: resume, plans: overview.plans || [], showPlanDetails: true })),
          onConfirm: async () => {
            const action = resume ? 'remediation.batch.resume' : 'remediation.batch.approve'
            const ok = await act(action, { batchId: batch.id }, `batch-${resume ? 'resume' : 'approve'}-${batch.id}`)
            if (ok) setModal(null)
          },
        })
      }

      const requestAcknowledge = (finding) => {
        setError('')
        const noteRef = { value: '' }
        setModal({
          id: `ack-${finding.id}`,
          title: t('modal.ackTitle'),
          confirmLabel: t('modal.ackButton'),
          content: h(React.Fragment, null,
            h('p', { className: 'sc-detail-p' }, t('modal.ackIntro')),
            h('div', { className: 'sc-badges' },
              h('strong', null, finding.title),
              h('span', { className: 'sc-finding-node' }, finding.nodeAlias)),
            h(AckNoteField, { t, inputRef: noteRef })),
          onConfirm: async () => {
            const ok = await act('findings.acknowledge', { findingId: finding.id, note: noteRef.value }, `ack-${finding.id}`)
            if (ok) setModal(null)
          },
        })
      }

      const requestBulkAcknowledge = (findingIds) => {
        setError('')
        const ids = new Set(findingIds)
        const chosen = []
        for (const node of overview.nodes || []) {
          for (const finding of node.snapshot?.findings || []) {
            if (ids.has(finding.id)) chosen.push({ ...finding, nodeAlias: node.alias })
          }
        }
        const noteRef = { value: '' }
        setModal({
          id: `ack-batch-${Date.now()}`,
          title: t('modal.batchAckTitle'),
          confirmLabel: t('modal.batchAckButton'),
          content: h(React.Fragment, null,
            h('p', { className: 'sc-detail-p' }, tf(t, 'modal.batchAckIntro', { n: chosen.length })),
            h('div', { className: 'sc-badges' },
              h(Badge, { tone: 'muted' }, tf(t, 'findings.selectedSummary', { n: chosen.length }))),
            chosen.length ? h('ul', { className: 'sc-ul' },
              chosen.slice(0, 8).map((finding) => h('li', { key: finding.id }, `${finding.nodeAlias} · ${finding.title}`)),
              chosen.length > 8 ? h('li', { key: 'more' }, `… +${chosen.length - 8}`) : null) : null,
            h(AckNoteField, { t, inputRef: noteRef })),
          onConfirm: async () => {
            const ok = await act('findings.acknowledgeBatch', { findingIds, note: noteRef.value }, `ack-batch-${Date.now()}`, () => {
              setSelectionResetToken((value) => value + 1)
            })
            if (ok) setModal(null)
          },
        })
      }

      const handleGeneratePlan = (finding) => {
        void act('remediation.plan', { findingId: finding.id }, `plan-${finding.id}`, (res) => {
          const planId = res?.planId || res?.overview?.plans?.[0]?.id
          if (planId) {
            setOpenPlanId(planId)
            setFocusPlanId(planId)
          }
          setFocusBatchId(null)
          setTab('remediation')
        })
      }

      const handleSmartBatch = (findingIds) => {
        void act('remediation.batch.smart', { findingIds }, `smart-batch-${Date.now()}`, (res) => {
          const batchId = res?.batchId || res?.overview?.batches?.[0]?.id
          if (batchId) setFocusBatchId(batchId)
          setFocusPlanId(null)
          setTab('remediation')
        })
      }

      const handleRecheck = (plan) => {
        void act('remediation.recheck', { planId: plan.id }, `recheck-${plan.id}`)
      }

      const handleReplan = (plan) => {
        void act('remediation.replan', { planId: plan.id }, `replan-${plan.id}`, (res) => {
          const planId = res?.planId || res?.overview?.plans?.[0]?.id
          if (planId) {
            setOpenPlanId(planId)
            setFocusPlanId(planId)
          }
          setFocusBatchId(null)
        })
      }

      const handleRollback = (plan) => {
        requestRollback(plan)
      }

      const handleCreateBatch = (findingIds) => {
        void act('remediation.batch.plan', { findingIds }, `batch-plan-${Date.now()}`, (res) => {
          const batchId = res?.batchId || res?.overview?.batches?.[0]?.id
          if (batchId) setFocusBatchId(batchId)
          setFocusPlanId(null)
          setTab('remediation')
        })
      }

      const handleApproveBatch = (batch) => {
        requestBatchApprove(batch, false)
      }

      const handleResumeBatch = (batch) => {
        requestBatchApprove(batch, true)
      }

      const handleUnacknowledge = (finding) => {
        void act('findings.unacknowledge', { findingId: finding.id }, `unack-${finding.id}`)
      }

      const handleBulkUnacknowledge = (findingIds) => {
        void act('findings.unacknowledgeBatch', { findingIds }, `unack-batch-${Date.now()}`, () => {
          setSelectionResetToken((value) => value + 1)
        })
      }

      const handleViewFindingsForNode = (nodeId) => {
        setFiltersState({
          nodeId, severity: 'all', category: 'all', query: '',
          actionableOnly: false, onlyNew: false, sort: 'severity',
        })
        setFocusFindingId(null)
        setSelectedNodeId(null)
        setTab('findings')
      }

      const handleJumpToFinding = (findingId, nodeId) => {
        setFiltersState({
          nodeId, severity: 'all', category: 'all', query: '',
          actionableOnly: false, onlyNew: false, sort: 'severity',
        })
        setFocusFindingId(findingId)
        setSelectedNodeId(null)
        setTab('findings')
      }

      if (!overview) {
        return h('div', { className: 'sc-root' },
          h('div', { className: 'sc-inner' },
            loading
              ? h(React.Fragment, null,
                h('div', { className: 'sc-skel sc-skel-head' }),
                h('div', { className: 'sc-stats' },
                  [0, 1, 2, 3, 4].map((i) => h('div', { key: i, className: 'sc-skel sc-skel-card' }))),
                h('div', { className: 'sc-skel sc-skel-block' }))
              : h('div', { className: 'sc-empty' },
                h('div', { className: 'sc-empty-title' }, t('common.loadingFailed')),
                error ? h('p', { className: 'sc-detail-p', style: { marginBottom: 10 } }, error) : null,
                h(Button, { variant: 'primary', size: 'sm', onClick: loadOverview }, t('common.retry')))))
      }

      const totals = overview.totals || {}
      const attentionCount = (totals.critical || 0) + (totals.high || 0) + (totals.medium || 0)
      const plannedCount = (overview.plans || []).filter((p) => p.status === 'planned').length
      const recheckCount = (overview.plans || []).filter((p) => p.status === 'verification_failed').length
      const resumableBatchCount = (overview.batches || []).filter((b) => ['stopped', 'partial'].includes(b.status)
        && (b.items || []).some((i) => i.status === 'pending')).length
      const remediationBadgeCount = plannedCount + recheckCount + resumableBatchCount
      const selectedNode = selectedNodeId ? (overview.nodes || []).find((n) => n.id === selectedNodeId) : null

      const topTabs = [
        { id: 'overview', label: t('tabs.overview'), badge: null },
        { id: 'findings', label: t('tabs.findings'), badge: attentionCount > 0 ? { text: String(attentionCount), tone: 'danger' } : null },
        { id: 'jobs', label: t('tabs.jobs'), badge: hasActiveJobs ? { text: t('jobs.status.running'), tone: 'brand' } : null },
        { id: 'remediation', label: t('tabs.remediation'), badge: remediationBadgeCount > 0 ? { text: String(remediationBadgeCount), tone: 'warn' } : null },
      ]

      return h('div', { className: 'sc-root' },
        h('div', { className: 'sc-inner', 'aria-hidden': (modal || aiPanelOpen) ? 'true' : undefined },
          h('header', { className: 'sc-head' },
            h('div', { className: 'sc-brand' },
              h('div', { className: 'sc-logo' }, h(NavIcon, { size: 20 })),
              h('div', { style: { minWidth: 0 } },
                h('div', { className: 'sc-title-row' },
                  h('h1', { className: 'sc-h1' }, t('app.title')),
                  h(Badge, { tone: 'ok' }, t('controlPlane.badge')),
                  busy ? h(Badge, { tone: 'brand' }, t('common.working')) : null),
                h('p', { className: 'sc-sub' }, t('app.subtitle')))),
            h('div', { className: 'sc-head-actions' },
              overview?.ai?.consentValid ? h('button', {
                type: 'button', className: 'sc-ai-entry',
                'aria-haspopup': 'dialog',
                'aria-expanded': aiPanelOpen,
                'aria-controls': 'sc-ai-dialog',
                title: t('ai.entryTitle'),
                onClick: () => setAiPanelOpen((v) => !v),
              }, t('ai.entry'), h('span', { className: 'sc-tiny' }, t('ai.entryOn'))) : null,
              h(Button, {
                size: 'sm', disabled: Boolean(busy),
                onClick: () => void act('bootstrap', {}, 'refresh'),
              }, t('common.refresh')))),

          h('nav', {
            className: 'sc-tabs', role: 'tablist',
            onKeyDown: (e) => {
              if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return
              e.preventDefault()
              const ids = topTabs.map((x) => x.id)
              const idx = ids.indexOf(tab)
              const next = ids[(idx + (e.key === 'ArrowRight' ? 1 : ids.length - 1)) % ids.length]
              setTab(next)
              document.getElementById(`sc-tab-${next}`)?.focus()
            },
          },
            topTabs.map((item) => h('button', {
              key: item.id, type: 'button',
              id: `sc-tab-${item.id}`,
              role: 'tab', 'aria-selected': tab === item.id,
              'aria-controls': `sc-panel-${item.id}`,
              className: `sc-tab${tab === item.id ? ' active' : ''}`,
              onClick: () => {
                setTab(item.id)
                if (item.id === 'overview') setSelectedNodeId(null)
              },
            },
            item.label,
            item.badge ? h(Badge, { tone: item.badge.tone }, item.badge.text) : null))),

          error ? h('div', { className: 'sc-banner err', role: 'alert' },
            h('span', null, `${t('error.prefix')}${error}`),
            h(Button, { variant: 'ghost', size: 'sm', onClick: () => setError('') }, t('common.dismiss'))) : null,
          pollError ? h('div', { className: 'sc-banner', role: 'status' }, t('poll.failed')) : null,
          notice ? h('div', { className: 'sc-banner ok', role: 'status' },
            h('span', null, notice),
            h(Button, { variant: 'ghost', size: 'sm', onClick: () => setNotice('') }, t('common.dismiss'))) : null,

          h('div', { role: 'tabpanel', id: `sc-panel-${tab}`, 'aria-labelledby': `sc-tab-${tab}` },
          tab === 'overview' ? (selectedNode
            ? h(NodeDetail, {
              node: selectedNode,
              t,
              activeJob: activeJobForNode(selectedNode.id),
              busy,
              onBack: () => setSelectedNodeId(null),
              onScan: (n, profile) => void act('scan.start', { nodeId: n.id, profile }, `scan-${n.id}`),
              onSaveSchedule: (n, draft) => void act('schedule.save', { nodeId: n.id, ...draft }, `schedule-${n.id}`),
              onPrepare: requestPrepare,
              onSaveModules: (n, draft) => void act('modules.save', { nodeId: n.id, modules: draft }, `modules-${n.id}`),
              onToggle: (n, enabled) => void act('nodes.setEnabled', { id: n.id, enabled }, `toggle-${n.id}`),
              onRemove: requestRemove,
              onViewFindings: handleViewFindingsForNode,
              ai: overview.ai,
              onAiConsent: (grant) => void act('ai.consent', { grant }, 'ai-consent'),
              onAiAnalyze: (n) => void act('ai.analyze', { nodeId: n.id }, `ai-${n.id}`),
              onAiClear: (n) => void act('ai.clear', { nodeId: n.id }, `ai-clear-${n.id}`),
              aiPlans: overview.plans,
              onOpenRemediationPlan: (planId) => {
                setOpenPlanId(planId); setFocusPlanId(planId); setFocusBatchId(null); setTab('remediation')
              },
              onJumpToFinding: handleJumpToFinding,
              onGoConsent: () => { setAiPanelOpen(false); setSelectedNodeId(null) },
              onSuggestPolicy: (n) => void act('ai.policyDraft.suggest', { nodeId: n.id }, `ai-policy-${n.id}`),
              onApplyPolicyDraft: (n, d) => void act('ai.policyDraft.apply', { nodeId: n.id, draftId: d.id }, `ai-policy-apply-${n.id}`),
              onDismissPolicyDraft: (n) => void act('ai.policyDraft.dismiss', { nodeId: n.id }, `ai-policy-dismiss-${n.id}`),
              onSavePolicy: (n, overrides) => void act('policies.save', { nodeId: n.id, overrides }, `policy-${n.id}`),
            })
            : h('div', { style: { display: 'flex', flexDirection: 'column', gap: 16 } },
              h(SummaryCards, { t, totals, onOpenFilter: (patch) => { setFilters(patch); setTab('findings') } }),
              h(AttentionBar, {
                t, overview, totals,
                onGoRemediation: () => setTab('remediation'),
                onGoJobs: () => setTab('jobs'),
              }),
              overview.ai && !overview.ai.consentValid ? h(AiConsentPanel, {
                t, ai: overview.ai, busy: Boolean(busy),
                onConsent: (grant) => void act('ai.consent', { grant }, 'ai-consent'),
              }) : null,
              h(Section, {
                title: t('overview.nodes'),
                subtitle: t('overview.nodesSub'),
                actions: h(Badge, { tone: 'muted' }, tf(t, 'overview.nodeCount', { n: (overview.nodes || []).length })),
              },
              allNodes.length
                ? h('div', null,
                  h('div', { className: 'sc-tiny sc-muted', style: { marginBottom: 8 } }, tf(t, 'nodes.totalShown', { shown: pagedNodes.length, total: allNodes.length })),
                  h('div', { className: 'sc-nodes' },
                  pagedNodes.map((node) => h(NodeCard, {
                    key: node.id,
                    node,
                    t,
                    activeJob: activeJobForNode(node.id),
                    busy,
                    onSelect: setSelectedNodeId,
                    onScan: (n, profile) => void act('scan.start', { nodeId: n.id, profile }, `scan-${n.id}`),
                    onToggle: (n, enabled) => void act('nodes.setEnabled', { id: n.id, enabled }, `toggle-${n.id}`),
                  }))),
                  allNodes.length > NODE_PAGE_SIZES[0] ? h(Pager, {
                    t, page: safeNodePage, pages: nodePages, pageSize: nodePageSize, pageSizes: NODE_PAGE_SIZES,
                    onPage: setNodePage, onPageSize: (n) => { setNodePageSize(n); setNodePage(1) },
                  }) : null)
                : h('div', { className: 'sc-empty' },
                  h('div', { className: 'sc-empty-title' }, t('overview.noNodes')),
                  h('div', null, t('overview.noNodesSub')))),
              h(Section, {
                title: t('overview.candidates'),
                subtitle: t('overview.candidatesSub'),
                actions: h(Button, {
                  size: 'sm', disabled: Boolean(busy),
                  onClick: () => void act('nodes.refreshCandidates', {}, 'refresh-cand'),
                }, t('overview.refreshCandidates')),
              },
              (overview.candidates || []).length
                ? h('div', { className: 'sc-cand-list' },
                  overview.candidates.map((c) => h('div', { key: c.alias, className: 'sc-cand' },
                    h('div', { style: { minWidth: 0 } },
                      h('div', { className: 'sc-cand-name' }, c.alias),
                      h('div', { className: 'sc-cand-meta' },
                        `${c.user ? `${c.user}@` : ''}${c.hostname || c.alias}${c.port && c.port !== 22 ? `:${c.port}` : ''}`)),
                    h(Button, {
                      size: 'sm', disabled: Boolean(busy),
                      onClick: () => void act('nodes.enroll', { alias: c.alias }, `enroll-${c.alias}`),
                    }, t('overview.enroll')))))
                : h('p', { className: 'sc-detail-p sc-muted' }, t('overview.noCandidates'))),
              h(Section, {
                title: t('settings.defaultEnrollTitle'),
                subtitle: t('settings.defaultEnrollSub'),
              },
              h('div', { className: 'sc-actions', style: { alignItems: 'stretch' } },
                h('input', {
                  className: 'sc-input', style: { flex: 1, minWidth: 240 }, value: defaultEnrollInput,
                  placeholder: t('settings.defaultEnrollPlaceholder'),
                  onChange: (e) => setDefaultEnrollInput(e.target.value),
                }),
                h(Button, {
                  size: 'sm', disabled: Boolean(busy),
                  onClick: () => void act('settings.save', {
                    defaultEnrollAliases: defaultEnrollInput.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean),
                  }, 'settings-save'),
                }, t('settings.defaultEnrollSave')))))) : null,

          tab === 'findings' ? h(FindingsTab, {
            t, overview, filters, setFilters, busy, hasActiveJobs,
            onGeneratePlan: handleGeneratePlan,
            onCreateBatch: handleCreateBatch,
            onSmartBatch: handleSmartBatch,
            onAcknowledge: requestAcknowledge,
            onUnacknowledge: handleUnacknowledge,
            onAcknowledgeBatch: requestBulkAcknowledge,
            onUnacknowledgeBatch: handleBulkUnacknowledge,
            selectionResetToken,
            focusFindingId,
            onFocusConsumed: () => setFocusFindingId(null),
            onOpenRemediation: (planId) => {
              setOpenPlanId(planId); setFocusPlanId(planId); setFocusBatchId(null); setTab('remediation')
            },
          }) : null,

          tab === 'jobs' ? h(JobsTab, { t, overview, onGoOverview: () => setTab('overview'), onGoRemediation: () => setTab('remediation') }) : null,

          tab === 'remediation' ? h(RemediationTab, {
            t, overview, busy, hasActiveJobs, openPlanId, setOpenPlanId,
            focusPlanId, setFocusPlanId, focusBatchId, setFocusBatchId,
            onApprove: requestApprove,
            onRecheck: handleRecheck,
            onRollback: handleRollback,
            onApproveBatch: handleApproveBatch,
            onResumeBatch: handleResumeBatch,
            onReplan: handleReplan,
            onGoFindings: () => setTab('findings'),
          }) : null)),

        aiPanelOpen && overview?.ai?.consentValid ? h(AiSettingsDialog, {
          t, ai: overview.ai, busy: Boolean(busy),
          onClose: () => setAiPanelOpen(false),
          onConsent: (grant) => { setAiPanelOpen(false); void act('ai.consent', { grant }, 'ai-consent') },
        }) : null,

        modal ? h(Modal, {
          key: modal.id || modal.title,
          t,
          title: modal.title,
          confirmLabel: modal.confirmLabel,
          danger: modal.danger,
          requireCheck: modal.requireCheck,
          checkLabel: modal.checkLabel,
          error,
          busy: Boolean(busy),
          onClose: () => { if (!busy) setModal(null) },
          onConfirm: modal.onConfirm,
        }, modal.content) : null,
        error && !modal ? h('div', { className: 'sc-toast', role: 'alert' },
          h('span', { style: { flex: '1 1 auto', minWidth: 0 } }, error),
          h(Button, { size: 'sm', variant: 'ghost', onClick: () => setError('') }, t('common.dismiss'))) : null)
    }

    function apply(ctx) {
      let t = (key) => key
      ctx.effect(() => ctx.locale.register(NS, { en, zh }), 'smart-audit/dictionaries')
      ctx.effect(() => { t = ctx.locale.bind(NS); return () => { t = (key) => key } }, 'smart-audit/translate')
      ctx.effect(applyStyle, 'smart-audit/style')

      ctx.effect(() => ctx.slots.inject('plugins.bundle.config', () => ctx.slots.register({
        name: 'plugins.bundle.config',
        key: PKG,
        locale: NS,
      }, ({ t: lt, view }) => (view === 'summary' ? lt('meta.summary') : h(SmartAuditPage, { t: lt })))), 'smart-audit/bundle-config')

      ctx.effect(() => ctx.slots.inject('sidebar.panellist', () => ctx.slots.register({
        name: 'sidebar.panellist',
        id: PKG,
        order: 32,
        label: () => t('nav.label'),
        locale: NS,
        inject: () => ({}),
      }, () => h(NavIcon, { size: 18 }))), 'smart-audit/sidebar')

      ctx.effect(() => ctx.slots.inject('main', () => ctx.slots.register({
        name: 'main',
        key: PKG,
        order: 32,
        locale: NS,
        inject: () => ({}),
      }, SmartAuditPage)), 'smart-audit/main')
    }

    return { apply, inject: ['slots', 'locale'] }
  },
})
