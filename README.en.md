# DSH Smart Audit

[简体中文](README.md) | **English**

![License: MIT](https://img.shields.io/badge/License-MIT-2ea44f.svg)
![Agentless: SSH only](https://img.shields.io/badge/Agentless-SSH%20only-12324A.svg)
![Linux: Tier 1 & Tier 2](https://img.shields.io/badge/Linux-Tier%201%20%26%202-17a39a.svg)
![DSH Plugin](https://img.shields.io/badge/DSH-Plugin-0b5fff.svg)

**An agentless, zero-intrusion Linux security workbench with AI-assisted analysis and human-controlled remediation.**

Reuse your local `~/.ssh/config` and give your Linux servers a full check-up from the DeepSeek Harness sidebar anytime — **surface real risks, let AI rank what matters, then apply precise, approved fixes and rescan automatically**.

> **No resident agent · Sensitive data stays out of AI · The model gets zero execution authority · No silent server restarts**

![DSH Smart Audit home screen (demo data, no real host information)](docs/screenshots/home-demo.png)
*Note: hostnames, statistics, and AI copy in the screenshot are demo data.*

---

## Why DSH Smart Audit?

When you manage a handful to a few dozen Linux servers, security operations usually gets stuck in three awkward moments:

- **You do not want a heavyweight security agent**: you do not want to burn server memory, and you do not want a full SIEM just for a few machines.
  → **DSH Smart Audit collects over a transient SSH stream, leaves nothing resident, and moves on.**
- **Scanners bury you in findings without telling you what matters**: `apt` update lists run into the hundreds, while vulnerabilities inside JARs and npm dependencies are invisible.
  → **System packages plus seven language ecosystems, backed by authoritative threat intelligence. Gaps are stated plainly; CVEs are never guessed.**
- **You want AI leverage without handing root to a model**: model hallucinations can produce the wrong command, and server IPs or logs can leak.
  → **AI reads only allow-listed, redacted summaries and returns advice and rankings; every change is simulated first and needs your explicit approval.**

---

## Core capabilities

### 1. Agentless, full-stack inspection: from the OS foundation to application dependencies
Reuse `~/.ssh/config` to enroll nodes with one selection; a read-only preflight runs before enrollment and never scans beyond scope. One collection covers three surfaces:
- **System and security baseline**: CPU/memory/kernel state, listening ports and risky public-facing services, firewall state, risky SSH configuration (empty passwords, direct root login, password authentication, X11 forwarding), and anomalous privileged accounts (empty passwords / non-root accounts with UID 0).
- **System packages + seven application ecosystems**: not just `apt` / `dnf` / `apk` system packages, but also vulnerabilities in **Maven (JAR/WAR), npm, PyPI, Composer, Go modules, RubyGems, and NuGet** components based on the runtimes actually deployed on the server.
- **Advanced forensics and intrusion clues (optional)**: integrate the Lynis baseline when available, extract abnormal login and web-attack log clues, and run YARA / rkhunter checks on demand.

### 2. Real intelligence, zero invented CVEs: know what was checked and admit what was not
- Combine distribution security advisories with real sources such as **OSV, debsecan, Ubuntu USN, CISA KEV, and FIRST EPSS** to pull the truly high-risk, fixable items out of hundreds or thousands of routine updates.
- For distributions or ecosystems without data-source coverage, **state the coverage gap explicitly** — leave it blank rather than inventing a CVE.

### 3. Redacted AI that thinks but never touches
- **On demand, never uploaded proactively**: the current default DSH model is called only when you click **Triage / Batch remediation ranking / Component classification / Policy draft**.
- **Strict privacy allow-list**: hostnames, IPs, usernames, file paths, raw logs, configuration text, and credentials **stay local or on the node**; AI sees only redacted structured summaries.
- **Hard human/AI boundary**: AI cannot execute any command or change a node, and even generated policy drafts must be applied by your click.

### 4. Surgical remediation: simulate, approve, verify
- **Transparent pending plans**: remediation plans for `apt` / `dnf` / `apk` spell out version changes, new dependencies introduced by the upgrade, impact, and rollback notes before you approve them.
- **Guardrails and a second simulation**: the environment is re-simulated before execution; ABI dependencies required by kernel meta-package upgrades are included accurately, while **unrelated new packages, unexpected removals/replacements, and excessive dependency growth are blocked automatically**.
- **Hardening with closed-loop verification**: built-in `sysctl` hardening with one-click rollback; after every fix the plugin **rescans automatically to verify the result**. Reboots of services or hosts are only flagged with a clear notice — the plugin never reboots without permission or rolls back packages behind your back.
- **Scheduled inspections and an audit trail**: quick / standard / deep scan profiles, scheduled inspections, finding acknowledgement, and complete history for every task and remediation action.

![DSH Smart Audit remediation approval flow (demo data, no real hosts or vulnerabilities)](docs/screenshots/remediation-demo.png)
*Remediation approval preview: review version changes, impact, and rollback notes; nothing runs until you confirm. All data is demo data.*

---

## Installation

> While the npm version is under review, installing from the GitHub Release is recommended. Once the npm review passes, installing the npm package is also supported.

Requires DSH `0.3.0-rc.4+` or `0.4.x` (currently verified on `0.4.0-rc.1`).

1. Download the prebuilt package [dsh-smart-audit-0.4.6.tgz](https://github.com/shootyou/DSH-Smart-Audit/releases/download/v0.4.6/dsh-smart-audit-0.4.6.tgz).
2. Install it from a terminal (replace `desktop` with the DSH profile you actually use; web deployments usually use `web`):

```bash
dsh plugin --profile desktop add ./dsh-smart-audit-0.4.6.tgz
```

Or install directly from a pinned commit:

```bash
dsh plugin --profile desktop add github:shootyou/DSH-Smart-Audit#v0.4.6
```

After installation, enable **DSH Smart Audit** in DSH Plugin Manager and open the workbench from the sidebar.

---

## First inspection in 3 minutes

1. **Install the plugin**: follow **Installation** above, enable **DSH Smart Audit**, and open the workbench from the sidebar.
2. **Enroll hosts**: go to the **Nodes** page and select target servers directly from `~/.ssh/config`; the read-only preflight checks distribution compatibility automatically.
3. **Start a scan**: *(optional)* click **Prepare lightweight dependencies** to add `python3` / `lynis` / `yara` and similar tools as needed (no resident agent), then run a **standard scan**.
4. **Let AI prioritize**: *(optional)* confirm the redaction notice in AI settings, then ask AI to attribute risk and rank batch remediation (you can withdraw consent at any time).
5. **Approve and verify**: review version changes and rollback notes in **Remediation history**, tick the confirmation, and execute; the plugin rescans automatically afterward. Schedule any host reboot for a maintenance window that suits you.

---

## Supported platforms

| Tier | Distributions | Capabilities |
| --- | --- | --- |
| Tier 1 | Ubuntu 22.04 / 24.04 / 26.04 LTS, Debian 12 / 13, RHEL / Rocky Linux / AlmaLinux 9 / 10 | Full read-only inspection + vulnerability matching + approved apt/dnf remediation |
| Tier 2 | RHEL 8, CentOS Stream 9/10, Fedora, SUSE / openSUSE, Alpine, openEuler, Anolis, Kylin V10, UOS / Deepin | Best effort; Alpine supports approved apk remediation; SUSE/openSUSE is read-only with available-update hints; some systems only provide available-update hints; UOS/Deepin has no system-package vulnerability engine |
| Unsupported | Windows, macOS, and BSD hosts, plus distributions outside this list | Preflight rejects them with a reason and does not enroll them |

- Scheduled inspections run only while DSH is running.
- The plugin installs no resident agent. Other than approved remediation writes/backups and optional lightweight tool installation, it does not modify a node.

## Data, privacy, and AI boundaries

- **Collection runs transiently on the node**: collection scripts arrive over the SSH input stream; raw logs and configuration do not leave the node. Bounded aggregates and structured evidence are returned.
- **AI is called only on demand**: only when you click an AI action (triage, ranking, or extension suggestions) are allow-listed fields (OS/platform, resource summary, port numbers, component names/versions/ecosystems, redacted finding text) sent to the current default DSH model. Hostnames/aliases, IPs, usernames, paths, raw logs, configuration text, and credentials are not sent. Consent comes first; model output is advisory and is applied only after human confirmation.
- **External lookups**: only on demand against OSV.dev, Ubuntu Security Notices, endoflife.date, CISA KEV, and FIRST EPSS. Geo hints for public source IPs use ipwho.is (private/reserved addresses are not queried).
- **Local data**: stored under `$DSH_HOME/smart-audit/` (node policies, snapshots, remediation/task history, and acknowledgements). Disabling the plugin stops inspections; existing local data is not deleted.
- See [docs/DATA_FLOWS.md](docs/DATA_FLOWS.md) for the full data-flow and field boundary, and [docs/SCHEMA.md](docs/SCHEMA.md) for the data contract.

## Known limitations

- Some Tier 2 distributions (real RHEL-family hosts, Fedora, SUSE/openSUSE, Alpine, and Chinese derivatives) are covered mainly by fixture tests and live data-source schema checks. Before production use, verify once in a VM of the target distribution: dnf/apk simulation and execution, OpenRC/system-service collection, and availability of optional tools.
- SUSE/openSUSE provides read-only inspection and available-update hints only and does not run zypper remediation. Fedora, CentOS Stream, openEuler, Anolis, Kylin, and similar systems provide available-update hints instead of per-CVE advisories. UOS/Deepin has no system-package vulnerability engine.
- Package upgrades are not rolled back automatically; follow the rollback notes in the plan using package caches, older repository versions, or host snapshots. `sysctl` hardening can be rolled back from the remediation history after verification.
- No report export or clipboard export. AI settings and backend prompts are currently available in Chinese only; English UI copy is provided, but backend prompts and some server-generated finding text remain Chinese.
- No exploit validation, password guessing, port/network attack scanning, or automatic source-IP blocking.

## License

Original code and documentation in this project are licensed under the **MIT License**; see [LICENSE](LICENSE).

`rules/yara/` contains third-party YARA rules from [Yara-Rules/rules](https://github.com/Yara-Rules/rules), which remain under **GPL-2.0** and are not covered by the MIT License. Source and license details are in [NOTICE](NOTICE), [rules/yara/SOURCE.txt](rules/yara/SOURCE.txt), and [rules/yara/LICENSE-Yara-Rules.txt](rules/yara/LICENSE-Yara-Rules.txt).

## Dual-use disclosure

This plugin provides vulnerability scanning, YARA WebShell signature detection, and remote remediation executed only after explicit user approval. It is dual-use content under npm's policy: `package.json` declares `contentPolicy.class = "dual-use"`, and the full capability boundaries, intended legitimate use, and safety controls are in [DISCLOSURE](DISCLOSURE).

## Listing authorization

本项目授权 [DSH Plugin](https://dsh-plugin.org/) 收录本仓库，并在该站展示插件信息。

This project authorizes [DSH Plugin](https://dsh-plugin.org/) to list this repository and display its plugin information.

## Development

```bash
node --test test/*.test.mjs   # run the automated tests
```

Source layout: `lib/` (Host service, scanners, data sources, client UI), `scripts/` (node-side Python collection and log scripts), `rules/` (YARA rules), `locale/` (plugin display metadata), and `docs/` (detail pages, data contract, and data-flow docs).

<details>
<summary>Upgrade and rename notes (for existing users)</summary>

- The plugin display name, package name, and repository directory have been unified as **DSH 智巡 / DSH Smart Audit / dsh-smart-audit**; installation and local data are migrated automatically for compatibility.
- When upgrading from an older version, the existing local data directory, nodes, snapshots, remediation plans, batches, and acknowledgement records are preserved and migrated automatically. Old backup paths and old `sysctl` hardening files on existing nodes remain rollback-compatible.
- Newly generated remediation plans use the new backup directory and system configuration path; previously applied plans retain their original previous versions, rollback notes, and backup records.

</details>
