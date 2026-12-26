# DSH 智巡（DSH Smart Audit）— data flows, outbound boundaries and redaction

This document is the human-readable data-flow manifest referenced by the AI consent dialog and README. It is updated whenever an external data target or outbound field is added; the AI notice version (`AI_NOTICE_VERSION = 2` in `lib/ai.js`) must be bumped and users must re-confirm if the fields sent to a model provider change materially.

## Principles

1. **No resident agent.** Remote scripts are streamed over SSH stdin and are read-only for facts/discovery; only an explicitly approved remediation plan modifies the node, and it backs up state first.
2. **Raw data stays on the node.** Logs, configuration files and raw evidence lines are parsed on the node; only bounded aggregate results and short structured evidence reach the control plane. The control plane stores `state.json` locally under `$DSH_HOME/smart-audit`.
3. **Outbound data is allowlisted, not just redacted.** Payloads sent to AI providers are constructed field by field from the whitelists below. `lib/redact.js` is an additional safety net for free-text fields (URLs, e-mail, IPv4/IPv6, Bearer/JWT tokens, secret assignments, sensitive absolute paths).
4. **Advisory only.** AI output never executes code, toggles policies by itself, approves remediation or changes findings. Policy drafts require an explicit user click on **Apply policy changes**.
5. **No remote policy subscription.** Built-in policies ship with the plugin; local overrides are stored in state. Policies contain declarative matchers only, never scripts or arbitrary URLs.

## Boundary A — managed node → control plane (over SSH)

| Payload | When | Contents | Never includes |
| --- | --- | --- | --- |
| `scripts/collect.py` facts | facts step of every scan | OS release, kernel/arch, CPU/memory/disk summaries, listening ports (address/port/process), systemd/OpenRC running services, `sshd -T` effective subset, aggregated account/authorized-key counts plus empty-password and non-root UID-0 account names (basenames only), firewall states, installed package inventory (dpkg/rpm/apk), upgradable package list (apt/dnf/zypper/apk), bounded application components and Java/WAR inventory (local paths kept for admin use), runtimes, tools, sysctl allowlist values, discovery hints (log basenames, manifest source basenames, ecosystems) | Raw log lines, raw config files, passwords/hashes, private keys, command history, environment variables |
| `scripts/login_logs.py` | login module | Aggregated failure/success counts per source IP, usernames involved, event times, countries derived only for public IPs | Raw log lines |
| `scripts/web_logs.py` | web module | Bounded aggregates: paths, status codes, matched rule IDs, redacted request/query snippets, IPs | Raw log files, credentials/tokens in query values |
| `lib/lynis.js`, `lib/malware.js` | baseline / malware modules | Lynis hardening index and warnings/suggestions, YARA rule hits (rule/path), rkhunter warnings | Full reports/logs beyond bounded warnings |
| remediation scripts | only on approved plan | Simulation output, apply log tail, installed-version changes, restart hints, backup path; sysctl original/desired values | — |

Local UI/state keeps host aliases, hostnames, IPs, usernames, paths, finding evidence and known-acknowledgement notes for the administrator. That data is not forwarded to AI providers or other third parties.

## Boundary B — control plane → public third parties (HTTPS)

| Target | Data sent | Notes |
| --- | --- | --- |
| OSV.dev (`api.osv.dev`) | Installed source/binary package names + versions + distribution ecosystem for OS advisories; component name + version + ecosystem for component advisories | Query only for relevant ecosystems; no hostnames/IPs. Distro advisory ecosystems: Ubuntu, Debian, RHEL baseos/appstream, Rocky Linux, AlmaLinux, Alpine. |
| Ubuntu Security Notices (`ubuntu.com/security/notices.json`) | Release codename, paging only | Used to enrich large Ubuntu source packages. |
| CISA KEV catalog | Plain catalog download | Used for risk annotation only. |
| FIRST EPSS (`api.first.org`) | CVE IDs from current findings | Used for risk annotation only. |
| endoflife.date | Runtime/OS product IDs | Used for lifecycle/EOL hints. |
| `ipwho.is` | Sign-in / Web-log source IP **only when public** | Private, loopback and reserved addresses are never looked up. |
| DSH default model provider (OpenAI-compatible via DSH Host) | See Boundary C | Only when AI is enabled/consented and the user clicks an AI action. |

No other outbound target exists in 0.4.0. Node package repositories (apt/dnf/apk) are contacted **from the node**, not by the control plane, during simulation/apply/prepare.

## Boundary C — control plane → AI provider

All AI calls happen in the DSH Host using the user's current default model selection and the DSH `llm` service. No API keys are handled by this plugin. Calls are on-demand: triage button, batch-ordering during smart aggregation when consent is valid, and the explicit **AI suggest expansion** button. There is no background AI call.

### C1. Triage evidence (`smart-audit-ai-evidence/v1`)

Built by `buildAiEvidence()`: OS id/pretty name/version, kernel/arch, CPU count, memory total, load, package/upgradable counts, up to 40 listening port numbers, up to 20 runtimes (product/name/version, managed flag), up to 30 components (name/version/ecosystem/kind), installed optional tool names, up to 25 open non-info findings (index, severity, category, engine, redacted title, CVE, package, installed/fixed version, neutral remediation kind/manager, redacted guidance/reason), aggregate counts. Excluded: hostnames/aliases, addresses, usernames, paths, raw evidence/logs, acknowledged and info findings, notes.

### C2. Batch-ordering candidates

For smart batch plans only: anonymized node label (`节点1`…), plan kind/manager, sanitized source package or `system-hardening`, package change count, number of findings, highest severity, KEV flag, max EPSS, reboot hint. No package IPs/hosts.

### C3. Policy suggestion (`smart-audit-ai-policy/v1`)

Built by `buildPolicySuggestionEvidence()` only when the user clicks **AI suggest expansion**:
- `node.os.{id, versionId}`
- `node.platform.{id, family, manager, vulnCoverage}`
- `discovered.componentCount`
- `discovered.components[]`: name, version, ecosystem, kind (no path/source path)
- `discovered.services[]`: known service id/label/category, ports as numbers, process names (no bind addresses)
- `discovered.componentTargets[]`: ecosystem, policyId, count, enabled, coverage, manifest **basenames**, bounded component sample
- `gaps[]`: coverage gap strings (redacted)
- `builtinPolicies[]`: id, title, level, category, enabled, overridden (built-in catalog)
- `allowedPolicyIds[]`

Never sent: host alias/hostname, IPv4/IPv6 addresses, usernames, filesystem paths, raw logs/config, environment values, account details, authorized keys, finding evidence, policy notes, secrets. The returned draft may only reference IDs in `allowedPolicyIds`; classifications are advisory text. Applying a draft is a separate local RPC (`ai.policyDraft.apply`) triggered by the user; it only writes boolean policy overrides and may trigger a Standard scan.

## Redaction helpers

`lib/redact.js` exports `redactText(value, max)` (alias `sanitizeAiText` in `lib/ai.js`) and `clipText`. It replaces:

- `http(s)://…` → `[URL]`
- e-mail addresses → `[EMAIL]`
- IPv4 and IPv6 literals → `[IP]`
- Bearer tokens, JWT-like strings → `[TOKEN]`
- `password|passwd|pwd|secret|token|api_key|authorization|cookie` assignments → `[SECRET]`
- absolute paths under `/etc /var /home /root /opt /srv /usr /tmp /proc /run /boot /dev /mnt /media /lib /bin /sbin` → `[PATH]`

Callers must still construct outbound payloads from explicit whitelists: redaction of arbitrary text is a defence in depth, not the primary control.

## Exports / clipboard / logs

- 0.4.0 ships no report export/clipboard feature. If one is added it must default to the **outbound-safe** redaction level; exporting local full data must be an explicit opt-in and must never include raw logs, configuration contents or credentials. Any copied/displayed value stays local and follows the same secret redaction rule.
- Server/plugin logs must not print secrets, AI payload bodies or raw logs. Error messages shown locally may include bounded SSH/Tool output tails; these are never sent to AI providers.

## Canary & regression coverage

- `test/platform.test.mjs`: redaction of URLs/credentials/paths/e-mails/IPs/JWTs.
- `test/ai_policy.test.mjs`: policy-suggestion payload must not contain a planted hostname, internal IP, component path or raw config key; mock-model round trip asserts only allowlisted policy IDs and boolean toggles can be applied; applied overrides feed module resolution; failures never leave a pending draft.
- Existing `test/ai_p1.test.mjs`: triage evidence excludes raw logs, paths, hostnames, IPs, acknowledged/info findings.
- `test/component_policy.test.mjs`, `test/policies.test.mjs`, `test/rpm_dnf.test.mjs`, `test/tier2_apk_suse.test.mjs`, `test/os_eol.test.mjs` cover the new coverage/data-source paths.

## Consent version

`AI_NOTICE_VERSION` was bumped from 1 to 2 because the optional policy-suggestion call sends component/service summary fields and the built-in policy catalog. Existing consent records (version 1) become invalid and the user is asked to re-confirm in the AI settings/consent panel before any AI action. The consent notice text (zh/en in `lib/client.js`) lists the data sent and remains per model provider; switching providers requires re-confirmation.
