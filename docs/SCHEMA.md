# DSH 智巡（DSH Smart Audit）data contracts (standardization)

Status: public contract for `0.4.0`. Stable IDs are part of the compatibility promise: historical findings, known acknowledgements, remediation plans and future compliance mappings reference them. Bump `POLICY_LIBRARY_VERSION` (or a policy's `version`) when semantics change; never recycle IDs for different checks.

## 1. Finding (normalized)

Every finding returned by a scan carries the legacy fields (`id`, `fingerprint`, `engine`, `category`, `severity`, `title`, `detail`, `evidence`, `links`, `firstSeenAt`, `lastSeenAt`, `isNew`, `acknowledged`) plus the standardized fields below:

| Field | Type | Meaning |
| --- | --- | --- |
| `policyId` | string \| null | Stable policy/check ID from the built-in policy library (table below). Unknown engines keep `null`. |
| `policyVersion` | number | Version of that policy's rule definition. |
| `level` | `required` \| `recommended` | Default treatment: required = default baseline; recommended = visible hardening advice that can be turned off per node. |
| `remediationClass` | `auto-apt` \| `auto-dnf` \| `auto-apk` \| `auto-sysctl` \| `manual` | Whether the finding can produce an approve-first automated plan, and through which backend. |
| `remediation` | object | See §2. |
| `component` | object? | Present for `osv-components` findings: `{ name, version, ecosystem, kind, path? }` (`path` is local control-plane data and is never sent to AI providers). |
| `cve`, `advisoryId` | string? / null | `cve` only for real CVE IDs; RHSA/RLSA/ALSA/OSV advisory IDs go to `advisoryId`. |
| `kev`, `epss`, `severityBasis`, `severityEstimated`, `cvssVector` | | Risk annotations; `severityBasis` explains where the severity came from. |

Stable fingerprint families (never reuse across engines):

- OS advisories: `osv-ubuntu|...`, `debsecan|...`, `rpm-advisory|<binary>|<advisoryId>|<fixedVersion>`, `alpine|<pkg>|<advisoryId>`.
- Update-only/fallback: `osv-update|...`, `rpm-update|...`, `suse-update|...`, `alpine-update|...`.
- Components: `component|<ecosystem>|<name>|<version>|<cve-or-id>`.
- Lifecycle: `lifecycle|<product>|<cycle>|eol|eol-soon|patch-lag`.
- Baseline: `policy|ssh|empty-password`, `policy|ssh|root-login`, `policy|ssh|password-auth`, `policy|ssh|x11-forwarding`, `policy|accounts|empty-password`, `policy|accounts|nonroot-uid0`, `policy|firewall`, `policy|exposed|<port>|<process>`.
- Existing sysctl (`config|sysctl|<key>`), Lynis (`lynis|warning|...`, `lynis|suggestion|...`), login, web, YARA and rkhunter fingerprints are unchanged.

## 2. Remediation (neutral schema)

```jsonc
// package-based (OS updates)
{ "kind": "package", "manager": "apt" | "dnf" | "apk", "sourcePackage": "openssl",
  "binaryPackages": ["openssl"], "fixedVersion": "3.0.7-28.el9_4", "guidance": { /* optional */ } }

// reversible kernel/network hardening
{ "kind": "sysctl", "setting": "kernel.kptr_restrict", "current": "0", "desired": "1" }

// manual guidance (components, SSH/firewall/accounts baseline, EOL, attack evidence, read-only Tier 2)
{ "kind": "manual", "reason": "...", "guidance": { "summary": "...", "steps": ["..."] } }
```

- `kind: 'apt'` is the legacy alpha spelling; on load it is migrated to `{ kind: 'package', manager: 'apt' }` (`meta.remediationSchema = 2`). Readers keep accepting both (`lib/remediation-schema.js`).
- No automatic rollback for package upgrades: plans record a backup path and manual rollback guidance only. sysctl plans remain reversible.
- SUSE/openSUSE (Tier 2, read-only in 0.4.0) findings use `kind: 'manual'` with `manager` omitted; the platform reports `capabilities.packageRemediation = false`.

### Plan record

`plan.kind` is `'package' | 'sysctl'`; package plans carry `manager`. `changes[]` entries are `{ name, from, to }` plus optional `arch` (RPM NEVRA pinning). `pins[]` is `name=version` for apt and `name-epoch:version-release.arch` for dnf. Package plans may carry `newPackages[]` = `{ name, to, arch? }` for versioned companion dependencies that the upgrade will newly install (same package family / target version stem as an installed or upgraded package; max 20, no removals). New packages are not pinned in `pins`/`changes`; approval re-simulates and requires the `newPackages` set to match. `commandPreview`, `impact`, `rollback` (which mentions new packages), `backupPath` and verification fields are otherwise unchanged. Legacy plans with `kind: 'apt'` are normalized on load.

## 3. Component & coverage

Component entry (facts/components): `{ name, version, ecosystem, kind, source, path? }`, deduplicated by `ecosystem|name|version|kind`; bounded by `COMPONENT_MAX_DIRS`, `COMPONENT_MAX_SECONDS`, `max_manifest_files=300`, `max_lock_components=2500`.

| kind | source | ecosystem | version source |
| --- | --- | --- | --- |
| `npm-package` | package.json / package-lock.json | npm | manifest / lock |
| `python-package` | requirements.txt | PyPI | pinned `==` only |
| `php-package` | composer.lock (`packages`, `packages-dev`) | Packagist | lock (leading `v` stripped) |
| `go-module` | go.mod (`require` single and block) | Go | go.mod |
| `ruby-gem` | Gemfile.lock (`GEM/specs`) | RubyGems | lock |
| `dotnet-package` | `*.deps.json` (`libraries`) | NuGet | key `name/version` |
| `java-jar` / `java-war` / `java-library` | JAR/WAR/ZIP scan | Maven | archive metadata (existing) |
| `application` | installed binary probes | null | binary version output (existing) |

`facts.discovery` adds `manifestSources` (basenames only). `snapshot.policyCoverage` is produced by the declarative coverage engine (`lib/policy-engine.js`) and contains:

- `componentTargets[]`: `{ policyId, ecosystem, ecosystemLabel, level, enabled, count, sources, sample, coverage: 'osv'|'disabled', reason }`
- `ecosystems[]`: enabled + OSV-supported ecosystems actually queried
- `unsupportedEcosystems[]`: discovered ecosystems without a data source (never guessed into CVE findings)
- `detectedServices[]`: from listening ports only (`{ id, label, category, ports, processes, evidence }`)
- `policies[]`: `{ id, title, version, level, category, enabled, overridden, source, description }`
- `gaps[]`, `componentCount`, `version` (= `POLICY_LIBRARY_VERSION`)

## 4. Built-in policy library (v1.0.0)

All definitions live in `lib/policies.js`. `refs` is reserved for future CIS/NIST/等保 mappings and is empty in 0.4.0.

| Policy ID | Level | Category | Engines / ecosystem | Remediation class |
| --- | --- | --- | --- | --- |
| `base.os-updates` | required | vulnerability | osv, debsecan, rpm, suse, alpine, lifecycle | auto-apt / auto-dnf / auto-apk (mixed) |
| `base.component-cve` | required | vulnerability | osv-components (fallback for unknown ecosystem) | manual |
| `base.runtime-eol` | required | vulnerability | lifecycle (OS + runtimes) | manual |
| `base.sysctl` | required | configuration | config | auto-sysctl |
| `base.ssh-empty-password` | required | baseline | policy (`ssh-empty-password`) | manual |
| `base.ssh-root-login` | required | baseline | policy (`ssh-root-login`) | manual |
| `base.accounts-weak` | required | baseline | policy (`accounts-weak`) | manual |
| `base.ssh-password-auth` | recommended | hardening | policy (`ssh-password-auth`) | manual |
| `base.ssh-x11-forwarding` | recommended | hardening | policy (`ssh-x11-forwarding`) | manual |
| `base.firewall` | recommended | hardening | policy (`firewall`) | manual |
| `base.exposed-services` | recommended | hardening | policy (`exposed-services`) | manual |
| `base.lynis` | recommended | baseline | lynis | manual |
| `comp.npm`, `comp.pypi`, `comp.maven`, `comp.php`, `comp.go`, `comp.ruby`, `comp.dotnet` | required | vulnerability | osv-components for their ecosystem | manual |
| `detect.login-anomaly`, `detect.web-attack`, `detect.malware-yara`, `detect.malware-rkhunter` | required | attack/malware detection | login, web, yara, rkhunter | manual |

Overrides: `state.policyOverrides` (global) and `node.policyOverrides` (per node) map `policyId -> boolean | 'auto' | 'on' | 'off'`; node wins over global. `policies.save` validates IDs and values. Policies are declarative only: no scripts, no remote subscription, no arbitrary URLs. Component ecosystem coverage is derived from discovery facts and these policies; `detectedServices` are informational clues, not a data source for CVE assertions.

## 5. Persisted state (schema additions)

`state.json` version stays `1`; migrations are idempotent in `SmartAuditService.init()`:

- `state.meta.remediationSchema = 2` (legacy findings/plans normalized).
- `state.settings.defaultEnrollAliases: string[]` — public default `[]`; local configuration only, validated by `settings.save` (max 64 aliases, `^[A-Za-z0-9][A-Za-z0-9._@-]*$`; a probe rejects non-Linux/unsupported hosts).
- `state.policyOverrides: Record<policyId, boolean | 'auto'|'on'|'off'>`; `node.policyOverrides` likewise.
- `node.aiPolicyDraft`: `null` or `{ id, status: 'pending'|'applied', createdAt, basedOnCollectedAt, model, provider?/model, usage, promptVersion, noticeVersion, summary, classifications[], policyChanges[], notes[], appliedAt?, appliedChanges[] }`. Only `ai.policyDraft.apply` writes `node.policyOverrides`; `ai.policyDraft.dismiss` clears the draft.
- `node.snapshot.platform` and `node.snapshot.policyCoverage` are attached on each successful scan; `overview.nodes[].platform` falls back to the last preflight platform.
- `platform.capabilities` / `platform.remediation` are rebuilt at read time from the implementation sets in `lib/platform.js`; a capability is `true` only when the backend exists in this build.

## 6. AI payload schemas (outbound; see DATA_FLOWS.md)

- Triage / batch ordering: existing sanitized evidence (`smart-audit-ai-evidence/v1`) plus `remediationManager` alongside `remediationKind`; findings titles are redacted via `lib/redact.js`.
- Policy suggestion (`smart-audit-ai-policy/v1`): `node.os.{id,versionId}`, `node.platform.{id,family,manager,vulnCoverage}`, `discovered.{componentCount, components[{name,version,ecosystem,kind}], services[{id,label,category,ports,processes}], componentTargets[...], detectedServiceCount}`, `gaps[]`, `builtinPolicies[{id,title,level,category,enabled,overridden}]`, `allowedPolicyIds[]`. No hostnames, aliases, IPs, usernames, paths, raw logs/config or secrets.
- Model output is normalized before use: `normalizeAiResult` (triage), `normalizeBatchAdvice` (ordering), `normalizePolicyDraft` (only IDs from `allowedPolicyIds`, boolean `enabled`, max 8 classifications / 6 policy changes / 4 notes, length caps). Invalid items are dropped; invalid JSON is retried once, then fails without changing state.

## 7. Versioning

- Plugin version: `0.4.0` (package.json). Snapshot schema: `4`; remediation schema: `2`; policy library: `1.0.0`; AI notice version: `2`; AI prompt versions: triage `2` (unchanged), policy suggestion `1`.
- Adding a new ecosystem: add a policy definition with stable `comp.<slug>` ID, a manifest reader in `scripts/collect.py`, an entry in `OSV_COMPONENT_ECOSYSTEMS` (only after validating OSV coverage), and tests. No scanner rewrite required.
