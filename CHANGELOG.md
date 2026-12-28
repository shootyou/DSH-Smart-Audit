# Changelog

## 0.4.6 (2026-12-28)

### Changed

- DSH 0.4 compatibility: `engines.dsh` is now `^0.3.0-rc.4 || ^0.4.0-rc.1`; the bundle loads and its Host row and Client slots activate on DSH 0.4.0-rc.1.
- Reviewed the DSH v0.4.0-alpha.1–alpha.3 upgrade notes against the plugin surfaces: the exact Fetch route registration (`connection.fetch.register`), `agentDefaultModel.currentSelection`, LLM `prepareCall`/`stream`, and the `main` / `plugins.bundle.config` / `sidebar.panellist` slots remain compatible. No behavioral code changes were required.
- README installation references updated to v0.4.6.
- README adds the DSH Plugin Hub listing authorization statement (Chinese and English).

## 0.4.5 (2026-12-26)

### Changed

- npm dual-use content declaration: `package.json` now declares `"contentPolicy": { "class": "dual-use" }` and the published package includes a root `DISCLOSURE` file describing the security-relevant capabilities, intended legitimate use, and safety controls.
- `DISCLOSURE` is part of `files`; original code remains MIT, third-party YARA rules remain GPL-2.0 (see `NOTICE`).
- Added `README.en.md` with a top-of-page language switch between Chinese and English, and added explicit GitHub Release/tarball installation commands while npm review is pending.
- Test suite: 80/80 passing; presentation metadata checks cover the dual-use declaration.

## 0.4.4 (2026-12-26)

Complete package/codebase rename from the former Server Ctrl identity to DSH Smart Audit, with compatibility migration for existing installs and stored data.

### Changed

- Repository folder renamed `Server-Ctrl` → `dsh-smart-audit`; npm/package name `dsh-server-ctrl` → `dsh-smart-audit`; plugin/bundle entry id `server-ctrl` → `smart-audit`; `cordis.patch.yml` name updated.
- Client module id/namespace/style id, Host RPC route (`/api/smart-audit/rpc`), service class (`SmartAuditService`), UI page component, AI prompt/evidence schema identifiers, data env vars (`SMART_AUDIT_DATA_DIR`, `SMART_AUDIT_COMPONENT_ROOTS`), node script markers/log prefixes and backup directories (`/var/backups/smart-audit/...`) renamed consistently. Package version 0.4.4.
- Existing local data directory `$DSH_HOME/server-ctrl` is migrated once to `$DSH_HOME/smart-audit` on first start when the new directory has no state yet; nodes, snapshots, plans, batches and acknowledgements are preserved. Legacy data/component env vars remain accepted as fallbacks.
- Sysctl file for new hardening plans is `/etc/sysctl.d/99-smart-audit-hardening.conf`; rollback supports already-applied legacy `/etc/sysctl.d/99-server-ctrl-hardening.conf` files and legacy backup directories. Pre-apply plans' stored rollback path is updated on load; applied plan history keeps its real backup path.
- Test suite: 80/80 passing (migration coverage added; presentation checks updated for the new package/plugin identifiers).

## 0.4.3 (2026-12-26)

Release presentation / plugin detail page preparation.

### Changed

- Display name updated to **DSH 智巡 / DSH Smart Audit** in plugin metadata and workbench header (internal package/plugin ids were renamed in 0.4.4).
- Plugin detail page now uses localized `meta.detail` documents (`docs/DETAIL.md`, `docs/DETAIL.zh.md`) with a single original, text-free feature illustration (`docs/preview.svg`), instead of the long development README fallback.
- `locale/zh.json` and `locale/en.json` carry rewritten user-facing titles and descriptions (capability, where to open, AI data boundary, no-resident-agent, supported hosts, limitations).
- README rewritten as a concise public introduction: clean sanitized demo screenshot (`docs/screenshots/home-demo.png`, synthetic data only), features, quick start, support tiers, privacy/AI boundaries, limitations. Removed release-history, internal test hosts, measured internal timings and bug post-mortems from the public README.
- npm/package `files` excludes ROADMAP.md and CHANGELOG.md; `docs` (detail documents, illustration, demo screenshot, schema/data-flow docs), locale and icon are included.

### Tests

- Added `test/presentation.test.mjs` guarding plugin metadata, localized detail documents, illustration constraints and absence of internal host aliases in public-facing copy. Full suite: 78/78 passing.

## 0.4.2 (2026-12-26)

Fix: legitimate upgrade dependency installs (notably Linux kernel meta upgrades) are no longer blocked, and blocked plans get a one-click re-plan flow.

### Fixed

- **apt/dnf/apk upgrade analysis now accepts versioned companion dependencies** required by an approved upgrade when they belong to the same package family as an installed/upgraded package (e.g. `linux-generic`/`linux-image-generic`/`linux-headers-generic` → new ABI packages `linux-image-6.8.0-163-generic`, `linux-modules-6.8.0-163-generic`, `linux-modules-extra-6.8.0-163-generic`, `linux-headers-6.8.0-163`, `linux-headers-6.8.0-163-generic`). Unrelated new packages, removals/obsoletes and sets larger than 20 new dependencies remain blocked for explicit human review. New packages are listed in the plan separately from pinned in-place upgrades; approval re-simulates and rejects the plan as stale if the new-dependency set changed.
- Plan records now store `newPackages` and show them in the expanded plan; the rollback notes mention them. Re-planning the blocked kernel plan using the real Ubuntu 24.04 apt simulation (on a state copy) now produces a `planned` 93-CVE plan with 5 in-place upgrades + 5 declared new dependencies.
- **Blocked-plan guidance & recovery**: unsupported/stale/expired plans now show a `重新生成方案 / Regenerate plan` button (new RPC `remediation.replan`) that re-simulates the original finding; the unsupported hint now tells the operator the server was not changed, to try re-plan first, and how to proceed manually if still blocked.

### Tests

- Added `test/upgrade_newdeps.test.mjs` covering kernel companion allowance, unrelated-new-package rejection, removals and the 20-package cap. Full suite: 75/75 passing.

## 0.4.1 (2026-12-26)

Product/UX pass on list density and node-detail information architecture.

### Changed

- **Node detail restructured (less clutter, no duplicate sections)**: tabs are now `概览 / 安全基线与日志 / 组件与暴露面 / 扫描与设置`. The old standalone "Web 与 Java 运行时" section is gone; components and runtimes render in one **已部署组件与运行时** table (with category, ecosystem/product, coverage mode and location). System services fold under **监听端口与服务**, and the ports table now shows the identified service next to each listening port.
- **Clearer separation of assets vs. scanning controls**: the exposure tab only answers "what is deployed and how is it covered" (platform/coverage strip, ecosystem coverage chips, gaps, unified inventory, ports/services, AI expansion suggestion). Coverage-policy switches, scope notes, schedule and scan modules moved to **扫描与设置**. Baseline score/engine status moved from Overview to **安全基线与日志**; raw `sshd -T` settings are collapsed by default. Overview resource tiles were reduced (OS/package count moved into the section subtitle) and risk counts now sit beside Priority findings.
- **Jobs page pagination**: 10/20/50/100 per page, page-size selector, "showing x of y" count, filter resets page. Backend job retention raised from 80 to 200 and overview now returns the full retained history instead of truncating at 30, so older tasks stay reachable.
- **Overview node pagination**: node grid pages at 12/24/48/96 per page with count and pager; existing cards/actions unchanged. Candidates and default-enrolment settings remain below.

### Tests

- Added `test/ui_pagination.test.mjs` (overview returns full retained job history for pagination). Full suite: 73/73 passing.

## 0.4.0 (2026-12-26)

Linux mainstream distribution adaptation, dynamic component coverage and standardization release. Full details: README "0.4.0 — release summary", `ROADMAP.md`, `docs/SCHEMA.md`, `docs/DATA_FLOWS.md`.

### Added

- Platform layer (`lib/platform.js`): os-release detection, support tiers (Tier 1: Ubuntu 22.04/24.04/26.04 LTS, Debian 12/13, RHEL-compatible 9/10; Tier 2: RHEL 8 family, CentOS Stream 9/10, Fedora, SUSE/openSUSE, Alpine, openEuler, Anolis, Kylin V10, UOS/Deepin; others and Windows/macOS/BSD explicitly unsupported), capability reporting and read-only enrolment preflight.
- RHEL-family chain: rpm/dnf facts collection, OSV Red Hat/Rocky/AlmaLinux advisory matching with local rpmvercmp applicability, security-advisory filtering, update-only fallback for non-advisory distros, dnf simulation/apply backend with NEVRA pins, rpm-state backup and needs-restarting support, Python-first dnf Prepare without adding EPEL.
- Alpine chain: apk inventory/upgrades, OSV Alpine advisory matching with apk version comparison, `apk upgrade --simulate` parser, apk apply with DB/world backup, Prepare installing python3/bash/iproute2 and best-effort tools, OpenRC running-service fallback.
- SUSE/openSUSE Tier 2 read-only coverage with available-update hints (no automatic zypper remediation in 0.4.0).
- OS release EOL / near-EOL findings via endoflife.date merged into the lifecycle engine.
- Component discovery expansion: `composer.lock` (Packagist), `go.mod` (Go), `Gemfile.lock` (RubyGems), `*.deps.json` (NuGet); existing Maven/npm/PyPI kept; `facts.discovery.manifestSources`.
- Declarative coverage policy library (`lib/policies.js`, `lib/policy-engine.js`): stable policy IDs (`base.*`, `comp.*`, `detect.*`), levels required/recommended, remediation classes, per-node/global overrides (`policies.save`), dynamic ecosystem coverage, unsupported-ecosystem gaps, service hints from listening ports.
- Built-in security baseline policy pack v1 (read-only): required — OS/component vulnerabilities, EOL, sysctl allowlist, SSH empty-password/root-login, empty-password and non-root UID 0 accounts; recommended — SSH password authentication/X11 forwarding, missing active host firewall, high-risk services exposed on wildcard addresses, Lynis. SSH/firewall/account items are manual guidance only.
- Unified redaction module `lib/redact.js`; AI notice version 2 and updated zh/en notice; `docs/DATA_FLOWS.md`.
- AI expansion suggestions: redacted `smart-audit-ai-policy/v1` payload, strict `normalizePolicyDraft`, pending draft preview, explicit apply/dismiss, applied overrides trigger a Standard rescan; advisory-only component classifications. On-demand only.
- Workbench: coverage policy panel in node detail (platform, services, ecosystem targets, gaps, per-node policy switches, AI draft review), platform badge in node header, local "Hosts enrolled by default" editor.
- Schema documentation `docs/SCHEMA.md` and tests: platform/policies/component policy/AI policy/RPM-DNF/Tier 2 APK-SUSE/OS EOL suites (72 tests).

### Changed

- Neutral remediation schema: `kind: 'package'` + `manager` (apt/dnf/apk); legacy `kind: 'apt'` findings and plans are migrated idempotently on load (`meta.remediationSchema = 2`); frontend/backend readers keep legacy compatibility; findings summary, batch/smart grouping, AI candidates updated.
- Default enrolment: hard-coded personal seed aliases removed from public defaults; `state.settings.defaultEnrollAliases` (local, validated via `settings.save`, max 64) with preflight filtering; existing enrolled nodes preserved.
- Adaptive modules use platform capabilities; unsupported distributions get facts-only coverage with explicit reasons; `vuln` may be skipped (not errored) when no OS engine is available.
- Node scripts made Python 3.6 compatible (subprocess arguments and manual ISO timestamp parsing) for RHEL 8 Tier 2.
- `facts.accounts` additionally reports `emptyPasswordAccounts` and `uidZeroNonRootAccounts` (names kept local).

### Fixed / hardened

- Package plan generation/approval rejects unsupported managers instead of silently treating them as apt.
- Package name validation accepts RPM-style uppercase names while still rejecting shell metacharacters; dnf/apk pins/specs are strictly validated.
- AI evidence titles/fields now pass through the central redactor; AI policy payload canaries ensure no hostname/path/internal IP leakage.
- DNS/OS lifecycle failures do not break a scan; unavailable engines are reported honestly.

### Known limitations

- Real-host smoke for RHEL/Rocky/Alma/Fedora/SUSE/Alpine could not be run in the development environment (no VM/container tooling or hosts available); covered by fixture tests and live OSV API schema probing. Validate on target VMs before production use.
- SUSE/openSUSE automatic remediation is read-only (available-update hints) in 0.4.0.
- Fedora/CentOS Stream/openEuler/Anolis/Kylin report available-update hints rather than per-CVE advisories; UOS/Deepin have no OS vulnerability engine yet.
- Windows/macOS/BSD managed nodes are out of scope; non-Linux targets are rejected at preflight.
- Backend notices remain Chinese-only; report export/clipboard is not shipped (future exports must default to outbound-safe redaction).
- Multi-distro VM smoke and real-host validation remain release-checklist items for the user's environment.

### Earlier 0.4.0 alphas

- 0.4.0-alpha.11: remediation page reduced to two tabs (work vs history), auto tab-switching removed, progress shown on cards/spotlight.
- 0.4.0-alpha.10: staged remediation page with top spotlight, history filters/pagination, 20-group batch cap.
- 0.4.0-alpha.9: AI-assisted smart batching (AI order advice only, deterministic fallback), in-place dependency upgrades allowed and pinned, krb5 visibility fixes.
- 0.4.0-alpha.2–.8: workbench UX refinements, AI settings dialog, findings pagination/archiving/selection, AI JSON truncation fix (8192 max tokens), single-expansion batch rendering, dependency variants fixes.
