# Changelog

All notable changes to the **OCAudit Security Scanner** OpenCart extension are documented here in plain language for store owners and developers.

---

## [1.0.2] - 2026-12-30

### Security
- **Fixed Deep Scan report `line_start` escaping (XSS hardening):** Normalized and escaped `line_start` as a non-negative integer across `ui/src/report-view.js` and `ui/src/index.js` so untrusted API values can never inject HTML into OpenCart Admin.
- **Client-side secret scanning, redaction, and pre-upload file preview for Deep Source Scans:** Expanded `ExtensionPackager` filename exclusions to block key and service-account JSONs (`*-key.json`, `*adminsdk*.json`, `*firebase*.json`, `*oauth*.json`, etc.), added client-side content inspection that skips PEM private keys and service-account key blobs under any filename and redacts hardcoded provider keys/tokens/passwords in-place while preserving line numbers, and added a pre-upload file list preview inside the Deep Scan modal.
- **Closed `ocaudit` filename evasion in malware & extension scans:** Removed blanket `ocaudit` substring exclusions from `StoreFactsCollector` webshell detection, `ExtensionManifestCollector`, and `ExtensionPackager` (replacing self-exclusions with exact canonical plugin path matching in `EnvironmentContext::isOwnPluginFile()` and removing OCMOD/VQMod self-skips).
- **Enforced admin `modify` permission on scan execution and Deep Scan reports:** `AjaxDispatcher` now requires `POST` + `modify` permission for `scan_step` and requires `modify` permission for `get_source_scan`, `list_source_scans`, and `source_scan_targets`, preventing view-only admin staff from running scans or reading proof-of-concept exploit details.
- **Restricted update `download_url` and `release_notes_url` to HTTPS trusted hosts:** Added `ApiClient::isTrustedReleaseUrl()` and client-side `safeReleaseUrl()` allowing only `https://github.com/ocaudit/ocaudit-extension/...` and `https://opencartaudit.com` / `https://extension.opencartaudit.com`.

### Changed
- **Improved data-handling transparency:** Clarified `README.md` regarding local aggregate `COUNT` queries on `oc_customer` and `oc_customer_login` (zero personal records read or transmitted) and added an explicit data disclosure note under **Start Scan** in OpenCart Admin.

Thanks to [@Khnaz35](https://github.com/Khnaz35) for responsibly reporting these findings in [#1](https://github.com/ocaudit/ocaudit-extension/issues/1).

---

## [1.0.1] - 2026-12-29

### Added
- **1-Click No-Email 7-Day Free Trial:** Start your 7-day free trial (unlocking all Critical & High findings and 3 Deep Source Code Scans) in a single click directly inside OpenCart Admin without entering an email address or credit card.
- **Automatic finding unlock after trial activation:** When you activate the free trial while Critical or High findings are locked on your store audit, OCAudit automatically refreshes the scan so full remediation steps appear immediately.

### Changed
- **Streamlined plan modal:** Selecting the 7-Day Free Trial inside the plan comparison dialog now hides billing inputs and activates in one click; paid Pro and Agency plans continue to use standard invoicing.
- **Optional email in `start_trial` API flow:** `ApiClient::createTrialOrder()` now sends the store domain automatically so domain-bound trials activate cleanly without requiring an email address, while preserving backward compatibility when an email is provided.

---

## [1.0.0] - 2026-12-05

### Added
- **Full OpenCart 1.5, 2.3, 3.0, and 4.x support (PHP 7.1–8.5):** Dedicated native packages built for every major OpenCart generation with zero core file modifications:
  - OpenCart 4.x (`ocaudit.ocmod.zip`, native Bootstrap 5 UI & admin sidebar shortcut across `4.0.x` and `4.1.x`)
  - OpenCart 3.0.x (`ocaudit-oc3.ocmod.zip`, native Bootstrap 3 UI & admin sidebar shortcut)
  - OpenCart 2.3.x (`ocaudit-oc23.ocmod.zip`, native Bootstrap 3 UI & admin sidebar shortcut)
  - OpenCart 1.5.x (`ocaudit-oc15.zip`, native classic admin UI)
- **One-click Store Security Audit:** Evaluates store configuration, server hardening, session cookie protection, active themes/OCMOD/VQMod skimmer indicators, upload security, OpenCart core advisories, and installed extensions with a 0–100 Security Score and step-by-step fix instructions.
- **Deep Source Code Scan with plain-language reports:** Select third-party modules, themes, payment gateways, OCMODs, or VQMods directly from an extension table to run deep background security analysis with business-impact explanations, exact code locations, ready-to-apply fix patches, and scan history deletion.
- **Native side-by-side plan selector & in-admin checkout:** Compare Free Trial, Pro, and Agency plans side by side with a Monthly/Yearly toggle, automatic annual savings calculation, and instant invoice checkout directly inside OpenCart Admin.
- **Security & privacy hardening:** PHP-guarded cache files (`<?php exit; ?>`), isolated `0700` temporary cache fallback, `0600` temporary scan archives with automatic shutdown and stale-file cleanup, `POST`-enforced state-changing AJAX endpoints, non-destructive `install()` preserving existing license keys, explicit escaping across all Twig and PHP templates, and TLS 1.2+ / SSRF safeguards in `ApiClient`.
- **Branch-aware update notifications:** Checks for new releases matching your OpenCart version and links directly to the matching package without overwriting store files automatically.
- **Automated PHP & JS test suites:** Includes zero-dependency PHP `7.1–8.5` unit tests (`npm run test:php`), JS UI tests (`npm test`), and reproducible multi-version ZIP builds (`npm run build`).
