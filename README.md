# OCAudit for OpenCart 1.5.6, 2.3, 3.0 and 4.x

**[Download the free extension](https://opencartaudit.com/#download)** · **[OpenCart Marketplace](https://www.opencart.com/index.php?route=marketplace/extension/info&extension_id=52590)** · [Release files and checksums](https://github.com/ocaudit/ocaudit-extension/releases/latest)

After a store migration, can PHP still write to your configuration files? Is storage outside the public web root? OCAudit checks these settings and lists installed extensions, OCMODs and VQMods inside OpenCart Admin.

The MIT-licensed extension runs a **free standard audit** on one store without an OCAudit account, payment card or core file edits. The standard audit sends your store domain, OpenCart/PHP versions, security configuration metadata, extension identifiers and file hashes to the OCAudit API for evaluation.

An optional **7-day trial** includes 3 Deep Source Code Scans and all Critical & High vulnerability fixes. Activate it in 1 click directly inside OpenCart Admin without an email address or payment card. Starting a Deep Source Code Scan uploads the selected extension code for remote analysis. Only submit code you have permission to share.

## Download for Your OpenCart Version

Choose the packaged ZIP below. GitHub’s automatic **Source code** archives are for development.

| OpenCart Version | Package to Download | How to Install |
| --- | --- | --- |
| **OpenCart 4.x** (`4.0.2+`, `4.1.x`) | `ocaudit.ocmod.zip` | **Extensions → Installer** → Upload & click **Install**, then **Extensions → Extensions → Modules → OCAudit Security Scanner → Install** |
| **OpenCart 3.0.x** | `ocaudit-oc3.ocmod.zip` | **Extensions → Installer** → Upload, then **Extensions → Extensions → Modules → OCAudit Security Scanner → Install** |
| **OpenCart 2.3.x** | `ocaudit-oc23.ocmod.zip` | **Extensions → Extension Installer** → Upload, then **Extensions → Extensions → Modules → OCAudit Security Scanner → Install** |
| **OpenCart 1.5.x** (`1.5.6.x`) | `ocaudit-oc15.zip` | Extract `upload/` into your store root (if you renamed `admin/`, copy `upload/admin/` there), then **Extensions → Modules → OCAudit Security Scanner → Install** |

**Requirements:** PHP `7.1` – `8.5` with `curl` enabled (`zip` required for Deep Source Scans). OpenCart 4.x itself requires PHP 8.0+.

After installing:
- On **OpenCart 2.3, 3.0, and 4.x**, open **OCAudit** from the left admin menu and click **Start Scan**.
- On **OpenCart 1.5**, go to **Extensions → Modules → OCAudit Security Scanner → Edit** and click **Start Scan**.

No OpenCart core files are modified on any version. See the [changelog](./CHANGELOG.md) for release notes.

![OCAudit dashboard in OpenCart Admin showing an example report on the Pro plan](docs/screenshots/dashboard.png)

---

## What It Checks

- **Store configuration & hardening:** Flags common risks such as writable `config.php` files, default `/admin` paths, exposed `storage/` directories inside webroot, weak `OCSESSID`/`PHPSESSID` cookie flags, open debug/error output (`error_display`), and missing login protection.
- **Malware & database persistence indicators:** Checks for suspicious PHP files in writable upload/media directories, dangerous `.htaccess` or `.user.ini` overrides, and database-level template or script injection indicators (`oc_theme`, OCMODs, and VQMods).
- **OpenCart core & extensions:** Identifies outdated OpenCart versions and known security advisories in installed extensions, payment gateways, themes, and modifications, with concrete remediation steps.
- **Deep Source Code Scan (Trial / Pro / Agency):** Inspects the PHP and template code of your third-party extensions, OCMODs, and VQMods in an isolated scanning environment for SQL injection, arbitrary file upload, remote code execution, Twig SSTI, auth bypass, and hidden backdoors.

Want a quick external check before installing anything? Run the **[free external OpenCart web scanner](https://opencartaudit.com/scanner/)** to check exposed paths, security headers, and public artifacts on any store URL.

![Deep Source Scan extension selector modal](docs/screenshots/deep-scan.png)

---

## Plans

You can run a standard audit right away for free, or start a trial / upgrade directly inside OpenCart Admin. Plans and pricing load live from the OCAudit API (`GET /v1/plans`), so current tiers and allowances always show up in your admin panel without needing an extension update.

| Feature | Free | 7-Day Free Trial | Pro (1-Year License) | Agency (1-Year License) |
| --- | :---: | :---: | :---: | :---: |
| Price | $0 | $0 (7 days, no card) | $49 / year<br>(one-time, no auto-renewal) | $199 / year<br>(one-time, no auto-renewal) |
| Store & server configuration audit | Yes | Yes | Yes | Yes |
| Low & Medium vulnerability findings | Yes | Yes | Yes | Yes |
| High & Critical vulnerability details & fixes | — | Yes | Yes | Yes |
| Deep Source Code Scans | — | 3 scans | 10 / month | 60 / month |
| Stores included | 1 | 1 (once per domain) | Up to 3 (+ staging) | Up to 25 (+ staging) |

Staging and localhost domains do not count toward your store limit.

---

## Privacy & Safety

This module is open source so store owners and developers can review every line of code before installing it.

- **Personal customer and order records:** OCAudit never reads or transmits personal customer details, emails, IP addresses, password hashes, orders, products, or payment records. During a standard audit, it runs local aggregate `COUNT` queries on `oc_customer` (counting legacy 32-character MD5 password hashes) and `oc_customer_login` (counting recent failed login volume) and sends only integer totals.
- **Credentials stay on your server:** The standard scan sends your store domain, OpenCart/PHP versions, extension identifiers, file hashes and configuration checks to the OCAudit API. Optional Deep Source Scans preview the exact files before upload, exclude `config.php`, `admin/config.php`, `config.local.php`, `.env*`, `auth.json`, `credentials.json`, key/service-account JSONs (`*-key.json`, `*adminsdk*.json`, `*firebase*.json`, `*oauth*.json`), PEM private keys, `*.sql`, `*.bak`, `.git/`, `vendor/`, `node_modules/`, logs, backups, binary media, symlinks pointing outside the store root, and OCAudit's own exact installation files ([core/ExtensionPackager.php](./core/ExtensionPackager.php)), redact detected hardcoded API keys and secrets in-place before packaging, and normalize custom renamed admin folder names to `admin/`.
- **Temporary local archives are deleted immediately:** Packaged ZIP archives are written with `0600` permissions and deleted from your store's cache directory immediately after upload (with shutdown and stale-file cleanup). On the scanning service, raw uploaded archives and any stripped credentials/config files are deleted immediately after sanitization.
- **Zero core edits:** Uninstalling the module removes it and its admin menu hook cleanly without leaving modified core files behind.

---

## Updating

OCAudit checks for new releases for your specific OpenCart branch and displays a notice at the top of the page when an update is available (you can also check manually under **Diagnostics**).

To update:

1. Download the matching package from the update banner or the [latest GitHub Release](https://github.com/ocaudit/ocaudit-extension/releases/latest) (you can verify integrity with the `SHA256SUMS.txt` file attached to each release).
2. Install it over the existing module:
   - **OpenCart 4.x:** Upload `ocaudit.ocmod.zip` via **Extensions → Installer** and click **Install**.
   - **OpenCart 3.0.x:** Upload `ocaudit-oc3.ocmod.zip` via **Extensions → Installer**.
   - **OpenCart 2.3.x:** Upload `ocaudit-oc23.ocmod.zip` via **Extensions → Extension Installer**.
   - **OpenCart 1.5.x:** Extract `upload/` from `ocaudit-oc15.zip` into your store root (or `upload/admin/` into your renamed admin folder).

Your license key and settings are stored in OpenCart's settings table and kept automatically across updates.

---

## For Developers

### Build & test from source

```bash
# Install UI build dependency (esbuild)
npm ci

# Run JS UI tests and PHP unit tests
npm test
npm run test:php

# Bundle UI and build all 4 packages (OC 1.5, 2.3, 3.0, 4.x)
npm run build

# Or build a single target
php build.php oc4
```

Archives are written to `dist/`:

- `dist/ocaudit-oc15.zip`
- `dist/ocaudit-oc23.ocmod.zip`
- `dist/ocaudit-oc3.ocmod.zip`
- `dist/ocaudit.ocmod.zip`

### Project layout

```text
core/                 # Shared scanner, packager, API client, and AJAX dispatcher (PHP 7.1–8.5)
ui/                   # Modular vanilla JS source (ui/src/) + bundled JS & theme-aware CSS (OC 1.5, BS3, BS5)
adapters/
  oc15/               # OpenCart 1.5.x adapter
  oc23/               # OpenCart 2.3.x adapter
  oc3/                # OpenCart 3.0.x adapter
  oc4/                # OpenCart 4.x adapter (install.json + namespaced controller)
test/                 # JS UI unit tests (node:test) & zero-dependency PHP 7.1–8.5 unit tests
build.php             # Reproducible multi-version package builder
```

## OpenCart Security Guides

Technical runbooks verified directly against upstream OpenCart `1.5.6.4` through `4.1.0.4` source code:

- **[Hacked OpenCart Recovery Guide: Containment to Cleanup (1.5-4.1)](https://opencartaudit.com/blog/hacked-opencart-incident-response-and-malware-removal/)** - Six-phase incident response runbook covering edge containment, Linux `ctime` webshell triage, upstream GitHub core diffing, auditing all 11 OpenCart database persistence tables (`oc_startup`, `oc_cron`, `oc_event`, `oc_modification`, `oc_theme`, `oc_setting`, `oc_module`, `oc_user`, `oc_user_authorize`, `oc_api`, `oc_api_ip`), compiled cache/session purging, and safe credential rotation.
- **[OpenCart Security Hardening Checklist for Versions 1.5 to 4.1](https://opencartaudit.com/blog/opencart-security-hardening-checklist/)** - Production hardening commands for `config.php` `0444` locks, `DIR_STORAGE` relocation, Nginx and Apache upload-execution blocks, cookie flags, native 2FA, login rate limiting, and MySQL least privilege.
- **[OpenCart `oc_theme` Checkout Skimmers & Twig SSTI Forensics](https://opencartaudit.com/blog/opencart-oc-theme-checkout-skimmers-and-twig-ssti/)** - Deep dive into database-resident checkout skimmers and Twig Server-Side Template Injection inside `oc_theme` across OpenCart 2.3, 3.x, and 4.x.

---

## Reporting a Security Issue

Please do not open a public GitHub issue for security vulnerabilities. Follow our **[Security Policy](./SECURITY.md)** and email **security@opencartaudit.com** instead.

## License

[MIT](./LICENSE)
