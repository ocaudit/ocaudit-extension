# Security Policy

## Supported Versions

OCAudit supports active releases of the extension across the following OpenCart branches:

| Extension Version | OpenCart Compatibility | PHP Compatibility | Supported |
| --- | --- | --- | :---: |
| `1.0.x` | OpenCart `4.0.2+`, `4.1.x` | PHP `8.0` - `8.5` | Yes |
| `1.0.x` | OpenCart `3.0.x` | PHP `7.1` - `8.5` | Yes |
| `1.0.x` | OpenCart `2.3.x` | PHP `7.1` - `8.5` | Yes |
| `1.0.x` | OpenCart `1.5.6.x` | PHP `7.1` - `8.5` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in the OCAudit OpenCart extension, build scripts, or `opencartaudit.com` / `extension.opencartaudit.com` services, please report it privately rather than opening a public GitHub issue.

- **Email:** `security@opencartaudit.com`
- **GitHub:** Use **Security -> Advisories -> Report a vulnerability** on this repository (when enabled).

Please include:
- The affected extension version, OpenCart version, and PHP version.
- Clear reproduction steps or a minimal proof of concept.
- Potential impact (for example, unauthorized file access, privilege escalation, SSRF, or XSS).

## Response Timeline

- **Acknowledgment:** Within 48 hours of receipt.
- **Triage & fix plan:** Within 5 business days for confirmed issues.
- **Coordinated disclosure:** We will credit researchers (if desired) in the release notes and changelog once a fix is published.

## Out of Scope

- Vulnerabilities in third-party OpenCart extensions not authored by OpenCartAudit (though you can share advisory details if you want detection signatures added to OCAudit).
- Findings requiring an already-compromised OpenCart administrator account with arbitrary PHP upload privileges unless they break OCAudit's own isolation or credential-exclusion guarantees (`core/ExtensionPackager.php`).
