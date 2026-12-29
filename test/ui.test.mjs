import test from 'node:test';
import assert from 'node:assert/strict';

import {
  esc,
  safeUrl,
  safeReleaseUrl,
  renderSafeMarkdown,
  renderDiffLines,
  extractNarrativeMarkdown,
  formatBytes,
  formatDuration,
} from '../ui/src/formatters.js';

import { humanizeFinding } from '../ui/src/humanize.js';

import {
  computeLocalScore,
  sortFindings,
} from '../ui/src/api.js';

import { state } from '../ui/src/state.js';
import { renderSourceScansTab } from '../ui/src/deep-scans.js';
import { renderSourceReportWorkspace } from '../ui/src/report-view.js';
import { renderModal, switchCheckoutBillingCycle, openCheckoutModal } from '../ui/src/modals.js';
import { renderDiagnostics } from '../ui/src/store-audit.js';

// ---------------------------------------------------------------------------
// ui/src/formatters.js
// ---------------------------------------------------------------------------

test('esc escapes all HTML-special characters and handles nullish/numeric inputs', () => {
  assert.equal(
    esc('<script>alert("xss" & \'quote\')</script>'),
    '&lt;script&gt;alert(&quot;xss&quot; &amp; &#39;quote&#39;)&lt;/script&gt;'
  );
  assert.equal(esc(null), '');
  assert.equal(esc(undefined), '');
  assert.equal(esc(0), '0');
  assert.equal(esc(42), '42');
  assert.equal(esc('plain text'), 'plain text');
});

test('safeUrl allows valid http/https URLs and blocks dangerous schemes and control characters', () => {
  assert.equal(safeUrl('https://opencartaudit.com/docs?a=1&b=2'), 'https://opencartaudit.com/docs?a=1&b=2');
  assert.equal(safeUrl('  http://example.com/path  '), 'http://example.com/path');
  assert.equal(safeUrl('HTTPS://EXAMPLE.COM/Foo'), 'https://example.com/Foo');

  // Dangerous schemes
  assert.equal(safeUrl('javascript:alert(1)'), null);
  assert.equal(safeUrl('JAVASCRIPT:alert(1)'), null);
  assert.equal(safeUrl('  javascript:void(0)'), null);
  assert.equal(safeUrl('data:text/html,<script>alert(1)</script>'), null);
  assert.equal(safeUrl('vbscript:msgbox(1)'), null);
  assert.equal(safeUrl('file:///etc/passwd'), null);

  // Protocol-relative, relative, control chars, and non-strings
  assert.equal(safeUrl('//evil.example/steal.js'), null);
  assert.equal(safeUrl('/admin/index.php'), null);
  assert.equal(safeUrl('https://example.com/\x00evil'), null);
  assert.equal(safeUrl('https://example.com/\nLocation: evil'), null);
  assert.equal(safeUrl(''), null);
  assert.equal(safeUrl('   '), null);
  assert.equal(safeUrl(null), null);
  assert.equal(safeUrl(undefined), null);
  assert.equal(safeUrl(12345), null);
});

test('safeReleaseUrl allows only HTTPS OCAudit GitHub repo and opencartaudit.com URLs', () => {
  assert.equal(
    safeReleaseUrl('https://github.com/ocaudit/ocaudit-extension/releases/download/v1.0.2/ocaudit.ocmod.zip'),
    'https://github.com/ocaudit/ocaudit-extension/releases/download/v1.0.2/ocaudit.ocmod.zip'
  );
  assert.equal(
    safeReleaseUrl('https://opencartaudit.com/#download'),
    'https://opencartaudit.com/#download'
  );
  assert.equal(
    safeReleaseUrl('https://extension.opencartaudit.com/v1/releases/latest'),
    'https://extension.opencartaudit.com/v1/releases/latest'
  );

  // Reject plaintext HTTP, foreign GitHub repos, arbitrary domains, non-443 ports, and traversal
  assert.equal(safeReleaseUrl('http://github.com/ocaudit/ocaudit-extension/releases/latest'), null);
  assert.equal(safeReleaseUrl('http://opencartaudit.com/file.zip'), null);
  assert.equal(safeReleaseUrl('https://github.com/evil/ocaudit-extension/releases/latest'), null);
  assert.equal(safeReleaseUrl('https://evil.example/ocaudit.ocmod.zip'), null);
  assert.equal(safeReleaseUrl('https://github.com:8443/ocaudit/ocaudit-extension/releases/latest'), null);
  assert.equal(safeReleaseUrl('https://github.com/ocaudit/ocaudit-extension/../../evil/repo'), null);
  assert.equal(safeReleaseUrl('https://github.com/ocaudit/ocaudit-extension/%2e%2e/%2e%2e/evil/repo'), null);
});

test('renderDiffLines highlights meta, hunk, added, deleted, and context lines while escaping HTML', () => {
  const diff = [
    'diff --git a/foo.php b/foo.php',
    '--- a/foo.php',
    '+++ b/foo.php',
    '@@ -10,2 +10,2 @@',
    ' context <tag>',
    '-echo $_GET["x"];',
    '+echo htmlspecialchars($_GET["x"], ENT_QUOTES);',
    '',
  ].join('\r\n');

  const html = renderDiffLines(diff);

  assert.match(html, /<span class="oca-diff-line oca-diff-meta">diff --git a\/foo\.php b\/foo\.php<\/span>/);
  assert.match(html, /<span class="oca-diff-line oca-diff-meta">--- a\/foo\.php<\/span>/);
  assert.match(html, /<span class="oca-diff-line oca-diff-meta">\+\+\+ b\/foo\.php<\/span>/);
  assert.match(html, /<span class="oca-diff-line oca-diff-hunk">@@ -10,2 \+10,2 @@<\/span>/);
  assert.match(html, /<span class="oca-diff-line oca-diff-ctx"> context &lt;tag&gt;<\/span>/);
  assert.match(html, /<span class="oca-diff-line oca-diff-del">-echo \$_GET\[&quot;x&quot;\];<\/span>/);
  assert.match(html, /<span class="oca-diff-line oca-diff-add">\+echo htmlspecialchars\(\$_GET\[&quot;x&quot;\], ENT_QUOTES\);<\/span>/);
  assert.match(html, /<span class="oca-diff-line oca-diff-ctx"> <\/span>/);
  assert.doesNotMatch(html, /<tag>/);
});

test('renderSafeMarkdown renders headings, lists, inline code/bold, diff blocks, and escapes raw HTML', () => {
  const md = [
    '### Summary <script>alert(1)</script>',
    '',
    'Use `**literal**` and **bold text** with <img src=x onerror=alert(1)>.',
    '',
    '- First bullet',
    '* Second bullet',
    '',
    '1. Step one',
    '2. Step two',
    '',
    '```diff',
    '@@ -1 +1 @@',
    '-bad()',
    '+good()',
    '```',
    '',
    '```php',
    '<?php echo "<b>safe</b>";',
    '```',
  ].join('\n');

  const html = renderSafeMarkdown(md);

  // Headings
  assert.match(html, /<h4>Summary &lt;script&gt;alert\(1\)&lt;\/script&gt;<\/h4>/);

  // Inline code protects ** from turning into <strong>, while outside ** becomes <strong>
  assert.match(html, /<code>\*\*literal\*\*<\/code>/);
  assert.match(html, /<strong>bold text<\/strong>/);

  // Lists
  assert.match(html, /<ul><li>First bullet<\/li><li>Second bullet<\/li><\/ul>/);
  assert.match(html, /<ol><li>Step one<\/li><li>Step two<\/li><\/ol>/);

  // Diff block uses renderDiffLines inside oca-diff-pre
  assert.match(html, /<pre class="oca-diff-pre">[\s\S]*oca-diff-del[\s\S]*oca-diff-add[\s\S]*<\/pre>/);

  // Non-diff fenced code block escapes raw HTML
  assert.match(html, /<pre><code>&lt;\?php echo &quot;&lt;b&gt;safe&lt;\/b&gt;&quot;;<\/code><\/pre>/);

  // Zero raw XSS tags emitted anywhere
  assert.doesNotMatch(html, /<script/i);
  assert.doesNotMatch(html, /<img/i);
});

test('extractNarrativeMarkdown strips redundant Location, PoC, and Fix Patch sections when structured fields exist', () => {
  const rawMd = [
    '**Location:** `catalog/controller/ext/foo.php:42`',
    '',
    '### Details',
    'Input is passed directly into SQL query.',
    '',
    '### Proof of Concept',
    'curl "https://store.test/?id=1\' OR 1=1--"',
    '',
    '### Remediation Notes',
    'Cast IDs to int before querying.',
    '',
    '### Verified Fix Patch',
    '```diff',
    '-old',
    '+new',
    '```',
  ].join('\n');

  const stripped = extractNarrativeMarkdown({
    report_markdown: rawMd,
    file_path: 'catalog/controller/ext/foo.php',
    evidence_poc: 'curl ...',
    patch_unified_diff: '-old\n+new',
  });

  assert.doesNotMatch(stripped, /\*\*Location:\*\*/);
  assert.doesNotMatch(stripped, /Proof of Concept/);
  assert.doesNotMatch(stripped, /Verified Fix Patch/);
  assert.match(stripped, /### Details/);
  assert.match(stripped, /### Remediation Notes/);

  // Keeps sections when structured fields are absent
  const kept = extractNarrativeMarkdown({
    body: rawMd,
  });
  assert.match(kept, /\*\*Location:\*\*/);
  assert.match(kept, /Proof of Concept/);
  assert.match(kept, /Verified Fix Patch/);

  assert.equal(extractNarrativeMarkdown({}), '');
});

test('formatBytes formats zero, invalid, bytes, kilobytes, and megabytes cleanly', () => {
  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(-50), '0 B');
  assert.equal(formatBytes(NaN), '0 B');
  assert.equal(formatBytes(null), '0 B');
  assert.equal(formatBytes(512), '512 B');
  assert.equal(formatBytes(1536), '1.5 KB');
  assert.equal(formatBytes(20480), '20 KB');
  assert.equal(formatBytes(1048576), '1.00 MB');
  assert.equal(formatBytes(2.5 * 1024 * 1024), '2.50 MB');
});

test('formatDuration handles ISO timestamp ranges and invalid inputs', () => {
  assert.equal(
    formatDuration('2026-01-01T10:00:00Z', '2026-01-01T10:00:04.500Z'),
    '4.5s'
  );
  assert.equal(
    formatDuration('2026-01-01T10:00:00Z', '2026-01-01T10:00:12Z'),
    '12s'
  );
  assert.equal(
    formatDuration('2026-01-01T10:00:00Z', '2026-01-01T10:01:05Z'),
    '1m 05s'
  );
  assert.equal(
    formatDuration('2026-01-01T10:00:00Z', '2026-01-01T10:01:30Z'),
    '1m 30s'
  );
  assert.equal(
    formatDuration('2026-01-01T10:05:00Z', '2026-01-01T10:00:00Z'),
    null
  );
  assert.equal(formatDuration(null, null), null);
});

// ---------------------------------------------------------------------------
// ui/src/humanize.js
// ---------------------------------------------------------------------------

test('humanizeFinding uses AI-provided plain_title and business_impact when present', () => {
  const res = humanizeFinding(
    {
      severity: 'high',
      title: 'Unauthenticated SQL Injection in search filter',
      cwe: 'CWE-89',
      attacker_profile: 'anyone_online',
      attacker_label: 'Any anonymous storefront visitor',
      plain_title: '  Strangers can export your entire customer list  ',
      plain_summary: '  The product filter sends raw input to MySQL.  ',
      business_impact: ['  Loss of customer emails ', '', 'GDPR reporting obligation'],
      risk_tags: ['Data Breach', '  '],
    },
    'SuperFilter Pro'
  );

  assert.equal(res.plainTitle, 'Strangers can export your entire customer list');
  assert.equal(res.plainSummary, 'The product filter sends raw input to MySQL.');
  assert.deepEqual(res.businessImpact, ['  Loss of customer emails ', 'GDPR reporting obligation']);
  assert.equal(res.attackerProfile, 'anyone_online');
  assert.equal(res.attackerLabel, 'Any anonymous storefront visitor');
  assert.equal(res.attackerCss, 'oca-who-public');
  assert.equal(res.recommendedTiming, 'Disable extension & apply fix immediately');
  assert.deepEqual(res.riskTags, ['Data Breach']);
});

test('humanizeFinding falls back cleanly for legacy SQLi, IDOR, XSS, and admin permission findings', () => {
  // SQLi (public storefront)
  const sqli = humanizeFinding(
    {
      severity: 'critical',
      title: 'SQL Injection in catalog model',
      cwe: 'CWE-89',
      file_path: 'catalog/model/extension/module/search.php',
    },
    'QuickSearch'
  );
  assert.equal(sqli.attackerProfile, 'anyone_online');
  assert.match(sqli.plainTitle, /database/i);
  assert.ok(sqli.businessImpact.length >= 2);
  assert.ok(sqli.riskTags.includes('Customer Data Leak'));
  assert.equal(sqli.recommendedTiming, 'Disable extension & apply fix immediately');

  // IDOR (order exposure)
  const idor = humanizeFinding(
    {
      severity: 'high',
      vulnclass: 'IDOR',
      cwe: 'CWE-639',
      title: 'Broken Object Level Authorization on order receipt',
      file_path: 'catalog/controller/extension/payment/receipt.php',
    },
    'InvoicePDF'
  );
  assert.equal(idor.attackerProfile, 'anyone_online');
  assert.match(idor.plainTitle, /other customers' private order/i);
  assert.ok(idor.riskTags.includes('Customer Privacy Leak'));
  assert.equal(idor.recommendedTiming, 'Disable extension & apply fix immediately');

  // XSS (logged-in customer)
  const xss = humanizeFinding(
    {
      severity: 'medium',
      title: 'Authenticated Stored XSS in product review widget',
      cwe: 'CWE-79',
      file_path: 'catalog/controller/extension/module/review.php',
    },
    'ReviewBoost'
  );
  assert.equal(xss.attackerProfile, 'logged_in_customer');
  assert.equal(xss.attackerCss, 'oca-who-customer');
  assert.match(xss.plainTitle, /malicious scripts/i);
  assert.ok(xss.riskTags.includes('Checkout Skimmer Risk'));
  assert.equal(xss.recommendedTiming, 'Review permissions & schedule fix');

  // Admin permission check (staff only)
  const perm = humanizeFinding(
    {
      severity: 'medium',
      title: 'Missing hasPermission check on delete action',
      cwe: 'CWE-862',
      file_path: 'admin/controller/extension/module/banner.php',
      entry_point: 'admin/index.php?route=extension/module/banner/delete&user_token=...',
    },
    'BannerPro'
  );
  assert.equal(perm.attackerProfile, 'admin_staff');
  assert.equal(perm.attackerCss, 'oca-who-admin');
  assert.match(perm.plainTitle, /Read-only staff/i);
  assert.ok(perm.riskTags.includes('Staff Access Gap'));
  assert.equal(perm.recommendedTiming, 'Review permissions & schedule fix');
});

// ---------------------------------------------------------------------------
// Lean Customer Source Scan & Report Rendering
// ---------------------------------------------------------------------------

test('deep-scans and report-view render lean customer API payloads cleanly with zero legacy fields', () => {
  const leanScan = {
    id: '11111111-2222-4333-8444-555555555555',
    status: 'completed',
    progress_stage: 'completed',
    progress_detail: null,
    extension_name: 'CheckoutBoost Pro',
    file_size_bytes: 24576,
    findings_summary: { critical: 1, high: 0, medium: 0, low: 0, total: 1 },
    error_message: null,
    started_at: '2026-12-04T04:00:00Z',
    completed_at: '2026-12-04T04:01:15Z',
    created_at: '2026-12-04T03:59:55Z',
  };

  const leanReport = {
    schema_version: '2',
    completed_at: '2026-12-04T04:01:15Z',
    executive_summary: 'One critical SQL injection issue was identified.',
    findings_summary: { critical: 1, high: 0, medium: 0, low: 0, total: 1 },
    findings: [
      {
        id: 'finding-1',
        name: 'sqli-search',
        title: 'Unauthenticated SQL Injection in search endpoint',
        severity: 'critical',
        vulnclass: 'SQL Injection',
        cwe: 'CWE-89',
        cvss: 9.8,
        file_path: 'catalog/model/extension/module/checkoutboost.php',
        line_start: 42,
        line_end: 47,
        entry_point: 'index.php?route=extension/module/checkoutboost/search',
        summary: 'Raw `$_GET["q"]` reaches `$this->db->query()` unescaped.',
        report_markdown: '### Technical Analysis\nInput is concatenated directly into SQL.',
        body: null,
        evidence_poc: 'curl "https://store.test/index.php?route=extension/module/checkoutboost/search&q=1%27"',
        patch_unified_diff: '--- a/checkoutboost.php\n+++ b/checkoutboost.php\n@@ -42,1 +42,1 @@\n-$sql .= $q;\n+$sql .= $this->db->escape($q);',
        plain_title: 'Anyone online can read your store database',
        attacker_profile: 'anyone_online',
        attacker_label: 'Anyone on the internet (no login needed)',
        plain_summary: 'The search box passes visitor input straight into your store database.',
        business_impact: ['Customer emails and order history can be downloaded by strangers.'],
        risk_tags: ['Customer Data Leak', 'GDPR Risk'],
      },
    ],
  };

  state.sourceQuota = { monthly_limit: 5, used_this_month: 1 };
  state.sourceScans = [leanScan];
  state.sourceScanReports = { [leanScan.id]: { ...leanScan, report: leanReport } };
  state.activeReportScanId = null;
  state.reportSeverityFilter = 'all';
  state.reportTechOpen = true;
  state.selectedFindingIdx = 0;

  const hubHtml = renderSourceScansTab();
  assert.match(hubHtml, /CheckoutBoost Pro/);
  assert.match(hubHtml, /24 KB/);
  assert.match(hubHtml, /1m 15s/);
  assert.match(hubHtml, /Critical: 1/);
  assert.match(hubHtml, /data-delete-scan="11111111-2222-4333-8444-555555555555"/);
  assert.match(hubHtml, /btn btn-danger btn-xs/);
  assert.match(hubHtml, /fa-trash/);
  assert.doesNotMatch(hubHtml, /\bundefined\b|\bNaN\b/);

  const reportHtml = renderSourceReportWorkspace(leanScan.id);
  assert.match(reportHtml, /CheckoutBoost Pro/);
  assert.match(reportHtml, /Anyone online can read your store database/);
  assert.match(reportHtml, /Customer Data Leak/);
  assert.match(reportHtml, /catalog\/model\/extension\/module\/checkoutboost\.php:42/);
  assert.match(reportHtml, /Proof of Concept/);
  assert.match(reportHtml, /Recommended Fix Patch/);
  assert.match(reportHtml, /oca-diff-add/);
  assert.doesNotMatch(reportHtml, /\bundefined\b|\bNaN\b|Download JSON|Store Owner View|Developer View|Immediate Action Recommended/);
});

test('deep-scans delete button renders for completed/failed scans, shows spinner while deleting, and hides on running/queued scans', () => {
  state.sourceQuota = { monthly_limit: 10, used_this_month: 3 };
  state.activeReportScanId = null;
  state.deletingScanId = null;
  state.sourceScans = [
    {
      id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      status: 'completed',
      extension_name: 'Done Ext',
      findings_summary: { critical: 0, high: 0, medium: 0, low: 0, total: 0 },
      created_at: '2026-12-04T03:00:00Z',
    },
    {
      id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
      status: 'failed',
      extension_name: 'Failed Ext',
      error_message: 'Uploaded file is not a valid ZIP archive.',
      created_at: '2026-12-04T03:01:00Z',
    },
    {
      id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
      status: 'running',
      extension_name: 'Running Ext',
      progress_stage: 'auditing',
      progress_detail: 'Auditing 8 source files across 1 slice(s)',
      created_at: '2026-12-04T03:02:00Z',
    },
    {
      id: 'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
      status: 'queued',
      extension_name: 'Queued Ext',
      created_at: '2026-12-04T03:03:00Z',
    },
  ];

  const html = renderSourceScansTab();
  assert.match(html, /data-delete-scan="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"/);
  assert.match(html, /data-delete-scan="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"/);
  assert.doesNotMatch(html, /data-delete-scan="cccccccc-cccc-4ccc-8ccc-cccccccccccc"/);
  assert.doesNotMatch(html, /data-delete-scan="dddddddd-dddd-4ddd-8ddd-dddddddddddd"/);
  assert.match(html, /safely close or leave this page/);
  assert.doesNotMatch(html, /slice\(s\)|Auditing 8 source files/);

  state.deletingScanId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  const deletingHtml = renderSourceScansTab();
  assert.match(deletingHtml, /data-delete-scan="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"[^>]*disabled><i class="fa fa-spinner fa-spin"/);
  assert.match(deletingHtml, /data-open-report="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" disabled/);
  state.deletingScanId = null;
});

test('scan modal renders native OpenCart extension table immediately with zero technical clutter', () => {
  state.modalOpen = true;
  state.modalKind = 'scan';
  state.modalLoading = false;
  state.modalSubmitting = false;
  state.modalError = null;
  state.pickerQuery = '';
  state.sourceQuota = { monthly_limit: 10, used_this_month: 5 };
  state.targetsData = {
    zip_supported: true,
    items: [
      { id: 'ext_qw', name: 'Quick Wishlist & Order Tracker', type: 'package', code: 'quick_wishlist', version: '1.4.2', is_bundled: false, files_count: 7, size_bytes: 7200 },
      { id: 'ext_oc', name: 'OpenCart Default Extensions', type: 'package', code: 'opencart', version: '4.1.0.4', is_bundled: true, files_count: 320, size_bytes: 325000 },
    ],
    totals: { total_extensions: 2, custom_extensions: 1, bundled_extensions: 1, total_files: 327, total_bytes: 332200, custom_files: 7, custom_bytes: 7200 },
  };
  state.selectedIds = new Set(['ext_qw']);

  const modalHtml = renderModal();
  assert.match(modalHtml, /New Deep Scan/);
  assert.match(modalHtml, /Quick Wishlist &amp; Order Tracker/);
  assert.match(modalHtml, /OpenCart Default Extensions/);
  assert.match(modalHtml, /Third-party/);
  assert.match(modalHtml, /Default OpenCart/);
  assert.match(modalHtml, /<strong>1<\/strong> extension selected/);
  assert.match(modalHtml, /<strong>5<\/strong> of 10 scans left this month/);
  assert.doesNotMatch(modalHtml, /Max ZIP|config\.php|\.env|\*\.sql|OCMOD\/VQMod|1 extensions|7\.1 KB/);

  // When targets include files_preview, modal renders collapsible pre-upload file preview
  state.targetsData.items[0].files_preview = ['admin/controller/extension/module/quick_wishlist.php'];
  const previewModalHtml = renderModal();
  assert.match(previewModalHtml, /Preview files to upload \(7 files\)/);
  assert.match(previewModalHtml, /admin\/controller\/extension\/module\/quick_wishlist\.php/);

  state.modalOpen = false;
});

test('report-view escapes and normalizes malicious line_start to prevent admin XSS', () => {
  const scanId = '99999999-9999-4999-8999-999999999999';
  state.activeReportScanId = scanId;
  state.reportSeverityFilter = 'all';
  state.selectedFindingIdx = 0;
  state.reportTechOpen = true;
  state.loadingReportId = null;
  state.sourceScanReports[scanId] = {
    id: scanId,
    extension_name: 'XSS Test Ext',
    report: {
      findings: [
        {
          severity: 'high',
          title: 'Untrusted line_start payload',
          file_path: 'a.php',
          line_start: '<img src=x onerror=alert(1)>',
          cvss: 'not-a-number',
        },
        {
          severity: 'medium',
          title: 'Valid numeric line_start',
          file_path: 'b.php',
          line_start: 42,
        },
      ],
    },
  };

  const xssHtml = renderSourceReportWorkspace(scanId);
  assert.doesNotMatch(xssHtml, /<img/i);
  assert.doesNotMatch(xssHtml, /onerror=/i);
  assert.doesNotMatch(xssHtml, /CVSS NaN/);
  assert.match(xssHtml, /<code>a\.php<\/code>/);

  state.selectedFindingIdx = 1;
  const numericHtml = renderSourceReportWorkspace(scanId);
  assert.match(numericHtml, /<code>b\.php:42<\/code>/);

  state.activeReportScanId = null;
  state.reportTechOpen = false;
  delete state.sourceScanReports[scanId];
});

test('checkout modal groups monthly/yearly plans with toggle, side-by-side comparison cards, and live savings math', () => {
  const realCatalog = [
    {
      tier: 'trial',
      name: '7-Day Free Trial',
      badge: 'FREE',
      max_sites: 1,
      trial_days: 7,
      price_amount: 0,
      price_currency: 'USD',
      billing_period_days: 7,
      purchasable: false,
      sort_order: 10,
      features: { allowed_severities: ['low', 'medium', 'high', 'critical'], staging_domains_exempt: true, source_scans_per_month: 3 },
    },
    {
      tier: 'pro_yearly',
      name: 'Pro Yearly',
      badge: 'LAUNCH · SAVE 35%',
      max_sites: 3,
      trial_days: 0,
      price_amount: 149,
      price_currency: 'USD',
      billing_period_days: 365,
      purchasable: true,
      sort_order: 20,
      features: { allowed_severities: ['low', 'medium', 'high', 'critical'], staging_domains_exempt: true, source_scans_per_month: 15 },
    },
    {
      tier: 'pro',
      name: 'Pro Monthly',
      badge: 'LAUNCH PRICE',
      max_sites: 3,
      trial_days: 0,
      price_amount: 19,
      price_currency: 'USD',
      billing_period_days: 30,
      purchasable: true,
      sort_order: 30,
      features: { allowed_severities: ['low', 'medium', 'high', 'critical'], staging_domains_exempt: true, source_scans_per_month: 10 },
    },
    {
      tier: 'agency_yearly',
      name: 'Agency Yearly',
      badge: 'AGENCY · SAVE 34%',
      max_sites: 25,
      trial_days: 0,
      price_amount: 549,
      price_currency: 'USD',
      billing_period_days: 365,
      purchasable: true,
      sort_order: 40,
      features: { allowed_severities: ['low', 'medium', 'high', 'critical'], staging_domains_exempt: true, source_scans_per_month: 100 },
    },
    {
      tier: 'agency',
      name: 'Agency Monthly',
      badge: '25 STORES',
      max_sites: 25,
      trial_days: 0,
      price_amount: 69,
      price_currency: 'USD',
      billing_period_days: 30,
      purchasable: true,
      sort_order: 50,
      features: { allowed_severities: ['low', 'medium', 'high', 'critical'], staging_domains_exempt: true, source_scans_per_month: 60 },
    },
  ];

  // 1. Unlicensed store: 3 side-by-side cards (Free Trial | Pro | Agency), Monthly active by default, no header icon
  state.license = null;
  state.pendingOrder = null;
  state.plans = realCatalog;
  state.apiOnline = true;
  openCheckoutModal();

  assert.equal(state.checkoutTab, 'pro');
  assert.equal(state.checkoutBillingCycle, 'monthly');
  const monthlyHtml = renderModal();
  assert.match(monthlyHtml, /modal-dialog modal-lg/);
  assert.match(monthlyHtml, /<h4 class="modal-title" id="oca-modal-title">Choose a Plan<\/h4>/);
  assert.doesNotMatch(monthlyHtml, /id="oca-modal-title">[^<]*<i/);
  assert.match(monthlyHtml, /oca-plan-grid--3/);
  assert.match(monthlyHtml, /data-billing-cycle="monthly"[^>]*aria-pressed="true"/);
  assert.match(monthlyHtml, /\$19<\/span><span class="oca-plan-unit"> \/ mo/);
  assert.match(monthlyHtml, /\$69<\/span><span class="oca-plan-unit"> \/ mo/);
  assert.match(monthlyHtml, /Create Invoice &mdash; \$19/);
  assert.doesNotMatch(monthlyHtml, /\/ 365 days|\/ 30 days|oca-plans-list--scroll/);

  // 2. Switching billing cycle to Yearly keeps Pro family selected and shows $12.42/mo + Save $79
  switchCheckoutBillingCycle('yearly');
  assert.equal(state.checkoutTab, 'pro_yearly');
  const yearlyHtml = renderModal();
  assert.match(yearlyHtml, /data-billing-cycle="yearly"[^>]*aria-pressed="true"/);
  assert.match(yearlyHtml, /Save 35%/);
  assert.match(yearlyHtml, /\$12\.42/);
  assert.match(yearlyHtml, /\$149 billed yearly/);
  assert.match(yearlyHtml, /Save \$79/);
  assert.match(yearlyHtml, /Create Invoice &mdash; \$149/);

  // 2b. Selecting Free Trial inside modal hides email input and shows 1-click instant activation callout
  openCheckoutModal('trial', 'deep_scan');
  assert.equal(state.checkoutTab, 'trial');
  const trialModalHtml = renderModal();
  assert.match(trialModalHtml, /Instant 1-click activation for this store/);
  assert.match(trialModalHtml, /No email address or credit card required/);
  assert.doesNotMatch(trialModalHtml, /id="oca-checkout-email"/);
  assert.match(trialModalHtml, /id="oca-checkout-submit"[^>]*>Start 7-Day Free Trial/);

  // 2c. Locked Deep Source Scans banner offers 1-click instant trial trigger
  state.license = null;
  state.sourceQuota = null;
  const lockedDeepHtml = renderSourceScansTab();
  assert.match(lockedDeepHtml, /data-start-instant-trial="1"/);
  assert.match(lockedDeepHtml, /Start 7-Day Free Trial/);

  // 3. Trial-licensed store: 2 side-by-side cards (Pro | Agency), Free Trial hidden, Monthly default
  state.license = { ok: true, data: { plan_tier: 'trial', subscription_status: 'trialing' } };
  openCheckoutModal('', 'deep_scan');
  assert.equal(state.checkoutTab, 'pro');
  assert.equal(state.checkoutBillingCycle, 'monthly');
  const upgradeHtml = renderModal();
  assert.match(upgradeHtml, /oca-plan-grid--2/);
  assert.doesNotMatch(upgradeHtml, /data-checkout-plan="trial"/);
  assert.match(upgradeHtml, /unlock Deep Source Scans/);

  state.modalOpen = false;
  state.checkoutReason = null;
});

test('diagnostics renders only essential environment and license details with zero internal URLs or debug noise', () => {
  state.license = {
    ok: true,
    data: {
      plan_tier: 'pro',
      subscription_status: 'active',
      domain: 'shop.example.com',
      is_staging: false,
      current_period_end: new Date(Date.now() + 15 * 86400000).toISOString(),
      features: { source_scans_per_month: 10 },
    },
  };
  state.sourceQuota = { monthly_limit: 10, used_this_month: 4 };
  state.scannedAt = null;
  state.updateInfo = { ok: true, update_available: false };

  const html = renderDiagnostics();
  assert.match(html, /OpenCart Version/);
  assert.match(html, /PHP Version/);
  assert.match(html, /OCAudit Version/);
  assert.match(html, /<strong>Pro<\/strong>/);
  assert.match(html, /shop\.example\.com/);
  assert.match(html, /4 \/ 10 used/);
  assert.match(html, /Never/);
  assert.doesNotMatch(html, /API Endpoint|extension\.opencartaudit\.com|Unlocked Severities|Server Evaluation/);
});

// ---------------------------------------------------------------------------
// ui/src/api.js
// ---------------------------------------------------------------------------

test('computeLocalScore calculates score, bands, counts, pass checks, locked findings, and zero floor', () => {
  // Clean store
  const clean = computeLocalScore([{ status: 'pass', severity: 'high' }], null);
  assert.equal(clean.score, 100);
  assert.equal(clean.band, 'Strong');
  assert.equal(clean.cls, 'oca-score-strong');
  assert.deepEqual(clean.counts, { critical: 0, high: 0, medium: 0, low: 0, pass: 1 });

  // Needs Attention (100 - 15 - 7 = 78)
  const warn = computeLocalScore(
    [
      { status: 'fail', severity: 'high' },
      { status: 'fail', severity: 'medium' },
      { status: 'pass', severity: 'low' },
    ],
    { critical: 0, high: 0 }
  );
  assert.equal(warn.score, 78);
  assert.equal(warn.band, 'Needs Attention');
  assert.equal(warn.cls, 'oca-score-warn');
  assert.deepEqual(warn.counts, { critical: 0, high: 1, medium: 1, low: 0, pass: 1 });

  // At Risk with locked findings (100 - 30 (locked crit) - 30 (2 locked high) = 40)
  const risk = computeLocalScore([], { critical: 1, high: 2 });
  assert.equal(risk.score, 40);
  assert.equal(risk.band, 'At Risk');
  assert.equal(risk.cls, 'oca-score-risk');
  assert.equal(risk.counts.critical, 1);
  assert.equal(risk.counts.high, 2);

  // Critical Action Required & zero floor (100 - 150 -> 0)
  const crit = computeLocalScore(
    [
      { status: 'fail', severity: 'critical' },
      { status: 'fail', severity: 'critical' },
      { status: 'fail', severity: 'critical' },
      { status: 'fail', severity: 'low' },
    ],
    { critical: 2, high: 0 }
  );
  assert.equal(crit.score, 0);
  assert.equal(crit.band, 'Critical Action Required');
  assert.equal(crit.cls, 'oca-score-crit');
  assert.equal(crit.counts.critical, 5);
  assert.equal(crit.counts.low, 1);
});

test('sortFindings places failures before passes and sorts by severity without mutating input', () => {
  const input = [
    { id: 'pass-crit', status: 'pass', severity: 'critical' },
    { id: 'fail-low', status: 'fail', severity: 'low' },
    { id: 'fail-crit', status: 'fail', severity: 'critical' },
    { id: 'fail-info', status: 'fail', severity: 'info' },
    { id: 'fail-med', status: 'fail', severity: 'medium' },
    { id: 'pass-low', status: 'pass', severity: 'low' },
    { id: 'fail-high', status: 'fail', severity: 'high' },
    { id: 'fail-unknown', status: 'fail', severity: 'custom' },
  ];

  const snapshot = input.map((f) => f.id);
  const sorted = sortFindings(input);

  // Input array must remain untouched
  assert.deepEqual(
    input.map((f) => f.id),
    snapshot
  );
  assert.notEqual(sorted, input);

  assert.deepEqual(
    sorted.map((f) => f.id),
    [
      'fail-crit',
      'fail-high',
      'fail-med',
      'fail-low',
      'fail-info',
      'fail-unknown',
      'pass-crit',
      'pass-low',
    ]
  );
});
