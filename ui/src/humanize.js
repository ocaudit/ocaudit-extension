// ---------------------------------------------------------------------------
// Plain-English Store-Owner Explanations & Report Verdicts
// ---------------------------------------------------------------------------

function resolveAttackerProfile(finding) {
  const f = finding || {};
  if (
    f.attacker_profile === 'anyone_online' ||
    f.attacker_profile === 'logged_in_customer' ||
    f.attacker_profile === 'admin_staff'
  ) {
    return f.attacker_profile;
  }
  const rawName = String(f.title || f.name || '').toLowerCase();
  const ep = String(f.entry_point || '').toLowerCase();
  const fp = String(f.file_path || '').toLowerCase();
  if (ep.includes('user_token') || fp.includes('/admin/') || fp.startsWith('admin/') || rawName.includes('admin')) {
    return 'admin_staff';
  }
  if (rawName.includes('authenticated') && !rawName.includes('unauthenticated')) {
    return 'logged_in_customer';
  }
  return 'anyone_online';
}

/**
 * Produces plain-English, jargon-free store-owner explanations and concrete business impact.
 * Uses tailored per-extension fields when present, and falls back intelligently
 * for older scans so every report is clear to non-technical merchants.
 */
export function humanizeFinding(finding, extName) {
  const f = finding || {};
  const ext = extName || 'this extension';
  const sev = String(f.severity || 'medium').toLowerCase();
  const rawName = String(f.title || f.name || '').toLowerCase();
  const vc = String(f.vulnclass || '').toLowerCase();
  const cwe = String(f.cwe || '').toUpperCase();
  const combined = rawName + ' ' + vc + ' ' + cwe;

  // 1. Who can exploit this?
  const attackerProfile = resolveAttackerProfile(f);

  const attackerCss =
    attackerProfile === 'anyone_online'
      ? 'oca-who-public'
      : attackerProfile === 'logged_in_customer'
        ? 'oca-who-customer'
        : 'oca-who-admin';

  const attackerLabel =
    (typeof f.attacker_label === 'string' && f.attacker_label.trim()) ||
    (attackerProfile === 'anyone_online'
      ? 'Anyone on the internet (no login needed)'
      : attackerProfile === 'logged_in_customer'
        ? 'Any registered store customer'
        : 'Staff member with OpenCart admin access');

  // 2. Recommended timing for store owner
  let recommendedTiming;
  if (sev === 'critical' || (sev === 'high' && attackerProfile === 'anyone_online')) {
    recommendedTiming = 'Disable extension & apply fix immediately';
  } else if (sev === 'high') {
    recommendedTiming = 'Apply fix as soon as possible';
  } else if (sev === 'medium') {
    recommendedTiming = 'Review permissions & schedule fix';
  } else {
    recommendedTiming = 'Fix in your next regular update';
  }

  // 3. Fallback plain-English profiles by vulnerability category
  let fbTitle = 'Security weakness could expose your store data or settings';
  let fbSummary =
    'A section of ' +
    ext +
    ' does not properly verify incoming requests before acting on them. Depending on who reaches it, this can allow unauthorized access to store information or settings.';
  let fbImpact = [
    'Unauthorized access to store data or customer information.',
    'Unexpected changes to how this extension or your storefront behaves.',
  ];
  let fbTags = ['Store Security'];

  if (combined.includes('sql') || cwe === 'CWE-89') {
    fbTitle =
      attackerProfile === 'anyone_online'
        ? 'Anyone on the internet can access your store database'
        : 'Attackers can read private data directly from your store database';
    fbSummary =
      'A feature in ' +
      ext +
      ' forwards visitor input straight into your store database without validating it first. ' +
      (attackerProfile === 'anyone_online'
        ? 'Because no login is required, anyone on the internet can send a crafted web link and pull private records out of your database.'
        : 'A malicious user can send crafted input to extract private database records they should never see.');
    fbImpact = [
      'Download your entire customer database (names, emails, phone numbers, shipping addresses, and order history) — creating a serious privacy / GDPR breach.',
      'Steal store administrator login credentials and take complete control of your OpenCart admin panel.',
      'Access or tamper with sensitive store settings, product pricing, or customer orders.',
    ];
    fbTags = ['Customer Data Leak', 'Admin Takeover', 'GDPR Risk'];
  } else if (
    combined.includes('idor') ||
    combined.includes('bola') ||
    cwe === 'CWE-639' ||
    combined.includes('pii') ||
    combined.includes('order')
  ) {
    fbTitle = "Visitors can view other customers' private order & personal details";
    fbSummary =
      "This extension displays order or account information without checking whether the person asking actually owns that order. Anyone can simply change an order number in the web address to view another buyer's private details.";
    fbImpact = [
      "Expose any customer's full name, email address, phone number, shipping address, and purchased items to strangers.",
      'Allow automated scripts to scrape thousands of customer orders in minutes — triggering GDPR / data-protection compliance fines and loss of buyer trust.',
      'Let scammers use real order details to run convincing phishing scams against your buyers.',
    ];
    fbTags = ['Customer Privacy Leak', 'Order Data Exposure', 'GDPR Risk'];
  } else if (combined.includes('xss') || combined.includes('cross-site scripting') || cwe === 'CWE-79') {
    fbTitle = 'Attackers can inject hidden malicious scripts into your store pages';
    fbSummary =
      'This extension saves or displays untrusted text directly inside your web pages without cleaning it first. An attacker can plant invisible browser code that silently runs whenever shoppers or store admins open that page.';
    fbImpact = [
      "Inject fake payment forms (credit-card skimmers) to silently steal customers' card details at checkout.",
      "Hijack a store administrator's open browser session and take full control of your OpenCart admin panel.",
      'Redirect your shoppers to scam websites or deface your storefront, damaging brand trust and SEO.',
    ];
    fbTags = ['Checkout Skimmer Risk', 'Admin Hijack', 'Customer Trust'];
  } else if (
    combined.includes('rce') ||
    combined.includes('command') ||
    combined.includes('deserial') ||
    combined.includes('upload') ||
    combined.includes('code injection') ||
    cwe === 'CWE-94' ||
    cwe === 'CWE-78' ||
    cwe === 'CWE-434' ||
    cwe === 'CWE-502'
  ) {
    fbTitle = 'Attackers can take full control of your store server';
    fbSummary =
      'This extension allows untrusted input or uploaded files to execute directly on your web server. An attacker could install a hidden backdoor and gain full control over your website and hosting account.';
    fbImpact = [
      'Complete takeover of your OpenCart store, customer database, and hosting server.',
      'Silent installation of credit-card skimmers, malware, or spam pages across your website.',
      'Risk of site suspension by your hosting provider or Google Safe Browsing blacklisting.',
    ];
    fbTags = ['Full Store Takeover', 'Malware / Backdoor', 'Payment Security'];
  } else if (
    combined.includes('haspermission') ||
    combined.includes('authorization') ||
    combined.includes('permission') ||
    cwe === 'CWE-862' ||
    cwe === 'CWE-863'
  ) {
    fbTitle =
      attackerProfile === 'admin_staff'
        ? 'Read-only staff members can delete data or change extension settings'
        : 'Unauthorized users can perform restricted actions or change store settings';
    fbSummary =
      attackerProfile === 'admin_staff'
        ? 'An admin action in ' +
          ext +
          ' forgets to check whether the logged-in staff member is actually allowed to make changes. Any staff account with view-only access to this module can still delete saved data or overwrite its configuration.'
        : 'A sensitive action in ' +
          ext +
          ' does not verify that the caller has permission before modifying or deleting data.';
    fbImpact = [
      'Read-only employees, interns, or compromised low-level staff accounts can permanently erase extension data.',
      'Unauthorized changes to module configuration can disable storefront features or break how your store operates.',
      'Bypasses the OpenCart User Group permissions you configured to separate viewing from editing.',
    ];
    fbTags = ['Store Data Loss', 'Settings Tampering', 'Staff Access Gap'];
  } else if (
    combined.includes('payment') ||
    combined.includes('signature') ||
    combined.includes('webhook') ||
    combined.includes('price') ||
    combined.includes('amount')
  ) {
    fbTitle = 'Buyers could mark unpaid orders as paid or manipulate order totals';
    fbSummary =
      'This payment or checkout handler does not properly verify payment confirmations or amounts. A dishonest buyer could trick your store into approving an order without paying the full price.';
    fbImpact = [
      'Direct financial loss from shipping real products or digital goods for unpaid or underpaid orders.',
      'Fake "Paid" order statuses polluting your accounting and fulfillment workflow.',
    ];
    fbTags = ['Financial Loss', 'Payment Fraud'];
  }

  const plainTitle = typeof f.plain_title === 'string' && f.plain_title.trim() ? f.plain_title.trim() : fbTitle;
  const plainSummary =
    typeof f.plain_summary === 'string' && f.plain_summary.trim() ? f.plain_summary.trim() : fbSummary;
  const businessImpact =
    Array.isArray(f.business_impact) && f.business_impact.length > 0
      ? f.business_impact.filter((x) => typeof x === 'string' && x.trim())
      : fbImpact;
  const riskTags =
    Array.isArray(f.risk_tags) && f.risk_tags.length > 0
      ? f.risk_tags.filter((x) => typeof x === 'string' && x.trim())
      : fbTags;

  return {
    plainTitle,
    attackerProfile,
    attackerLabel,
    attackerCss,
    recommendedTiming,
    plainSummary,
    businessImpact,
    riskTags,
  };
}
