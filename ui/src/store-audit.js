import {
  SERVICE_UNAVAILABLE_MSG,
  cfg,
  state,
  getLicenseData,
  getTrialPlan,
  getDefaultPaidPlan,
  getPaidCtaLabel,
  getMonthlySourceScanLimit,
  getMonthlySourceScansUsed,
  severityLabelClass,
} from './state.js';
import {
  esc,
  safeUrl,
  safeReleaseUrl,
  safeInt,
  formatDate,
  formatShortDate,
  daysUntil,
} from './formatters.js';

function renderLockedBanner() {
  const lf = state.lockedFindings;
  const total = lf ? safeInt(lf.total) : 0;
  if (total <= 0) return '';

  const crit = safeInt(lf.critical);
  const high = safeInt(lf.high);
  const trial = getTrialPlan();
  const defaultPaid = getDefaultPaidPlan();
  const parts = [];
  if (crit > 0) parts.push(crit + ' Critical');
  if (high > 0) parts.push(high + ' High');
  const summaryText = parts.length > 0 ? parts.join(' and ') : String(total) + ' high-severity';

  const trialLabel = trial
    ? (/^start\b/i.test(String(trial.name || '')) ? String(trial.name) : 'Start ' + String(trial.name || '7-Day Free Trial'))
    : '';

  const readOnly = state.canModify === false;
  return (
    '<div class="alert alert-warning clearfix" role="status">' +
      (!readOnly && (trial || defaultPaid)
        ? '<div class="pull-right oca-banner-actions">' +
            (trial
              ? '<button type="button" class="btn btn-success btn-xs" data-start-instant-trial="1" ' + (state.startingTrial ? 'disabled' : '') + '>' +
                  (state.startingTrial ? 'Activating...' : esc(trialLabel)) +
                '</button> '
              : '') +
            (defaultPaid ? '<button type="button" class="btn btn-default btn-xs" data-open-checkout="' + esc(defaultPaid.tier) + '">' + esc(getPaidCtaLabel()) + '</button>' : '') +
          '</div>'
        : '') +
      '<i class="fa fa-lock" aria-hidden="true"></i> <strong>' + esc(summaryText) + ' finding(s) locked on Free plan.</strong> Start your 1-click free trial (no email or card) to view details and fixes.' +
    '</div>'
  );
}

export function renderFindings() {
  const lockedTotal = state.lockedFindings ? safeInt(state.lockedFindings.total) : 0;
  if (state.findings.length === 0 && lockedTotal === 0) {
    return '<p class="text-muted" style="margin:8px 0 0;">Click <strong>Start Scan</strong> to inspect your store.</p>';
  }

  const issueCount = state.findings.filter((f) => f.status === 'fail').length;
  const passCount = state.findings.filter((f) => f.status === 'pass').length;
  const filters = [
    { id: 'issues', label: 'Issues (' + issueCount + ')' },
    { id: 'all', label: 'All (' + state.findings.length + ')' },
    { id: 'critical', label: 'Critical' },
    { id: 'high', label: 'High' },
    { id: 'medium', label: 'Medium' },
    { id: 'low', label: 'Low' },
    { id: 'pass', label: 'Passed (' + passCount + ')' },
  ];

  const filtered = state.findings.filter((f) => {
    if (state.severityFilter === 'all') return true;
    if (state.severityFilter === 'issues') return f.status === 'fail';
    if (state.severityFilter === 'pass') return f.status === 'pass';
    return f.status === 'fail' && f.severity === state.severityFilter;
  });

  const toolbar =
    renderLockedBanner() +
    '<div style="margin-bottom:12px;">' +
      '<div class="btn-group btn-group-sm" role="group" aria-label="Filter findings by severity">' +
        filters
          .map((btn) => {
            const active = state.severityFilter === btn.id;
            return (
              '<button type="button" class="btn ' +
              (active ? 'btn-primary' : 'btn-default') +
              '" data-filter="' + esc(btn.id) + '" aria-pressed="' + (active ? 'true' : 'false') + '">' +
                esc(btn.label) +
              '</button>'
            );
          })
          .join('') +
      '</div>' +
    '</div>';

  if (filtered.length === 0) {
    return toolbar + '<p class="text-muted">No findings match the selected filter.</p>';
  }

  const rows = filtered
    .map((f) => {
      const isPass = f.status === 'pass';
      const sev = isPass ? 'pass' : String(f.severity || 'low').toLowerCase();
      const badgeLabel = isPass ? 'PASS' : sev.toUpperCase();
      const remUrl = safeUrl(f.remediation_url);
      const remHtml =
        f.remediation || remUrl
          ? '<div class="text-success" style="margin-top:5px;font-size:12px;">' +
              (f.remediation ? '<strong>Fix:</strong> ' + esc(f.remediation) : '') +
              (remUrl
                ? (f.remediation ? ' ' : '') +
                  '<a href="' + esc(remUrl) + '" target="_blank" rel="noopener noreferrer">Advisory</a>'
                : '') +
            '</div>'
          : '';

      return (
        '<tr>' +
          '<td style="width:110px;white-space:nowrap;">' +
            '<span class="label ' + severityLabelClass(sev) + '">' + esc(badgeLabel) + '</span>' +
            (f.cve_id ? '<div class="text-muted" style="font-size:11px;margin-top:4px;">' + esc(f.cve_id) + '</div>' : '') +
          '</td>' +
          '<td>' +
            '<strong>' + esc(f.title) + '</strong>' +
            '<div style="margin-top:3px;">' + esc(f.details) + '</div>' +
            remHtml +
          '</td>' +
        '</tr>'
      );
    })
    .join('');

  return (
    toolbar +
    '<div class="table-responsive">' +
      '<table class="table table-bordered table-hover">' +
        '<thead><tr><th>Severity</th><th>Finding</th></tr></thead>' +
        '<tbody>' + rows + '</tbody>' +
      '</table>' +
    '</div>'
  );
}

export function renderApiOfflineBanner() {
  if (state.apiOnline !== false) return '';
  return (
    '<div class="alert alert-warning clearfix" style="margin-bottom:15px;" role="alert">' +
      '<div class="pull-right oca-banner-actions">' +
        '<button type="button" id="oca-retry-api" class="btn btn-default btn-xs" ' + (state.retryingConnection ? 'disabled' : '') + '>' +
          '<i class="fa fa-refresh' + (state.retryingConnection ? ' fa-spin' : '') + '" aria-hidden="true"></i> ' +
          (state.retryingConnection ? 'Checking...' : 'Retry') +
        '</button>' +
      '</div>' +
      '<i class="fa fa-exclamation-triangle" aria-hidden="true"></i> <strong>OCAudit API is temporarily unavailable.</strong> ' +
      esc(state.apiErrorMsg || SERVICE_UNAVAILABLE_MSG) +
      (state.score ? ' <span class="text-muted">Showing your last saved scan report below.</span>' : '') +
    '</div>'
  );
}

export function renderUpdateBanner() {
  const u = state.updateInfo;
  if (!u || !u.ok || !u.update_available || !u.latest_version) return '';
  if (state.updateDismissedVersion === u.latest_version) return '';

  const notesUrl = safeReleaseUrl(u.release_notes_url);
  const dlUrl = safeReleaseUrl(u.download_url);

  return (
    '<div class="alert alert-info clearfix" style="margin-bottom:15px;" role="status">' +
      '<button type="button" class="close" id="oca-dismiss-update" aria-label="Dismiss update notice" style="margin-left:10px;">&times;</button>' +
      (notesUrl || dlUrl
        ? '<div class="pull-right oca-banner-actions">' +
            (notesUrl
              ? '<a href="' + esc(notesUrl) + '" target="_blank" rel="noopener noreferrer" class="btn btn-default btn-xs">Release Notes</a> '
              : '') +
            (dlUrl
              ? '<a href="' + esc(dlUrl) + '" target="_blank" rel="noopener noreferrer" class="btn btn-primary btn-xs"><i class="fa fa-download" aria-hidden="true"></i> Download v' + esc(u.latest_version) + '</a>'
              : '') +
          '</div>'
        : '') +
      '<i class="fa fa-arrow-circle-up" aria-hidden="true"></i> <strong>Update available: OCAudit v' + esc(u.latest_version) + '</strong> ' +
      '<span class="text-muted">(installed: v' + esc(cfg.pluginVersion) + ')</span>' +
      (u.changelog ? '<div style="margin-top:4px;font-size:12px;">' + esc(u.changelog) + '</div>' : '') +
      (cfg.uiTheme === 'oc15'
        ? '<div class="text-muted" style="margin-top:2px;font-size:11.5px;">Download the ZIP and extract the <code>upload/</code> folder over your OpenCart root to update.</div>'
        : '<div class="text-muted" style="margin-top:2px;font-size:11.5px;">Download the <code>.ocmod.zip</code> and upload it in <strong>Extensions &rarr; Installer</strong> to update.</div>') +
    '</div>'
  );
}

function formatPlanDisplayName(tier) {
  const t = String(tier || '').toLowerCase();
  if (t === 'pro') return 'Pro';
  if (t === 'pro_yearly') return 'Pro Yearly';
  if (t === 'agency') return 'Agency';
  if (t === 'agency_yearly') return 'Agency Yearly';
  if (t === 'trial') return 'Trial';
  return t ? t.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase()) : 'Free';
}

export function renderDiagnostics() {
  const lic = getLicenseData();
  const u = state.updateInfo;
  const daysLeft = lic ? daysUntil(lic.current_period_end) : null;
  const srcLimit = getMonthlySourceScanLimit();
  const srcUsed = getMonthlySourceScansUsed();

  let versionStatus = '';
  if (u && u.ok && u.update_available && u.latest_version) {
    versionStatus = ' <span class="label label-info">v' + esc(u.latest_version) + ' available</span>';
  } else if (u && u.ok) {
    versionStatus = ' <span class="label label-success">Up to date</span>';
  } else if (state.updateCheckFailed) {
    versionStatus = ' <span class="label label-default">Unable to check</span>';
  }

  let planCellHtml = '<strong>Free</strong>';
  if (lic) {
    const statusRaw = String(lic.subscription_status || 'active').toLowerCase();
    const statusLabel = statusRaw === 'trialing' ? 'Trial' : statusRaw.charAt(0).toUpperCase() + statusRaw.slice(1);
    const statusCls = statusRaw === 'active' || statusRaw === 'trialing' ? 'label-success' : 'label-warning';
    planCellHtml =
      '<strong>' + esc(formatPlanDisplayName(lic.plan_tier)) + '</strong> ' +
      '<span class="label ' + statusCls + '">' + esc(statusLabel) + '</span>';
  } else if (cfg.hasApiKey && state.apiOnline === false) {
    planCellHtml = '<strong>Saved license</strong> <span class="label label-warning">Offline</span>';
  }

  const expiryText =
    lic && lic.current_period_end
      ? formatShortDate(lic.current_period_end) + (daysLeft !== null ? ' (' + daysLeft + ' day' + (daysLeft === 1 ? '' : 's') + ' left)' : '')
      : null;

  const domainText =
    lic && lic.domain ? lic.domain + (lic.is_staging ? ' (staging)' : '') : null;

  return (
    '<div class="table-responsive">' +
      '<table class="table table-bordered" style="margin-bottom:0;"><tbody>' +
        '<tr><th style="width:200px;">OpenCart Version</th><td>' + esc(cfg.ocVersion) + '</td></tr>' +
        '<tr><th>PHP Version</th><td>' + esc(cfg.phpVersion) + '</td></tr>' +
        '<tr><th>OCAudit Version</th><td>' +
          'v' + esc(cfg.pluginVersion) + versionStatus +
          ' <button type="button" id="oca-check-updates" class="btn btn-default btn-xs" style="margin-left:8px;" ' + (state.checkingUpdates || state.canModify === false ? 'disabled' : '') + '>' +
            '<i class="fa fa-refresh' + (state.checkingUpdates ? ' fa-spin' : '') + '" aria-hidden="true"></i> Check for updates' +
          '</button>' +
        '</td></tr>' +
        '<tr><th>Plan</th><td>' + planCellHtml + '</td></tr>' +
        (domainText ? '<tr><th>Licensed Domain</th><td>' + esc(domainText) + '</td></tr>' : '') +
        (expiryText ? '<tr><th>Valid Until</th><td>' + esc(expiryText) + '</td></tr>' : '') +
        '<tr><th>Monthly Deep Scans</th><td>' + esc(srcLimit > 0 ? srcUsed + ' / ' + srcLimit + ' used' : 'Not included on Free plan') + '</td></tr>' +
        '<tr><th>Last Store Audit</th><td>' + esc(state.scannedAt ? formatDate(state.scannedAt) : 'Never') + '</td></tr>' +
      '</tbody></table>' +
    '</div>'
  );
}
