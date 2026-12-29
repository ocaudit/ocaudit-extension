import {
  state,
  getTrialPlan,
  getDefaultPaidPlan,
  getPaidCtaLabel,
  isPaidPlanActive,
  getMonthlySourceScanLimit,
  getMonthlySourceScansUsed,
  hasSourceScanAccess,
} from './state.js';
import {
  esc,
  safeInt,
  formatDate,
  formatBytes,
  formatDuration,
} from './formatters.js';
import { renderSourceReportWorkspace } from './report-view.js';

function getPipelineStepIndex(scan) {
  const st = String(scan.status || 'queued');
  if (st === 'queued') return 0;
  const stage = String(scan.progress_stage || '').toLowerCase();
  if (stage === 'downloading' || stage === 'sanitizing') return 0;
  if (stage === 'unpacking') return 1;
  if (stage === 'auditing') return 2;
  if (stage === 'verifying') return 3;
  if (stage === 'validating_patches') return 4;
  if (st === 'completed') return 5;
  return 2;
}

function renderLiveScanCard(scan) {
  const steps = ['Queued', 'Unpacking', 'Auditing', 'Verifying', 'Finalizing'];
  const currentIdx = getPipelineStepIndex(scan);
  const pct = Math.min(95, Math.max(12, Math.round(((currentIdx + 0.5) / steps.length) * 100)));
  const elapsed = formatDuration(scan.started_at || scan.created_at, null);
  const detail =
    'Scanning in the background. You can safely close or leave this page and check back when it finishes.';

  return (
    '<div class="alert alert-info" role="status" style="margin-bottom:12px;">' +
      '<div class="clearfix" style="margin-bottom:6px;">' +
        '<strong><i class="fa fa-spinner fa-spin" aria-hidden="true"></i> ' +
          esc(scan.extension_name || 'Extension') +
        '</strong> ' +
        '<span class="label label-primary">' + esc(scan.status === 'queued' ? 'Queued' : 'Running') + '</span>' +
        (elapsed ? '<span class="pull-right text-muted" style="font-size:12px;">' + esc(elapsed) + ' elapsed</span>' : '') +
      '</div>' +
      '<div style="font-size:12.5px;margin-bottom:6px;">' + esc(detail) + '</div>' +
      '<div class="progress oca-ds-progress">' +
        '<div class="progress-bar progress-bar-striped progress-bar-animated active" role="progressbar" aria-valuenow="' + pct + '" aria-valuemin="0" aria-valuemax="100" style="width:' + pct + '%;"></div>' +
      '</div>' +
      '<div class="oca-ds-live-steps">' +
        steps
          .map((label, idx) => {
            const cls = idx < currentIdx ? 'is-done' : idx === currentIdx ? 'is-active' : '';
            const prefix = idx < currentIdx ? '&#10003; ' : idx === currentIdx ? '&bull; ' : '';
            return '<span class="oca-ds-step ' + cls + '">' + prefix + esc(label) + '</span>';
          })
          .join('') +
      '</div>' +
    '</div>'
  );
}

export function renderSourceScansTab() {
  if (state.canModify === false) {
    return (
      '<div class="alert alert-info" style="margin-bottom:0;" role="status">' +
        '<i class="fa fa-lock" aria-hidden="true"></i> Administrator <strong>modify</strong> permission is required to run Deep Source Scans or view exploit reports.' +
      '</div>'
    );
  }

  const limit = getMonthlySourceScanLimit();
  const used = getMonthlySourceScansUsed();
  const remaining = Math.max(0, limit - used);
  const trial = getTrialPlan();
  const defaultPaid = getDefaultPaidPlan();

  if (!hasSourceScanAccess()) {
    const trialLabel = trial
      ? (/^start\b/i.test(String(trial.name || '')) ? String(trial.name) : 'Start ' + String(trial.name || '7-Day Free Trial'))
      : '';
    return (
      '<div class="alert alert-info clearfix" style="margin-bottom:0;" role="status">' +
        (trial || defaultPaid
          ? '<div class="pull-right oca-banner-actions">' +
              (trial
                ? '<button type="button" class="btn btn-success btn-xs" data-start-instant-trial="1" ' + (state.startingTrial ? 'disabled' : '') + '>' +
                    (state.startingTrial ? 'Activating...' : esc(trialLabel)) +
                  '</button> '
                : '') +
              (defaultPaid ? '<button type="button" class="btn btn-default btn-xs" data-open-checkout="' + esc(defaultPaid.tier) + '">' + esc(getPaidCtaLabel()) + '</button>' : '') +
            '</div>'
          : '') +
        '<i class="fa fa-lock" aria-hidden="true"></i> <strong>Deep Source Scan</strong> analyzes extension source code line-by-line with verified fix patches. Start a 1-click free trial (no email or card) to run 3 scans.' +
      '</div>'
    );
  }

  // Dedicated Full-Width Report Workspace (native OpenCart panels — never blows out table!)
  if (state.activeReportScanId) {
    return '<div class="oca-ds-wrap">' + renderSourceReportWorkspace(state.activeReportScanId) + '</div>';
  }

  const quotaPct = limit > 0 ? Math.min(100, Math.round((used / limit) * 100)) : 0;
  const toolbar =
    '<div class="oca-ds-toolbar">' +
      '<div class="oca-ds-toolbar-left">' +
        '<span>Monthly quota: <strong>' + used + ' / ' + limit + '</strong> used (' + remaining + ' remaining)</span>' +
        '<span class="oca-ds-quota-bar" aria-hidden="true"><span class="oca-ds-quota-fill' + (remaining <= 0 ? ' is-full' : '') + '" style="display:block;width:' + quotaPct + '%;"></span></span>' +
      '</div>' +
      '<div class="oca-ds-toolbar-actions">' +
        '<button type="button" id="oca-refresh-source-scans" class="btn btn-default btn-sm" ' + (state.sourceScansLoading ? 'disabled' : '') + '>' +
          '<i class="fa fa-refresh' + (state.sourceScansLoading ? ' fa-spin' : '') + '" aria-hidden="true"></i> Refresh' +
        '</button>' +
        (remaining <= 0 && !isPaidPlanActive() && defaultPaid
          ? '<button type="button" class="btn btn-success btn-sm" data-open-checkout="' + esc(defaultPaid.tier) + '"><i class="fa fa-shopping-cart" aria-hidden="true"></i> Upgrade Quota</button>'
          : '') +
        '<button type="button" id="oca-open-source-modal-tab" class="btn btn-primary btn-sm" ' + (remaining <= 0 ? 'disabled' : '') + '>' +
          '<i class="fa fa-plus" aria-hidden="true"></i> New Deep Scan' +
        '</button>' +
      '</div>' +
    '</div>';

  const errBanner = state.sourceScansError
    ? '<div class="alert alert-danger" role="alert">' + esc(state.sourceScansError) + '</div>'
    : '';

  if (state.sourceScans.length === 0) {
    return (
      '<div class="oca-ds-wrap">' +
        toolbar +
        errBanner +
        '<div class="well text-center" style="margin-bottom:0;padding:24px 16px;">' +
          '<p style="margin:0 0 10px;"><strong>No deep source code scans yet.</strong> Select any installed module, payment gateway, theme, or OCMOD/VQMod for deep source code security auditing and fix patches.</p>' +
          '<button type="button" id="oca-open-source-modal-empty" class="btn btn-primary btn-sm" ' + (remaining <= 0 ? 'disabled' : '') + '>' +
            '<i class="fa fa-code" aria-hidden="true"></i> Start First Deep Scan' +
          '</button>' +
        '</div>' +
      '</div>'
    );
  }

  const activeScans = state.sourceScans.filter((s) => s && (s.status === 'queued' || s.status === 'running'));
  const liveHtml = activeScans.map(renderLiveScanCard).join('');

  const rows = state.sourceScans
    .map((scan) => {
      const st = String(scan.status || 'queued');
      const isDone = st === 'completed';
      const isFailed = st === 'failed';
      const fs = scan.findings_summary || null;
      const dur = formatDuration(scan.started_at || scan.created_at, scan.completed_at);

      let statusHtml = '<span class="label label-info"><i class="fa fa-clock-o" aria-hidden="true"></i> Queued</span>';
      if (st === 'running') {
        statusHtml = '<span class="label label-primary"><i class="fa fa-spinner fa-spin" aria-hidden="true"></i> Running</span>';
      } else if (isDone) {
        statusHtml = '<span class="label label-success">Completed</span>';
      } else if (isFailed) {
        statusHtml = '<span class="label label-danger">Failed</span>';
      }

      let findingsHtml = '<span class="text-muted">&mdash;</span>';
      if (isDone && fs) {
        const cTotal = safeInt(fs.total);
        const cCrit = safeInt(fs.critical);
        const cHigh = safeInt(fs.high);
        const cMed = safeInt(fs.medium);
        const cLow = safeInt(fs.low);
        if (cTotal === 0) {
          findingsHtml = '<span class="label label-success">0 issues</span>';
        } else {
          const badges = [];
          if (cCrit > 0) badges.push('<span class="label label-danger">Critical: ' + cCrit + '</span>');
          if (cHigh > 0) badges.push('<span class="label label-high">High: ' + cHigh + '</span>');
          if (cMed > 0) badges.push('<span class="label label-medium">Medium: ' + cMed + '</span>');
          if (cLow > 0) badges.push('<span class="label label-info">Low: ' + cLow + '</span>');
          findingsHtml =
            badges.length > 0
              ? '<div class="oca-labels-row" style="margin-top:0;">' + badges.join('') + '</div>'
              : '<span class="label label-default">' + cTotal + ' finding(s)</span>';
        }
      } else if (isFailed && scan.error_message) {
        findingsHtml = '<span class="text-danger" style="font-size:12px;">' + esc(scan.error_message) + '</span>';
      } else if (st === 'running' || st === 'queued') {
        findingsHtml = '<span class="text-muted" style="font-size:12px;">In progress&hellip;</span>';
      }

      const canDelete = isDone || isFailed;
      const isDeleting = state.deletingScanId === scan.id;
      const deleteDisabled = Boolean(state.deletingScanId);
      const deleteBtnHtml = canDelete
        ? '<button type="button" class="btn btn-danger btn-xs" data-delete-scan="' + esc(scan.id) + '" data-delete-name="' + esc(scan.extension_name || 'Extension') + '" title="Delete scan" aria-label="Delete scan"' + (deleteDisabled ? ' disabled' : '') + '>' +
            '<i class="fa ' + (isDeleting ? 'fa-spinner fa-spin' : 'fa-trash') + '" aria-hidden="true"></i>' +
            '<span class="oca-oc15-only">' + (isDeleting ? 'Deleting...' : 'Delete') + '</span>' +
          '</button>'
        : '';

      let actionHtml = '<span class="text-muted">&mdash;</span>';
      if (isDone) {
        actionHtml =
          '<span class="oca-ds-row-actions">' +
            '<button type="button" class="btn btn-primary btn-xs" data-open-report="' + esc(scan.id) + '"' + (isDeleting ? ' disabled' : '') + '>' +
              '<i class="fa fa-search" aria-hidden="true"></i> View Report' +
            '</button>' +
            deleteBtnHtml +
          '</span>';
      } else if (isFailed) {
        actionHtml = '<span class="oca-ds-row-actions">' + deleteBtnHtml + '</span>';
      }

      const rowMeta = [];
      if (scan.file_size_bytes) rowMeta.push(esc(formatBytes(scan.file_size_bytes)));
      if (dur) rowMeta.push(esc(dur));

      return (
        '<tr' + (isDone ? ' class="oca-ds-row-clickable" data-open-report-card="' + esc(scan.id) + '"' : '') + '>' +
          '<td>' +
            '<strong>' + esc(scan.extension_name || 'Extension') + '</strong>' +
            (rowMeta.length > 0
              ? '<div class="text-muted" style="font-size:11.5px;margin-top:2px;">' + rowMeta.join(' &middot; ') + '</div>'
              : '') +
          '</td>' +
          '<td style="white-space:nowrap;">' + statusHtml + '</td>' +
          '<td>' + findingsHtml + '</td>' +
          '<td style="white-space:nowrap;">' + esc(formatDate(scan.created_at)) + '</td>' +
          '<td class="text-right" style="white-space:nowrap;">' + actionHtml + '</td>' +
        '</tr>'
      );
    })
    .join('');

  return (
    '<div class="oca-ds-wrap">' +
      toolbar +
      errBanner +
      liveHtml +
      '<div class="table-responsive">' +
        '<table class="table table-bordered table-hover" style="margin-bottom:0;">' +
          '<thead><tr><th>Extension</th><th>Status</th><th>Findings</th><th>Date</th><th class="text-right">Action</th></tr></thead>' +
          '<tbody>' + rows + '</tbody>' +
        '</table>' +
      '</div>' +
    '</div>'
  );
}
