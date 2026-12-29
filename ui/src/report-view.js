import { state, severityLabelClass } from './state.js';
import {
  esc,
  safeInt,
  shortFileName,
  renderDiffLines,
  extractNarrativeMarkdown,
  renderSafeMarkdown,
  formatInlineMd,
} from './formatters.js';
import { humanizeFinding } from './humanize.js';

export function renderSourceReportWorkspace(scanId) {
  const scan =
    state.sourceScanReports[scanId] && !state.sourceScanReports[scanId]._error
      ? state.sourceScanReports[scanId]
      : state.sourceScans.find((s) => s && s.id === scanId) || { id: scanId };

  const extName = scan.extension_name || 'Source Audit Report';
  const detail = state.sourceScanReports[scanId];
  const report = detail && !detail._error ? detail.report : null;

  const topBar =
    '<div class="oca-ds-toolbar">' +
      '<div class="oca-ds-toolbar-left">' +
        '<button type="button" id="oca-report-back" class="btn btn-default btn-sm">' +
          '<i class="fa fa-arrow-left" aria-hidden="true"></i> Back to Deep Scans' +
        '</button>' +
        '<strong>' + esc(extName) + '</strong>' +
      '</div>' +
    '</div>';

  if (state.loadingReportId === scanId) {
    return (
      topBar +
      '<div class="well text-center" style="margin:0;padding:24px;">' +
        '<i class="fa fa-spinner fa-spin" aria-hidden="true"></i> Loading security report...' +
      '</div>'
    );
  }

  if (detail && detail._error) {
    return topBar + '<div class="alert alert-danger" role="alert">' + esc(detail._error) + '</div>';
  }

  if (!report) {
    return topBar + '<div class="alert alert-warning" role="alert">Report details are currently unavailable. Please refresh and try again.</div>';
  }

  const allFindings = Array.isArray(report.findings) ? report.findings : [];

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (let i = 0; i < allFindings.length; i++) {
    const f = allFindings[i];
    if (!f) continue;
    const sev = String(f.severity || 'medium').toLowerCase();
    if (counts[sev] !== undefined) counts[sev]++;
  }

  const filterBtns = [
    { id: 'all', label: 'All (' + allFindings.length + ')' },
    { id: 'critical', label: 'Critical (' + counts.critical + ')' },
    { id: 'high', label: 'High (' + counts.high + ')' },
    { id: 'medium', label: 'Medium (' + counts.medium + ')' },
    { id: 'low', label: 'Low (' + counts.low + ')' },
  ];

  const summaryWell =
    allFindings.length > 0
      ? '<div class="well oca-report-meta-well">' +
          '<div class="btn-group btn-group-sm" role="group" aria-label="Filter findings by severity">' +
            filterBtns
              .map((b) => {
                const active = state.reportSeverityFilter === b.id;
                return (
                  '<button type="button" class="btn ' + (active ? 'btn-primary' : 'btn-default') + '" data-report-sev="' + esc(b.id) + '" aria-pressed="' + (active ? 'true' : 'false') + '">' +
                    esc(b.label) +
                  '</button>'
                );
              })
              .join('') +
          '</div>' +
        '</div>'
      : '';

  if (allFindings.length === 0) {
    return (
      topBar +
      '<div class="alert alert-success" style="margin-bottom:0;" role="status">' +
        '<i class="fa fa-check-circle" aria-hidden="true"></i> <strong>No security issues found.</strong>' +
      '</div>'
    );
  }

  const filtered = allFindings.filter((f) => {
    if (!f) return false;
    if (state.reportSeverityFilter === 'all') return true;
    return String(f.severity || 'medium').toLowerCase() === state.reportSeverityFilter;
  });

  if (filtered.length === 0) {
    return (
      topBar +
      summaryWell +
      '<p class="text-muted">No findings match the selected severity filter.</p>'
    );
  }

  const safeIdx = Math.max(0, Math.min(filtered.length - 1, safeInt(state.selectedFindingIdx)));
  const activeFinding = filtered[safeIdx];
  const activeHuman = humanizeFinding(activeFinding, extName);
  const sev = String(activeFinding.severity || 'medium').toLowerCase();
  const techTitle = activeFinding.title || activeFinding.name || 'Security Finding';
  const safeLineStart = safeInt(activeFinding.line_start);
  const lineSuffix = safeLineStart > 0 ? ':' + safeLineStart : '';
  const locStr = activeFinding.file_path
    ? String(activeFinding.file_path) + lineSuffix
    : '';
  const cvssNum = activeFinding.cvss !== null && activeFinding.cvss !== undefined ? Number(activeFinding.cvss) : NaN;
  const narrativeMd = extractNarrativeMarkdown(activeFinding);
  const showTechBody = Boolean(state.reportTechOpen);

  const railHtml = filtered
    .map((f, idx) => {
      const fSev = String(f.severity || 'medium').toLowerCase();
      const fHuman = humanizeFinding(f, extName);
      const isSel = idx === safeIdx;
      const fCat = String(f.vulnclass || '').trim();
      return (
        '<button type="button" class="list-group-item' + (isSel ? ' active' : '') + '" data-select-finding="' + idx + '" aria-current="' + (isSel ? 'true' : 'false') + '">' +
          '<div class="oca-rail-top">' +
            '<span class="label ' + severityLabelClass(fSev) + '" style="flex-shrink:0;">' + esc(fSev.toUpperCase()) + '</span>' +
            (fCat ? '<span class="oca-rail-cat">' + esc(fCat) + '</span>' : '') +
          '</div>' +
          '<div class="oca-rail-title">' + esc(fHuman.plainTitle) + '</div>' +
        '</button>'
      );
    })
    .join('');

  const pocKey = 'poc-' + safeIdx;
  const diffKey = 'diff-' + safeIdx;
  const locKey = 'loc-' + safeIdx;

  const techDetailsInner =
    '<div class="oca-tech-body">' +
      '<div class="oca-labels-row" style="margin-top:0;margin-bottom:8px;">' +
        (activeFinding.cwe ? '<span class="label label-default">' + esc(activeFinding.cwe) + '</span>' : '') +
        (Number.isFinite(cvssNum)
          ? '<span class="label label-default">CVSS ' + esc(cvssNum.toFixed(1)) + '</span>'
          : '') +
        (activeFinding.vulnclass ? '<span class="label label-info">' + esc(activeFinding.vulnclass) + '</span>' : '') +
      '</div>' +
      '<div class="oca-tech-subtitle">' + esc(techTitle) + '</div>' +
      (locStr || activeFinding.entry_point
        ? '<table class="table table-bordered table-condensed oca-meta-table"><tbody>' +
            (locStr
              ? '<tr><th>Location</th><td><div class="oca-meta-flex"><code>' + esc(locStr) + '</code>' +
                  '<button type="button" class="btn ' + (state.copiedKey === locKey ? 'btn-success' : 'btn-default') + ' btn-xs" style="flex-shrink:0;" data-copy-kind="loc" data-copy-key="' + locKey + '">' +
                    (state.copiedKey === locKey ? '&#10003; Copied' : 'Copy') +
                  '</button></div></td></tr>'
              : '') +
            (activeFinding.entry_point
              ? '<tr><th>Entry Point</th><td><code>' + esc(activeFinding.entry_point) + '</code></td></tr>'
              : '') +
          '</tbody></table>'
        : '') +
      (activeFinding.summary
        ? '<div class="oca-summary-well">' + formatInlineMd(esc(activeFinding.summary)) + '</div>'
        : '') +
      (narrativeMd ? '<div class="oca-md">' + renderSafeMarkdown(narrativeMd) + '</div>' : '') +
      (activeFinding.evidence_poc
        ? '<div class="oca-code-panel">' +
            '<div class="oca-code-panel-head">' +
              '<span><i class="fa fa-terminal" aria-hidden="true"></i> Proof of Concept</span>' +
              '<button type="button" class="btn ' + (state.copiedKey === pocKey ? 'btn-success' : 'btn-default') + ' btn-xs" data-copy-kind="poc" data-copy-key="' + pocKey + '">' +
                (state.copiedKey === pocKey ? '&#10003; Copied' : '<i class="fa fa-copy" aria-hidden="true"></i> Copy PoC') +
              '</button>' +
            '</div>' +
            '<pre class="oca-code-pre">' + esc(activeFinding.evidence_poc) + '</pre>' +
          '</div>'
        : '') +
      (activeFinding.patch_unified_diff
        ? '<div class="oca-code-panel">' +
            '<div class="oca-code-panel-head">' +
              '<span><i class="fa fa-code" aria-hidden="true"></i> Recommended Fix Patch' +
                (activeFinding.file_path ? ' &mdash; <code>' + esc(shortFileName(activeFinding.file_path)) + '</code>' : '') +
              '</span>' +
              '<button type="button" class="btn ' + (state.copiedKey === diffKey ? 'btn-success' : 'btn-default') + ' btn-xs" data-copy-kind="diff" data-copy-key="' + diffKey + '">' +
                (state.copiedKey === diffKey ? '&#10003; Copied' : '<i class="fa fa-copy" aria-hidden="true"></i> Copy Patch') +
              '</button>' +
            '</div>' +
            '<pre class="oca-diff-pre">' + renderDiffLines(activeFinding.patch_unified_diff) + '</pre>' +
          '</div>'
        : '') +
    '</div>';

  const detailHtml =
    '<div class="oca-detail-col">' +
      '<div class="panel panel-default">' +
        '<div class="panel-heading">' +
          '<div class="oca-detail-heading">' +
            '<div class="oca-labels-row" style="margin-top:0;">' +
              '<span class="label ' + severityLabelClass(sev) + '">' + esc(sev.toUpperCase()) + '</span>' +
            '</div>' +
            '<span class="text-muted" style="font-size:11.5px;">Issue ' + (safeIdx + 1) + ' of ' + filtered.length + '</span>' +
          '</div>' +
          '<div class="oca-detail-title">' + esc(activeHuman.plainTitle) + '</div>' +
        '</div>' +
        '<div class="panel-body">' +
          '<table class="table table-bordered table-condensed oca-biz-table"><tbody>' +
            (activeFinding.vulnclass
              ? '<tr>' +
                  '<th>Category</th>' +
                  '<td><strong>' + esc(activeFinding.vulnclass) + '</strong></td>' +
                '</tr>'
              : '') +
            '<tr>' +
              '<th>Who can exploit this</th>' +
              '<td><strong class="' + activeHuman.attackerCss + '">' + esc(activeHuman.attackerLabel) + '</strong></td>' +
            '</tr>' +
            '<tr>' +
              '<th>What is at risk</th>' +
              '<td>' + activeHuman.riskTags.map((t) => '<span class="oca-risk-tag">' + esc(t) + '</span>').join('') + '</td>' +
            '</tr>' +
            '<tr>' +
              '<th>Recommended timing</th>' +
              '<td>' + esc(activeHuman.recommendedTiming) + '</td>' +
            '</tr>' +
          '</tbody></table>' +

          '<div class="oca-biz-section">' +
            '<h4 class="oca-biz-heading">What is wrong</h4>' +
            '<p class="oca-biz-text">' + esc(activeHuman.plainSummary) + '</p>' +
          '</div>' +

          (activeHuman.businessImpact.length > 0
            ? '<div class="oca-biz-section">' +
                '<h4 class="oca-biz-heading">What an attacker could actually do to your business</h4>' +
                '<ul class="oca-impact-list">' +
                  activeHuman.businessImpact.map((item) => '<li>' + esc(item) + '</li>').join('') +
                '</ul>' +
              '</div>'
            : '') +

          '<div class="oca-tech-box">' +
            '<button type="button" id="oca-toggle-tech-details" class="oca-tech-toggle" aria-expanded="' + (showTechBody ? 'true' : 'false') + '">' +
              '<span>' + (showTechBody ? '&#9662; ' : '&#9656; ') + 'Technical Details &amp; Fix Patch (for Developers)</span>' +
              '<span class="oca-tech-toggle-meta">' +
                (activeFinding.file_path ? '<code>' + esc(shortFileName(activeFinding.file_path) + lineSuffix) + '</code>' : '') +
                (activeFinding.cwe ? '<span>&middot; ' + esc(activeFinding.cwe) + '</span>' : '') +
              '</span>' +
            '</button>' +
            (showTechBody ? techDetailsInner : '') +
          '</div>' +
        '</div>' +
        (filtered.length > 1
          ? '<div class="oca-detail-footer">' +
              '<button type="button" id="oca-finding-prev" class="btn btn-default btn-xs" ' + (safeIdx <= 0 ? 'disabled' : '') + '>&larr; Previous</button>' +
              '<span class="text-muted" style="font-size:12px;">' + (safeIdx + 1) + ' / ' + filtered.length + '</span>' +
              '<button type="button" id="oca-finding-next" class="btn btn-default btn-xs" ' + (safeIdx >= filtered.length - 1 ? 'disabled' : '') + '>Next &rarr;</button>' +
            '</div>'
          : '') +
      '</div>' +
    '</div>';

  return (
    topBar +
    summaryWell +
    '<div class="oca-report-grid">' +
      '<div class="list-group oca-finding-rail" id="oca-finding-rail" role="navigation" aria-label="Security issues list">' + railHtml + '</div>' +
      detailHtml +
    '</div>'
  );
}
