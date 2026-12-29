import {
  SERVICE_UNAVAILABLE_MSG,
  POLL_INTERVAL_MS,
  ACTIVE_SCAN_POLL_INTERVAL_MS,
  KEY_PREFIX_LEN,
  DISMISSED_UPDATE_STORAGE_KEY,
  SCORE_WEIGHTS,
  SEVERITY_SORT_ORDER,
  root,
  cfg,
  state,
  runtime,
  triggerRender,
  getOrderPollHandler,
  hasActiveSourceScan,
} from './state.js';
import { safeInt } from './formatters.js';

// ---------------------------------------------------------------------------
// Timers, Polling & Lifecycle Listeners
// ---------------------------------------------------------------------------

let lifecycleBound = false;

function clearAllTimers() {
  const clearInt = typeof window !== 'undefined' ? window.clearInterval.bind(window) : clearInterval;
  const clearTo = typeof window !== 'undefined' ? window.clearTimeout.bind(window) : clearTimeout;

  if (runtime.pollTimer) {
    clearInt(runtime.pollTimer);
    runtime.pollTimer = null;
  }
  if (runtime.orderPollTimer) {
    clearInt(runtime.orderPollTimer);
    runtime.orderPollTimer = null;
  }
  if (runtime.copyResetTimer) {
    clearTo(runtime.copyResetTimer);
    runtime.copyResetTimer = null;
  }
}

export function syncPolling() {
  if (typeof window === 'undefined') return;

  const shouldPollScans = state.apiOnline !== false && cfg.hasApiKey && hasActiveSourceScan();
  if (shouldPollScans) {
    if (!runtime.pollTimer) {
      runtime.pollTimer = window.setInterval(() => {
        if (typeof document === 'undefined' || !document.hidden) refreshSourceScans(true);
      }, ACTIVE_SCAN_POLL_INTERVAL_MS);
    }
  } else if (runtime.pollTimer) {
    window.clearInterval(runtime.pollTimer);
    runtime.pollTimer = null;
  }

  const shouldPollOrder =
    state.apiOnline !== false &&
    state.modalOpen &&
    state.modalKind === 'checkout' &&
    Boolean(state.pendingOrder) &&
    state.pendingOrder.order_status === 'pending_payment';

  if (shouldPollOrder) {
    if (!runtime.orderPollTimer) {
      runtime.orderPollTimer = window.setInterval(() => {
        if (typeof document === 'undefined' || !document.hidden) {
          const pollOrder = getOrderPollHandler();
          if (pollOrder) pollOrder(true);
        }
      }, POLL_INTERVAL_MS);
    }
  } else if (runtime.orderPollTimer) {
    window.clearInterval(runtime.orderPollTimer);
    runtime.orderPollTimer = null;
  }
}

export function bindLifecycleListeners() {
  if (lifecycleBound || typeof window === 'undefined' || typeof document === 'undefined') return;
  lifecycleBound = true;

  window.addEventListener('beforeunload', clearAllTimers);
  window.addEventListener('pagehide', clearAllTimers);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) return;
    if (runtime.pollTimer) refreshSourceScans(true);
    if (runtime.orderPollTimer) {
      const pollOrder = getOrderPollHandler();
      if (pollOrder) pollOrder(true);
    }
  });
}

// ---------------------------------------------------------------------------
// API Transport & Offline Recovery
// ---------------------------------------------------------------------------

export function markApiOffline(message) {
  state.apiOnline = false;
  state.apiErrorMsg = message || SERVICE_UNAVAILABLE_MSG;
  syncPolling();
}

export function markApiOnline() {
  state.apiOnline = true;
  state.apiErrorMsg = null;
}

export async function callAction(action, body, extraQuery) {
  if (!cfg.ajaxUrl) {
    const err = new Error('OCAudit AJAX endpoint is not configured.');
    err.code = 'MISSING_AJAX_URL';
    err.apiUnreachable = false;
    throw err;
  }

  const sep = cfg.ajaxUrl.indexOf('?') === -1 ? '?' : '&';
  const url = cfg.ajaxUrl + sep + 'action=' + encodeURIComponent(action) + (extraQuery || '');
  const opts =
    body !== undefined
      ? {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
          credentials: 'same-origin',
        }
      : { method: 'GET', credentials: 'same-origin' };

  let res;
  try {
    res = await fetch(url, opts);
  } catch (_netErr) {
    const err = new Error(SERVICE_UNAVAILABLE_MSG);
    err.code = 'API_UNAVAILABLE';
    err.apiUnreachable = true;
    markApiOffline(SERVICE_UNAVAILABLE_MSG);
    throw err;
  }

  let data = null;
  try {
    data = await res.json();
  } catch (_e) {
    const msg =
      res.status >= 500
        ? SERVICE_UNAVAILABLE_MSG
        : 'Unable to process request right now. Please refresh the page and try again.';
    const err = new Error(msg);
    err.code = res.status >= 500 ? 'API_UNAVAILABLE' : 'INVALID_RESPONSE';
    err.apiUnreachable = res.status >= 500;
    if (err.apiUnreachable) markApiOffline(msg);
    throw err;
  }

  if (!res.ok) {
    // INVOICE_EMAIL_FAILED (HTTP 502) is a non-retryable notice, not an API outage.
    const isUnavailable = Boolean(
      (data && (data.api_unreachable || data.error === 'API_UNAVAILABLE')) ||
        (res.status >= 500 && (!data || data.error !== 'INVOICE_EMAIL_FAILED'))
    );
    const msg = isUnavailable
      ? SERVICE_UNAVAILABLE_MSG
      : (data && (data.message || data.error)) || 'Request failed. Please try again.';
    const err = new Error(msg);
    err.code = isUnavailable ? 'API_UNAVAILABLE' : (data && data.error) || 'REQUEST_ERROR';
    err.apiUnreachable = isUnavailable;
    if (isUnavailable) markApiOffline(msg);
    throw err;
  }
  return data;
}

// ---------------------------------------------------------------------------
// Scoring, Sorting & State Hydration
// ---------------------------------------------------------------------------

export function computeLocalScore(findings, locked) {
  const list = Array.isArray(findings) ? findings : [];
  const counts = { critical: 0, high: 0, medium: 0, low: 0, pass: 0 };
  let deduction = 0;

  for (let i = 0; i < list.length; i++) {
    const f = list[i];
    if (!f) continue;
    if (f.status === 'pass') {
      counts.pass++;
      continue;
    }
    const sev = f.severity || 'low';
    if (counts[sev] !== undefined) counts[sev]++;
    deduction += SCORE_WEIGHTS[sev] || 0;
  }

  if (locked) {
    const lc = safeInt(locked.critical);
    const lh = safeInt(locked.high);
    counts.critical += lc;
    counts.high += lh;
    deduction += lc * SCORE_WEIGHTS.critical + lh * SCORE_WEIGHTS.high;
  }

  const score = Math.max(0, 100 - deduction);
  let band = 'Critical Action Required';
  let cls = 'oca-score-crit';
  if (score >= 90) {
    band = 'Strong';
    cls = 'oca-score-strong';
  } else if (score >= 70) {
    band = 'Needs Attention';
    cls = 'oca-score-warn';
  } else if (score >= 40) {
    band = 'At Risk';
    cls = 'oca-score-risk';
  }

  return { score, band, cls, counts };
}

export function sortFindings(list) {
  return (Array.isArray(list) ? list : []).slice().sort((a, b) => {
    if (a.status !== b.status) return a.status === 'fail' ? -1 : 1;
    return (SEVERITY_SORT_ORDER[a.severity] ?? 9) - (SEVERITY_SORT_ORDER[b.severity] ?? 9);
  });
}

export function applySourceScansPayload(srcPayload) {
  if (srcPayload && srcPayload.ok && srcPayload.data) {
    state.sourceScans = Array.isArray(srcPayload.data.scans) ? srcPayload.data.scans : [];
    state.sourceQuota = srcPayload.data.quota || null;
    state.sourceScansError = null;
  } else if (srcPayload && !srcPayload.ok && srcPayload.error !== 'NO_API_KEY') {
    if (srcPayload.api_unreachable) {
      markApiOffline(srcPayload.message || SERVICE_UNAVAILABLE_MSG);
    }
    state.sourceScansError = srcPayload.message || null;
  }
  syncPolling();
}

export async function loadInitialState(isRetry, preserveScanResults) {
  if (runtime.bootstrapInFlight) return;
  runtime.bootstrapInFlight = true;

  if (isRetry) {
    state.retryingConnection = true;
    state.scanError = null;
    triggerRender();
  }

  let shouldSyncPendingOrder = false;
  try {
    const res = await callAction('bootstrap');
    if (res.api_online === false) {
      markApiOffline(res.api_status_message || SERVICE_UNAVAILABLE_MSG);
    } else {
      markApiOnline();
    }
    state.canModify = res.can_modify !== false;
    state.license = res.license || null;
    if (typeof res.has_api_key === 'boolean') cfg.hasApiKey = res.has_api_key;
    if (typeof res.key_prefix === 'string') cfg.keyPrefix = res.key_prefix;
    if (res.api_online !== false && Array.isArray(res.plans)) {
      state.plans = res.plans;
      state.plansLoaded = true;
    } else if (Array.isArray(res.plans) && res.plans.length > 0) {
      state.plans = res.plans;
      state.plansLoaded = true;
    }
    state.pendingOrder = res.pending_order || null;
    shouldSyncPendingOrder = res.api_online !== false && Boolean(state.pendingOrder);
    state.updateInfo = res.update_info || null;
    state.updateCheckFailed = false;
    try {
      state.updateDismissedVersion =
        typeof window !== 'undefined' && window.localStorage
          ? window.localStorage.getItem(DISMISSED_UPDATE_STORAGE_KEY) || null
          : null;
    } catch (_e) {
      state.updateDismissedVersion = null;
    }
    if (res.auto_activated) {
      state.licenseMsg = {
        ok: true,
        text: 'Payment confirmed — your plan has been activated automatically on this store.',
      };
    }
    applySourceScansPayload(res.source_scans);
    if (!preserveScanResults && res.last_report && Array.isArray(res.last_report.findings)) {
      state.findings = sortFindings(res.last_report.findings);
      state.inventory = Array.isArray(res.last_report.inventory) ? res.last_report.inventory : [];
      state.lockedFindings = res.last_report.locked_findings || { critical: 0, high: 0, total: 0 };
      state.evaluationMeta = res.last_report.evaluation_meta || null;
      state.scannedAt = res.last_report.scanned_at || null;
      state.score = computeLocalScore(state.findings, state.lockedFindings);
      const hasIssues = state.findings.some((f) => f.status === 'fail');
      state.severityFilter = hasIssues ? 'issues' : 'all';
    }
    syncPolling();
  } catch (err) {
    markApiOffline(err.message || SERVICE_UNAVAILABLE_MSG);
    if (!state.license) {
      state.license = { ok: false, api_unreachable: true, message: SERVICE_UNAVAILABLE_MSG };
    }
  } finally {
    runtime.bootstrapInFlight = false;
    state.loadingInitial = false;
    state.retryingConnection = false;
    triggerRender();
  }

  if (shouldSyncPendingOrder) {
    const pollOrder = getOrderPollHandler();
    if (pollOrder) {
      pollOrder(true);
    }
  }
}

export async function refreshSourceScans(silent) {
  if (!cfg.hasApiKey || runtime.sourceScansInFlight) return;
  runtime.sourceScansInFlight = true;

  const prevSnapshot = silent
    ? JSON.stringify({
        scans: state.sourceScans,
        quota: state.sourceQuota,
        err: state.sourceScansError,
        online: state.apiOnline,
      })
    : null;

  if (!silent) {
    state.sourceScansLoading = true;
    triggerRender();
  }
  try {
    const res = await callAction('list_source_scans');
    if (res && res.ok) {
      markApiOnline();
    }
    applySourceScansPayload(res);
  } catch (err) {
    if (!silent) state.sourceScansError = err.message;
    syncPolling();
  } finally {
    runtime.sourceScansInFlight = false;
    state.sourceScansLoading = false;
    if (!silent) {
      triggerRender();
    } else {
      const nextSnapshot = JSON.stringify({
        scans: state.sourceScans,
        quota: state.sourceQuota,
        err: state.sourceScansError,
        online: state.apiOnline,
      });
      if (nextSnapshot !== prevSnapshot) {
        triggerRender();
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Report, License, Export, Store Audit & Update Actions
// ---------------------------------------------------------------------------

export async function openSourceReport(scanId) {
  if (!scanId) return;
  state.activeReportScanId = scanId;
  state.reportSeverityFilter = 'all';
  state.selectedFindingIdx = 0;
  state.reportTechOpen = false;

  // Allow re-fetching if the previous attempt ended in an error.
  if (state.sourceScanReports[scanId] && !state.sourceScanReports[scanId]._error) {
    triggerRender();
    return;
  }

  state.loadingReportId = scanId;
  triggerRender();
  try {
    const res = await callAction('get_source_scan', undefined, '&scan_id=' + encodeURIComponent(scanId));
    if (res.ok && res.data) {
      markApiOnline();
      state.sourceScanReports[scanId] = res.data;
      state.sourceScans = state.sourceScans.map((s) => (s.id === scanId ? Object.assign({}, s, res.data) : s));
    } else {
      if (res && res.api_unreachable) {
        markApiOffline(res.message || SERVICE_UNAVAILABLE_MSG);
      }
      state.sourceScanReports[scanId] = { _error: (res && res.message) || 'Failed to load report.' };
    }
  } catch (err) {
    state.sourceScanReports[scanId] = { _error: err.message || 'Failed to load report.' };
  } finally {
    if (state.loadingReportId === scanId) {
      state.loadingReportId = null;
    }
    triggerRender();
  }
}

export function closeSourceReport() {
  state.activeReportScanId = null;
  state.reportSeverityFilter = 'all';
  state.selectedFindingIdx = 0;
  state.reportTechOpen = false;
  triggerRender();
}

export async function deleteSourceScan(scanId) {
  if (!scanId || state.deletingScanId) return;
  state.deletingScanId = scanId;
  state.sourceScansError = null;
  triggerRender();

  try {
    const res = await callAction('delete_source_scan', { scan_id: scanId });
    if (res && res.ok) {
      markApiOnline();
      state.sourceScans = state.sourceScans.filter((s) => s && s.id !== scanId);
      if (state.sourceScanReports[scanId]) {
        delete state.sourceScanReports[scanId];
      }
      if (state.activeReportScanId === scanId) {
        state.activeReportScanId = null;
        state.reportSeverityFilter = 'all';
        state.selectedFindingIdx = 0;
        state.reportTechOpen = false;
      }
      if (res.data && res.data.quota) {
        state.sourceQuota = res.data.quota;
      }
      syncPolling();
    } else {
      if (res && res.api_unreachable) {
        markApiOffline(res.message || SERVICE_UNAVAILABLE_MSG);
      }
      state.sourceScansError = (res && res.message) || 'Failed to delete scan.';
    }
  } catch (err) {
    state.sourceScansError = err.message || 'Failed to delete scan.';
  } finally {
    if (state.deletingScanId === scanId) {
      state.deletingScanId = null;
    }
    triggerRender();
  }
}

export async function handleSaveKey(e) {
  e.preventDefault();
  if (state.savingKey) return;
  const input = root ? root.querySelector('#oca-api-key-input') : null;
  const apiKey = (input ? input.value : state.apiKeyDraft).trim();
  state.apiKeyDraft = apiKey;

  if (!apiKey) {
    state.licenseMsg = { ok: false, text: 'Enter your license key first.' };
    triggerRender();
    return;
  }

  const wasOffline = state.apiOnline === false;
  state.savingKey = true;
  state.licenseMsg = { ok: true, text: 'Activating license...' };
  triggerRender();

  try {
    const res = await callAction('activate_license', { api_key: apiKey });
    if (res.ok) {
      markApiOnline();
      cfg.hasApiKey = true;
      cfg.keyPrefix = apiKey.slice(0, KEY_PREFIX_LEN);
      state.license = res;
      state.pendingOrder = null;
      state.editingKey = false;
      state.apiKeyDraft = '';
      const tierLabel = res.data && res.data.plan_tier ? String(res.data.plan_tier).toUpperCase() : 'ACTIVE';
      state.licenseMsg = {
        ok: true,
        text: 'License activated (' + tierLabel + ').',
      };
      await refreshSourceScans(true);
      if (wasOffline && !state.plansLoaded) {
        loadInitialState(false, true);
      }
    } else {
      if (res.api_unreachable) markApiOffline(res.message || SERVICE_UNAVAILABLE_MSG);
      state.licenseMsg = { ok: false, text: res.message || 'Activation failed.' };
    }
  } catch (err) {
    state.licenseMsg = { ok: false, text: err.message || 'Activation failed.' };
  } finally {
    state.savingKey = false;
    triggerRender();
  }
}

export async function runAudit() {
  if (state.scanning) return;
  const wasOffline = state.apiOnline === false;
  state.scanning = true;
  state.scanError = null;
  state.progressPct = 50;
  state.progressLabel = 'Scanning store configuration and extensions...';
  triggerRender();

  let recoveredFromOffline = false;
  try {
    const res = await callAction('scan_step', { step: 'evaluate' });

    if (res.ok === false) {
      const msg = res.message || SERVICE_UNAVAILABLE_MSG;
      if (res.api_unreachable) {
        markApiOffline(msg);
      }
      state.scanError = msg;
      state.progressPct = 0;
      state.progressLabel = '';
      return;
    }

    markApiOnline();
    recoveredFromOffline = wasOffline;
    const nextFindings = Array.isArray(res.findings) ? sortFindings(res.findings) : [];
    const nextInventory = Array.isArray(res.inventory) ? res.inventory : [];
    const nextLocked = res.locked_findings || { critical: 0, high: 0, total: 0 };
    const nextMeta = res.evaluation_meta || null;

    state.findings = nextFindings;
    state.inventory = nextInventory;
    state.lockedFindings = nextLocked;
    state.evaluationMeta = nextMeta;
    state.score = computeLocalScore(nextFindings, nextLocked);
    state.scannedAt = new Date().toISOString();
    state.severityFilter = nextFindings.some((f) => f.status === 'fail') ? 'issues' : 'all';

    await callAction('save_report', {
      findings: state.findings,
      inventory: state.inventory,
      locked_findings: state.lockedFindings,
      evaluation_meta: state.evaluationMeta,
    }).catch(() => undefined);

    state.progressPct = 0;
    state.progressLabel = '';
  } catch (err) {
    state.scanError = err.message || SERVICE_UNAVAILABLE_MSG;
    state.progressPct = 0;
    state.progressLabel = '';
  } finally {
    state.scanning = false;
    triggerRender();
    // If the API just recovered during a scan, refresh plans/license/updates without overwriting the fresh report.
    if (recoveredFromOffline) {
      loadInitialState(false, true);
    }
  }
}

export async function handleCheckUpdates() {
  if (state.checkingUpdates) return;
  state.checkingUpdates = true;
  state.updateCheckFailed = false;
  triggerRender();
  try {
    const res = await callAction('check_updates', {});
    state.updateInfo = res || null;
    if (res && res.ok) {
      if (res.update_available) {
        state.updateDismissedVersion = null;
        try {
          if (typeof window !== 'undefined' && window.localStorage) {
            window.localStorage.removeItem(DISMISSED_UPDATE_STORAGE_KEY);
          }
        } catch (_e) {}
      }
    } else {
      state.updateCheckFailed = true;
    }
  } catch (_err) {
    state.updateCheckFailed = true;
  } finally {
    state.checkingUpdates = false;
    triggerRender();
  }
}
