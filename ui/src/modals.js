import {
  SERVICE_UNAVAILABLE_MSG,
  DEFAULT_MAX_UNCOMPRESSED_BYTES,
  DEFAULT_MAX_FILES,
  root,
  cfg,
  state,
  runtime,
  triggerRender,
  getLicenseData,
  getPlanByTier,
  isTrialPlanObj,
  getTrialPlan,
  getPurchasablePlans,
  getDefaultPaidPlan,
  getCheckoutOptions,
  getSelectedCheckoutPlan,
  getMonthlySourceScanLimit,
  getMonthlySourceScansUsed,
  hasSourceScanAccess,
} from './state.js';
import {
  esc,
  safeUrl,
  safeInt,
  isValidEmail,
  formatBytes,
  formatPrice,
  formatInvoiceStatus,
} from './formatters.js';
import {
  syncPolling,
  markApiOnline,
  markApiOffline,
  callAction,
  applySourceScansPayload,
  runAudit,
} from './api.js';

function captureModalTrigger() {
  if (typeof document === 'undefined' || !root) {
    runtime.lastModalTriggerId = null;
    return;
  }
  const active = document.activeElement;
  if (active && root.contains(active) && active.id) {
    runtime.lastModalTriggerId = active.id;
  } else {
    runtime.lastModalTriggerId = null;
  }
}

function isYearlyPlanObj(plan) {
  return Boolean(plan && !isTrialPlanObj(plan) && safeInt(plan.billing_period_days) >= 300);
}

function getPlanFamilyKey(plan) {
  return String((plan && plan.tier) || '')
    .toLowerCase()
    .replace(/[_-](yearly|annual|monthly)$/, '');
}

function getPlanShortName(plan, hasCycleToggle) {
  const raw = String((plan && plan.name) || '');
  if (!hasCycleToggle || isTrialPlanObj(plan)) return raw;
  return raw.replace(/\s+(Yearly|Annual|Monthly)$/i, '').trim() || raw;
}

function getPlanSavings(yearlyPlan, paidPlans) {
  if (!isYearlyPlanObj(yearlyPlan)) return null;
  const family = getPlanFamilyKey(yearlyPlan);
  const monthly = paidPlans.find(
    (p) =>
      p &&
      !isYearlyPlanObj(p) &&
      getPlanFamilyKey(p) === family &&
      safeInt(p.billing_period_days) >= 28 &&
      safeInt(p.billing_period_days) <= 35
  );
  if (!monthly) return null;
  const yearlyPrice = Number(yearlyPlan.price_amount || 0);
  const annualAtMonthly = Number(monthly.price_amount || 0) * 12;
  if (!(annualAtMonthly > yearlyPrice && yearlyPrice > 0)) return null;
  const savedAmount = Math.round(annualAtMonthly - yearlyPrice);
  const savedPct = Math.round((1 - yearlyPrice / annualAtMonthly) * 100);
  if (savedPct <= 0) return null;
  return { savedAmount, savedPct };
}

export function getCheckoutPlanLayout(options) {
  const list = Array.isArray(options) ? options.filter(Boolean) : [];
  const trialPlan = list.find((p) => isTrialPlanObj(p)) || null;
  const paidPlans = list.filter((p) => !isTrialPlanObj(p));
  const yearlyPaid = paidPlans.filter((p) => isYearlyPlanObj(p));
  const monthlyPaid = paidPlans.filter((p) => !isYearlyPlanObj(p));
  const hasCycleToggle = yearlyPaid.length > 0 && monthlyPaid.length > 0;

  let activeCycle = state.checkoutBillingCycle === 'yearly' ? 'yearly' : 'monthly';
  if (!hasCycleToggle) {
    activeCycle = yearlyPaid.length > 0 ? 'yearly' : 'monthly';
  }

  let visiblePaid = paidPlans;
  if (hasCycleToggle) {
    const primary = activeCycle === 'yearly' ? yearlyPaid : monthlyPaid;
    const secondary = activeCycle === 'yearly' ? monthlyPaid : yearlyPaid;
    const primaryFamilies = new Set(primary.map((p) => getPlanFamilyKey(p)));
    const extras = secondary.filter((p) => !primaryFamilies.has(getPlanFamilyKey(p)));
    visiblePaid = primary.concat(extras);
  }

  let maxSavePct = 0;
  for (let i = 0; i < yearlyPaid.length; i++) {
    const sav = getPlanSavings(yearlyPaid[i], paidPlans);
    if (sav && sav.savedPct > maxSavePct) maxSavePct = sav.savedPct;
  }

  const visiblePlans = (trialPlan ? [trialPlan] : []).concat(visiblePaid);
  return {
    trialPlan,
    paidPlans,
    yearlyPaid,
    monthlyPaid,
    hasCycleToggle,
    activeCycle,
    visiblePlans,
    maxSavePct,
  };
}

export function switchCheckoutBillingCycle(nextCycle) {
  if (state.modalSubmitting) return;
  const normalized = nextCycle === 'monthly' ? 'monthly' : 'yearly';
  if (state.checkoutBillingCycle === normalized) return;
  state.checkoutBillingCycle = normalized;
  state.modalError = null;

  const options = getCheckoutOptions();
  const current = getSelectedCheckoutPlan();
  if (current && !isTrialPlanObj(current)) {
    const family = getPlanFamilyKey(current);
    const paid = options.filter((p) => !isTrialPlanObj(p));
    const inTargetCycle = paid.filter((p) => (normalized === 'yearly' ? isYearlyPlanObj(p) : !isYearlyPlanObj(p)));
    const match = inTargetCycle.find((p) => getPlanFamilyKey(p) === family) || inTargetCycle[0];
    if (match) {
      state.checkoutTab = match.tier;
    }
  }
  triggerRender();
}

export function openCheckoutModal(defaultTier, reason) {
  if (state.modalSubmitting) return;
  captureModalTrigger();
  runtime.modalRequestId++;

  const options = getCheckoutOptions();
  const matched = defaultTier ? options.find((p) => p.tier === defaultTier) : null;
  const initialPlan =
    matched ||
    options.find((p) => !isTrialPlanObj(p) && !isYearlyPlanObj(p)) ||
    options[0] ||
    null;

  state.modalOpen = true;
  state.modalKind = 'checkout';
  state.modalLoading = false;
  state.modalSubmitting = false;
  state.modalError = null;
  state.checkoutInfo = null;
  state.checkoutReason = reason || null;
  state.checkoutTab = initialPlan ? initialPlan.tier : '';
  if (initialPlan && !isTrialPlanObj(initialPlan)) {
    state.checkoutBillingCycle = isYearlyPlanObj(initialPlan) ? 'yearly' : 'monthly';
  } else {
    state.checkoutBillingCycle = 'monthly';
  }
  runtime.pendingModalFocus = true;

  syncPolling();
  triggerRender();
  if (state.pendingOrder) {
    checkPendingOrder(true);
  }
}

export async function handleCreateProOrder(ev) {
  ev.preventDefault();
  if (state.modalSubmitting) return;
  const emailInput = root ? root.querySelector('#oca-checkout-email') : null;
  const nameInput = root ? root.querySelector('#oca-checkout-name') : null;
  const email = (emailInput ? emailInput.value : state.checkoutEmail).trim();
  const name = (nameInput ? nameInput.value : state.checkoutName).trim();
  state.checkoutEmail = email;
  state.checkoutName = name;

  if (!isValidEmail(email)) {
    state.modalError = 'Enter a valid billing email address.';
    triggerRender();
    return;
  }

  const chosen = getSelectedCheckoutPlan();
  if (!chosen || isTrialPlanObj(chosen)) {
    state.modalError = 'Select a paid plan to create an invoice.';
    triggerRender();
    return;
  }

  const seq = ++runtime.orderActionSeq;
  state.modalSubmitting = true;
  state.modalError = null;
  state.checkoutInfo = null;
  triggerRender();

  try {
    const res = await callAction('create_order', {
      email: email,
      name: name,
      plan_tier: chosen.tier,
    });
    if (seq !== runtime.orderActionSeq) return;
    if (!res.ok || !res.pending_order) {
      throw new Error(res.message || 'Unable to create invoice.');
    }
    markApiOnline();
    state.pendingOrder = res.pending_order;
    state.modalSubmitting = false;
    syncPolling();
    triggerRender();
  } catch (err) {
    if (seq !== runtime.orderActionSeq) return;
    state.modalSubmitting = false;
    state.modalError = err.message || 'Failed to create order invoice.';
    triggerRender();
  }
}

async function activateFreeTrial(fromModal) {
  if (state.startingTrial || state.modalSubmitting) return;

  const fromDeepScanReason = Boolean(fromModal && state.checkoutReason === 'deep_scan');
  const hadLockedFindings = Boolean(state.lockedFindings && safeInt(state.lockedFindings.total) > 0);

  state.startingTrial = true;
  if (fromModal) {
    state.modalSubmitting = true;
    state.modalError = null;
  } else {
    state.licenseMsg = null;
  }
  triggerRender();

  try {
    const res = await callAction('start_trial', {});
    if (!res || !res.ok) {
      if (res && res.api_unreachable) {
        markApiOffline(res.message || SERVICE_UNAVAILABLE_MSG);
      }
      throw new Error((res && res.message) || 'Unable to activate free trial.');
    }
    markApiOnline();
    cfg.hasApiKey = Boolean(res.has_api_key);
    cfg.keyPrefix = res.key_prefix || '';
    state.license = res.license || null;
    state.pendingOrder = null;
    state.editingKey = false;
    state.apiKeyDraft = '';
    applySourceScansPayload(res.source_scans);
    const trialObj = getTrialPlan();
    const trialName = (trialObj && trialObj.name) || '7-Day Free Trial';
    state.licenseMsg = {
      ok: true,
      text: hadLockedFindings && !fromDeepScanReason
        ? trialName + ' activated! Unlocking your Critical & High findings...'
        : trialName + ' activated! Critical & High findings and Deep Source Scans are now unlocked.',
    };
    state.startingTrial = false;
    state.modalSubmitting = false;
    state.modalOpen = false;
    state.checkoutReason = null;
    syncPolling();
    triggerRender();

    if (fromDeepScanReason) {
      openSourceScanModal();
    } else if (hadLockedFindings && !state.scanning) {
      runAudit();
    }
  } catch (err) {
    state.startingTrial = false;
    state.modalSubmitting = false;
    const msg = (err && err.message) || 'Failed to start free trial.';
    if (fromModal) {
      state.modalError = msg;
    } else {
      state.licenseMsg = { ok: false, text: msg };
    }
    triggerRender();
  }
}

export async function handleInstantTrial() {
  return activateFreeTrial(false);
}

export async function handleStartTrial(ev) {
  if (ev && typeof ev.preventDefault === 'function') {
    ev.preventDefault();
  }
  return activateFreeTrial(true);
}

export async function checkPendingOrder(silent) {
  if (!state.pendingOrder || state.checkoutChecking || state.modalSubmitting) return;
  const seq = runtime.orderActionSeq;
  state.checkoutChecking = true;

  const prevSnapshot = silent
    ? JSON.stringify({
        pending: state.pendingOrder,
        online: state.apiOnline,
        err: state.modalError,
      })
    : null;

  if (!silent) {
    state.modalError = null;
    state.checkoutInfo = null;
    triggerRender();
  }

  let shouldRender = !silent;
  try {
    const res = await callAction('check_order', {});
    // Ignore stale responses if the user cleared or replaced the pending order mid-flight.
    if (seq !== runtime.orderActionSeq || !state.pendingOrder) return;

    if (res.ok === false) {
      if (res.api_unreachable) {
        markApiOffline(res.message || SERVICE_UNAVAILABLE_MSG);
        shouldRender = true;
      }
      if (res.key_saved) {
        if (typeof res.has_api_key === 'boolean') cfg.hasApiKey = res.has_api_key;
        if (typeof res.key_prefix === 'string') cfg.keyPrefix = res.key_prefix;
        if (res.license) state.license = res.license;
        state.pendingOrder = null;
        state.licenseMsg = {
          ok: false,
          text: res.message || 'Payment confirmed and license key saved, but automatic activation failed.',
        };
        shouldRender = true;
      }
      if (!silent || res.key_saved) {
        state.modalError = res.message || 'Unable to check payment status.';
      }
      return;
    }

    markApiOnline();
    if (res.activated) {
      cfg.hasApiKey = Boolean(res.has_api_key);
      cfg.keyPrefix = res.key_prefix || '';
      state.license = res.license || null;
      state.pendingOrder = null;
      state.editingKey = false;
      state.apiKeyDraft = '';
      applySourceScansPayload(res.source_scans);
      const activatedTier = res.license && res.license.ok && res.license.data ? res.license.data.plan_tier : null;
      const activatedPlan = getPlanByTier(activatedTier);
      const activatedLabel = activatedPlan
        ? activatedPlan.name
        : activatedTier
          ? String(activatedTier).toUpperCase()
          : 'Your';
      state.licenseMsg = {
        ok: true,
        text: 'Payment confirmed — ' + activatedLabel + ' plan is now active on this store.',
      };
      state.modalOpen = false;
      shouldRender = true;
    } else if (res.order_status === 'canceled' || res.order_status === 'refunded') {
      state.pendingOrder = null;
      state.modalError = 'This invoice was ' + res.order_status + '. You can create a new order below.';
      shouldRender = true;
    } else if (res.pending_order === null) {
      state.pendingOrder = null;
      shouldRender = true;
    } else {
      if (res.pending_order) state.pendingOrder = res.pending_order;
      if (!silent) {
        state.checkoutInfo =
          'Status: ' + formatInvoiceStatus(res.invoice_status || (state.pendingOrder && state.pendingOrder.invoice_status)) + '.';
      }
    }
  } catch (err) {
    if (seq !== runtime.orderActionSeq) return;
    if (!silent) {
      state.modalError = err.message || 'Unable to check payment status.';
    }
    if (err && err.apiUnreachable) shouldRender = true;
  } finally {
    state.checkoutChecking = false;
    syncPolling();
    if (shouldRender) {
      triggerRender();
    } else if (silent) {
      const nextSnapshot = JSON.stringify({
        pending: state.pendingOrder,
        online: state.apiOnline,
        err: state.modalError,
      });
      if (nextSnapshot !== prevSnapshot) {
        triggerRender();
      }
    }
  }
}

export async function handleClearPendingOrder() {
  if (state.modalSubmitting) return;
  const seq = ++runtime.orderActionSeq;
  state.modalSubmitting = true;
  state.modalError = null;
  state.checkoutInfo = null;
  triggerRender();
  try {
    await callAction('clear_pending_order', {});
    if (seq !== runtime.orderActionSeq) return;
    state.pendingOrder = null;
    state.modalError = null;
    state.checkoutInfo = null;
    const options = getCheckoutOptions();
    if (options.length > 0 && !options.some((p) => p.tier === state.checkoutTab)) {
      state.checkoutTab = options[0].tier;
    }
  } catch (err) {
    if (seq !== runtime.orderActionSeq) return;
    state.modalError = err.message || 'Unable to cancel pending order.';
  } finally {
    if (seq === runtime.orderActionSeq) {
      state.modalSubmitting = false;
      syncPolling();
      triggerRender();
    }
  }
}

export async function openSourceScanModal() {
  if (state.modalSubmitting) return;

  if (!hasSourceScanAccess()) {
    const trial = getTrialPlan();
    const defaultPaid = getDefaultPaidPlan();
    const preferredTier = trial && !getLicenseData() ? trial.tier : defaultPaid ? defaultPaid.tier : '';
    openCheckoutModal(preferredTier, 'deep_scan');
    return;
  }

  captureModalTrigger();
  const reqId = ++runtime.modalRequestId;

  state.modalOpen = true;
  state.modalKind = 'scan';
  state.modalLoading = true;
  state.modalSubmitting = false;
  state.modalError = null;
  state.pickerQuery = '';
  runtime.pendingModalFocus = true;
  syncPolling();
  triggerRender();

  try {
    const res = await callAction('source_scan_targets');
    // Guard against the modal being closed or switched while targets were loading.
    if (reqId !== runtime.modalRequestId || !state.modalOpen || state.modalKind !== 'scan') return;
    state.targetsData = res.targets || null;
    applySourceScansPayload(res.source_scans);

    const items = state.targetsData && Array.isArray(state.targetsData.items) ? state.targetsData.items : [];
    const customItems = items.filter((item) => item && !item.is_bundled);
    const defaultSelected = customItems.length > 0 ? customItems : items;
    state.selectedIds = new Set(defaultSelected.map((item) => item.id));
  } catch (err) {
    if (reqId !== runtime.modalRequestId || !state.modalOpen || state.modalKind !== 'scan') return;
    state.targetsData = null;
    state.modalError = err.message || 'Failed to inspect store extensions.';
  } finally {
    if (reqId === runtime.modalRequestId) {
      state.modalLoading = false;
      triggerRender();
    }
  }
}

export function closeModal() {
  if (state.modalSubmitting) return;
  runtime.modalRequestId++;
  state.modalOpen = false;
  state.modalLoading = false;
  state.modalError = null;
  state.checkoutInfo = null;
  state.checkoutReason = null;
  syncPolling();
  triggerRender();

  if (runtime.lastModalTriggerId && typeof document !== 'undefined' && root) {
    const trigger = document.getElementById(runtime.lastModalTriggerId);
    if (trigger && root.contains(trigger) && typeof trigger.focus === 'function') {
      trigger.focus();
    }
    runtime.lastModalTriggerId = null;
  }
}

function formatExtensionType(rawType) {
  const t = String(rawType || '').toLowerCase();
  if (t === 'package') return 'Extension';
  if (t === 'module') return 'Module';
  if (t === 'payment') return 'Payment';
  if (t === 'shipping') return 'Shipping';
  if (t === 'theme') return 'Theme';
  if (t === 'ocmod' || t === 'vqmod') return 'Modification';
  if (t === 'total') return 'Order Total';
  if (t === 'feed') return 'Feed';
  return t ? t.charAt(0).toUpperCase() + t.slice(1) : 'Extension';
}

export function getFilteredModalItems() {
  const items = state.targetsData && Array.isArray(state.targetsData.items) ? state.targetsData.items : [];
  const q = state.pickerQuery.trim().toLowerCase();
  if (!q) return items.filter(Boolean);
  return items.filter((item) => {
    if (!item) return false;
    return (
      String(item.name || '').toLowerCase().includes(q) ||
      formatExtensionType(item.type).toLowerCase().includes(q) ||
      String(item.author || '').toLowerCase().includes(q)
    );
  });
}

function getCurrentSelectionSummary() {
  const items = state.targetsData && Array.isArray(state.targetsData.items) ? state.targetsData.items : [];
  let count = 0;
  let files = 0;
  let bytes = 0;
  let selectedCustomCount = 0;
  let totalCustomCount = 0;
  for (let i = 0; i < items.length; i++) {
    const item = items[i];
    if (!item) continue;
    if (!item.is_bundled) totalCustomCount++;
    if (state.selectedIds.has(item.id)) {
      count++;
      files += safeInt(item.files_count);
      bytes += safeInt(item.size_bytes);
      if (!item.is_bundled) selectedCustomCount++;
    }
  }
  let mode = 'selected';
  if (count > 1 && count === items.length) {
    mode = 'all';
  } else if (count > 1 && totalCustomCount > 0 && count === totalCustomCount && selectedCustomCount === totalCustomCount) {
    mode = 'custom';
  }
  return { mode, count, files, bytes };
}

export async function handleStartSourceScan() {
  if (state.modalSubmitting || state.modalLoading) return;
  const maxUncompressedBytes =
    (state.targetsData && safeInt(state.targetsData.max_uncompressed_bytes)) || DEFAULT_MAX_UNCOMPRESSED_BYTES;
  const maxFiles = (state.targetsData && safeInt(state.targetsData.max_files)) || DEFAULT_MAX_FILES;
  const summary = getCurrentSelectionSummary();

  if (summary.count <= 0) {
    state.modalError = 'Select at least one extension.';
    triggerRender();
    return;
  }
  if (summary.bytes > maxUncompressedBytes) {
    state.modalError =
      'Selected source size (' +
      formatBytes(summary.bytes) +
      ') exceeds the ' +
      formatBytes(maxUncompressedBytes) +
      ' limit. Select fewer extensions.';
    triggerRender();
    return;
  }
  if (summary.files > maxFiles) {
    state.modalError =
      'Selected file count (' + summary.files + ') exceeds the ' + maxFiles + ' file limit. Select fewer extensions.';
    triggerRender();
    return;
  }

  state.modalSubmitting = true;
  state.modalError = null;
  triggerRender();

  try {
    const payload = {
      mode: summary.mode,
      selected: summary.mode === 'selected' ? Array.from(state.selectedIds) : [],
    };
    const res = await callAction('start_source_scan', payload);
    if (!res.ok) {
      throw new Error(res.message || 'Failed to start source code scan.');
    }

    markApiOnline();
    if (res.data && res.data.quota) {
      state.sourceQuota = res.data.quota;
    }
    if (res.data && res.data.scan) {
      state.sourceScans = [res.data.scan, ...state.sourceScans.filter((s) => s.id !== res.data.scan.id)];
    }

    state.modalSubmitting = false;
    state.modalOpen = false;
    state.activeTab = 'source_scans';
    state.activeReportScanId = null;
    syncPolling();
    triggerRender();
  } catch (err) {
    state.modalSubmitting = false;
    state.modalError = err.message || 'Unable to upload archive for source scanning.';
    triggerRender();
  }
}

function renderCheckoutModal() {
  const pending = state.pendingOrder;

  if (pending) {
    const amt = formatPrice(pending.amount, pending.currency);
    const pendingPlan = getPlanByTier(pending.plan_tier);
    const pendingPlanName = pendingPlan ? pendingPlan.name : String(pending.plan_tier || 'Pro').toUpperCase();
    const payUrl = safeUrl(pending.customer_url);
    const periodDays = safeInt(pending.period_days, 30) || 30;

    return (
      '<div class="modal fade in show oca-modal-wrap" id="oca-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="oca-modal-title">' +
        '<div class="modal-dialog">' +
          '<div class="modal-content">' +
            '<div class="modal-header">' +
              '<button type="button" class="close" id="oca-modal-close" aria-label="Close" ' + (state.modalSubmitting ? 'disabled' : '') + '>&times;</button>' +
              '<h4 class="modal-title" id="oca-modal-title"><i class="fa fa-file-text-o" aria-hidden="true"></i> Complete ' + esc(pendingPlanName) + ' Payment</h4>' +
            '</div>' +
            '<div class="modal-body" id="oca-modal-body">' +
              '<table class="table table-bordered table-condensed" style="margin-bottom:14px;"><tbody>' +
                '<tr><th style="width:140px;">Invoice</th><td><code>' + esc(pending.invoice_code || pending.order_id) + '</code></td></tr>' +
                '<tr><th>Plan</th><td>OCAudit ' + esc(pendingPlanName) + ' (' + periodDays + ' days)</td></tr>' +
                '<tr><th>Amount</th><td><strong>' + esc(amt) + ' ' + esc(pending.currency || 'USD') + '</strong></td></tr>' +
                '<tr><th>Billing Email</th><td>' + esc(pending.email || '—') + '</td></tr>' +
                '<tr><th>Status</th><td><span class="label label-info">' + esc(formatInvoiceStatus(pending.invoice_status)) + '</span></td></tr>' +
              '</tbody></table>' +
              '<p class="text-muted" style="font-size:12.5px;">Open the invoice below to complete billing details and pay. Once paid, your license will activate on this store automatically.</p>' +
              '<div class="oca-btn-bar" style="margin:14px 0;">' +
                (payUrl
                  ? '<a href="' + esc(payUrl) + '" target="_blank" rel="noopener noreferrer" class="btn btn-success">' +
                      '<i class="fa fa-external-link" aria-hidden="true"></i> Pay Invoice (' + esc(amt) + ')' +
                    '</a>'
                  : '') +
                '<button type="button" id="oca-check-order" class="btn btn-default" ' + (state.checkoutChecking || state.modalSubmitting ? 'disabled' : '') + '>' +
                  '<i class="fa fa-refresh' + (state.checkoutChecking ? ' fa-spin' : '') + '" aria-hidden="true"></i> Check Payment Status' +
                '</button>' +
              '</div>' +
              (state.checkoutInfo
                ? '<div class="alert alert-info" style="margin:10px 0 0;padding:8px 12px;font-size:12px;" role="status">' + esc(state.checkoutInfo) + '</div>'
                : '') +
              (state.modalError
                ? '<div class="alert alert-danger" style="margin:10px 0 0;padding:8px 12px;font-size:12px;" role="alert">' + esc(state.modalError) + '</div>'
                : '') +
            '</div>' +
            '<div class="modal-footer oca-modal-footer">' +
              '<button type="button" id="oca-clear-pending-order" class="btn btn-link oca-footer-left" style="font-size:12px;padding:0;" ' + (state.modalSubmitting ? 'disabled' : '') + '>Cancel &amp; start new order</button>' +
              '<button type="button" class="btn btn-default" id="oca-modal-cancel" ' + (state.modalSubmitting ? 'disabled' : '') + '>Close</button>' +
            '</div>' +
          '</div>' +
        '</div>' +
      '</div>'
    );
  }

  if (state.apiOnline === false && state.plans.length === 0) {
    return (
      '<div class="modal fade in show oca-modal-wrap" id="oca-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="oca-modal-title">' +
        '<div class="modal-dialog">' +
          '<div class="modal-content">' +
            '<div class="modal-header">' +
              '<button type="button" class="close" id="oca-modal-close" aria-label="Close">&times;</button>' +
              '<h4 class="modal-title" id="oca-modal-title"><i class="fa fa-exclamation-triangle" aria-hidden="true"></i> Service Temporarily Unavailable</h4>' +
            '</div>' +
            '<div class="modal-body" id="oca-modal-body">' +
              '<div class="alert alert-warning" style="margin-bottom:0;" role="alert">' +
                esc(state.apiErrorMsg || SERVICE_UNAVAILABLE_MSG) +
                ' Plans and checkout will appear automatically once the connection is restored.' +
              '</div>' +
            '</div>' +
            '<div class="modal-footer oca-modal-footer">' +
              '<button type="button" class="btn btn-default" id="oca-modal-cancel">Close</button>' +
              '<button type="button" class="btn btn-primary" id="oca-modal-retry-api" ' + (state.retryingConnection ? 'disabled' : '') + '>' +
                '<i class="fa fa-refresh' + (state.retryingConnection ? ' fa-spin' : '') + '" aria-hidden="true"></i> ' + (state.retryingConnection ? 'Checking...' : 'Retry') +
              '</button>' +
            '</div>' +
          '</div>' +
        '</div>' +
      '</div>'
    );
  }

  const options = getCheckoutOptions();
  const selected = getSelectedCheckoutPlan();

  // Handle 0 available plans cleanly instead of fabricating stale hardcoded prices.
  if (!selected || options.length === 0) {
    const lic = getLicenseData();
    const emptyMsg = lic
      ? 'Your store already has an active license and no additional upgrade plans are currently available.'
      : 'No upgrade plans are currently available. Please retry in a moment or enter an existing license key on the dashboard.';
    return (
      '<div class="modal fade in show oca-modal-wrap" id="oca-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="oca-modal-title">' +
        '<div class="modal-dialog">' +
          '<div class="modal-content">' +
            '<div class="modal-header">' +
              '<button type="button" class="close" id="oca-modal-close" aria-label="Close">&times;</button>' +
              '<h4 class="modal-title" id="oca-modal-title">Upgrade Plans</h4>' +
            '</div>' +
            '<div class="modal-body" id="oca-modal-body">' +
              '<div class="alert alert-info" style="margin-bottom:0;" role="status">' + esc(emptyMsg) + '</div>' +
            '</div>' +
            '<div class="modal-footer oca-modal-footer">' +
              '<button type="button" class="btn btn-default" id="oca-modal-cancel">Close</button>' +
              '<button type="button" class="btn btn-primary" id="oca-modal-retry-api" ' + (state.retryingConnection ? 'disabled' : '') + '>' +
                '<i class="fa fa-refresh' + (state.retryingConnection ? ' fa-spin' : '') + '" aria-hidden="true"></i> ' + (state.retryingConnection ? 'Refreshing...' : 'Refresh Plans') +
              '</button>' +
            '</div>' +
          '</div>' +
        '</div>' +
      '</div>'
    );
  }

  const layout = getCheckoutPlanLayout(options);
  const visiblePlans = layout.visiblePlans;
  const activeSelected =
    visiblePlans.find((p) => p.tier === selected.tier) || visiblePlans[0] || selected;
  const isTrialSelected = isTrialPlanObj(activeSelected);
  const isYearlySelected = isYearlyPlanObj(activeSelected);
  const selectedPrice = formatPrice(activeSelected.price_amount, activeSelected.price_currency);
  const selectedPeriodDays = safeInt(activeSelected.billing_period_days);
  const selectedCycleLabel = isTrialSelected
    ? 'Free for ' + (safeInt(activeSelected.trial_days) || 7) + ' days'
    : isYearlySelected
      ? selectedPrice + ' / year'
      : selectedPeriodDays >= 28 && selectedPeriodDays <= 35
        ? selectedPrice + ' / month'
        : selectedPrice + (selectedPeriodDays > 0 ? ' / ' + selectedPeriodDays + ' days' : '');

  const primaryPaidTier = layout.visiblePlans.find((p) => !isTrialPlanObj(p))?.tier || '';

  const buildPlanSpecs = (plan) => {
    const isTrial = isTrialPlanObj(plan);
    const isYearly = isYearlyPlanObj(plan);
    const maxSites = safeInt(plan.max_sites);
    const features = plan.features && typeof plan.features === 'object' ? plan.features : null;
    const specs = [];

    if (maxSites > 0) {
      const storeText = maxSites === 1 ? '<strong>1</strong> store' : 'Up to <strong>' + maxSites + '</strong> stores';
      specs.push(
        features && features.staging_domains_exempt
          ? storeText + ' <span class="text-muted">+ staging</span>'
          : storeText
      );
    }
    if (features && Number.isFinite(Number(features.source_scans_per_month))) {
      const scans = safeInt(features.source_scans_per_month);
      if (scans > 0) {
        specs.push(
          isTrial
            ? '<strong>' + scans + '</strong> Deep Source Scans'
            : '<strong>' + scans + '</strong> Deep Scans / month'
        );
      }
    }
    if (features && Array.isArray(features.allowed_severities)) {
      const sevs = features.allowed_severities.map((s) => String(s).toLowerCase());
      if (sevs.indexOf('critical') !== -1 && sevs.indexOf('high') !== -1) {
        specs.push('All Critical &amp; High fixes');
      }
    }
    if (isTrial) {
      specs.push('1-click activation, no email or card');
    } else if (isYearly) {
      specs.push('Single annual invoice');
    } else {
      specs.push('No recurring commitment');
    }

    if (specs.length >= 2) return specs;
    const highlights = Array.isArray(plan.highlights) ? plan.highlights.slice(0, 4) : [];
    return highlights.map((h) => esc(h));
  };

  const planCardsHtml = visiblePlans
    .map((plan) => {
      const isSelected = plan.tier === activeSelected.tier;
      const isTrial = isTrialPlanObj(plan);
      const isYearly = isYearlyPlanObj(plan);
      const periodDays = safeInt(plan.billing_period_days);
      const savings = isYearly ? getPlanSavings(plan, layout.paidPlans) : null;
      const title = getPlanShortName(plan, layout.hasCycleToggle);

      let badgeHtml = '';
      if (isTrial) {
        badgeHtml = '<span class="label label-success">FREE</span>';
      } else if (savings) {
        badgeHtml = '<span class="label label-success">SAVE ' + savings.savedPct + '%</span>';
      } else if (plan.tier === primaryPaidTier && layout.visiblePlans.length > 1) {
        badgeHtml = '<span class="label label-primary">POPULAR</span>';
      } else if (plan.badge) {
        badgeHtml = '<span class="label label-default">' + esc(plan.badge) + '</span>';
      }

      let priceMainHtml = '';
      let priceSubHtml = '';
      if (isTrial) {
        const trialDays = safeInt(plan.trial_days) || 7;
        priceMainHtml = '<span class="oca-plan-amount">Free</span><span class="oca-plan-unit"> / ' + trialDays + ' days</span>';
        priceSubHtml = 'No email or credit card required';
      } else if (isYearly) {
        const monthlyEq = formatPrice(Number(plan.price_amount || 0) / 12, plan.price_currency);
        const yearlyTotal = formatPrice(plan.price_amount, plan.price_currency);
        priceMainHtml = '<span class="oca-plan-amount">' + esc(monthlyEq) + '</span><span class="oca-plan-unit"> / mo</span>';
        priceSubHtml =
          esc(yearlyTotal) +
          ' billed yearly' +
          (savings ? ' &middot; <span class="text-success">Save ' + esc(formatPrice(savings.savedAmount, plan.price_currency)) + '</span>' : '');
      } else if (periodDays >= 28 && periodDays <= 35) {
        priceMainHtml = '<span class="oca-plan-amount">' + esc(formatPrice(plan.price_amount, plan.price_currency)) + '</span><span class="oca-plan-unit"> / mo</span>';
        priceSubHtml = 'Billed monthly';
      } else {
        priceMainHtml =
          '<span class="oca-plan-amount">' +
          esc(formatPrice(plan.price_amount, plan.price_currency)) +
          '</span>' +
          (periodDays > 0 ? '<span class="oca-plan-unit"> / ' + periodDays + ' days</span>' : '');
        priceSubHtml = 'One-time invoice';
      }

      const specs = buildPlanSpecs(plan);
      const specsHtml =
        '<ul class="oca-plan-specs">' +
          specs
            .map(
              (line) =>
                '<li><span class="oca-plan-check" aria-hidden="true">&#10003;</span><span>' + line + '</span></li>'
            )
            .join('') +
        '</ul>';

      return (
        '<div class="oca-plan-card' + (isSelected ? ' is-selected' : '') + '" data-checkout-plan="' + esc(plan.tier) + '" role="radio" aria-checked="' + (isSelected ? 'true' : 'false') + '" tabindex="' + (state.modalSubmitting ? '-1' : '0') + '">' +
          '<div class="oca-plan-card-head">' +
            '<label class="oca-plan-title">' +
              '<input type="radio" name="oca_plan" value="' + esc(plan.tier) + '" ' + (isSelected ? 'checked' : '') + ' ' + (state.modalSubmitting ? 'disabled' : '') + ' tabindex="-1" /> ' +
              '<span>' + esc(title) + '</span>' +
            '</label>' +
            badgeHtml +
          '</div>' +
          '<div class="oca-plan-card-body">' +
            '<div class="oca-plan-price">' + priceMainHtml + '</div>' +
            '<div class="oca-plan-price-sub">' + priceSubHtml + '</div>' +
            specsHtml +
          '</div>' +
        '</div>'
      );
    })
    .join('');

  const cycleToggleHtml = layout.hasCycleToggle
    ? '<div class="btn-group btn-group-sm oca-billing-toggle" role="group" aria-label="Billing period">' +
        '<button type="button" class="btn ' + (layout.activeCycle === 'monthly' ? 'btn-primary' : 'btn-default') + '" data-billing-cycle="monthly" aria-pressed="' + (layout.activeCycle === 'monthly' ? 'true' : 'false') + '" ' + (state.modalSubmitting ? 'disabled' : '') + '>Monthly</button>' +
        '<button type="button" class="btn ' + (layout.activeCycle === 'yearly' ? 'btn-primary' : 'btn-default') + '" data-billing-cycle="yearly" aria-pressed="' + (layout.activeCycle === 'yearly' ? 'true' : 'false') + '" ' + (state.modalSubmitting ? 'disabled' : '') + '>' +
          'Yearly' +
          (layout.maxSavePct > 0 ? ' <span class="label label-success oca-toggle-save">Save ' + layout.maxSavePct + '%</span>' : '') +
        '</button>' +
      '</div>'
    : '';

  const subtitleText =
    state.checkoutReason === 'deep_scan'
      ? 'Choose a plan to unlock Deep Source Scans and all Critical & High fixes.'
      : 'Compare plans below. All plans include unlimited Store Audits and staging domains.';

  const modalTitle =
    visiblePlans.length > 1
      ? 'Choose a Plan'
      : isTrialSelected
        ? String(activeSelected.name || 'Free Trial')
        : 'Upgrade to ' + String(activeSelected.name || 'Pro');

  const dialogCls = visiblePlans.length > 1 ? 'modal-dialog modal-lg' : 'modal-dialog';
  const gridColsCls =
    visiblePlans.length >= 3
      ? 'oca-plan-grid oca-plan-grid--3'
      : visiblePlans.length === 2
        ? 'oca-plan-grid oca-plan-grid--2'
        : 'oca-plan-grid oca-plan-grid--1';

  return (
    '<div class="modal fade in show oca-modal-wrap" id="oca-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="oca-modal-title">' +
      '<div class="' + dialogCls + '">' +
        '<div class="modal-content">' +
          '<div class="modal-header">' +
            '<button type="button" class="close" id="oca-modal-close" aria-label="Close" ' + (state.modalSubmitting ? 'disabled' : '') + '>&times;</button>' +
            '<h4 class="modal-title" id="oca-modal-title">' + esc(modalTitle) + '</h4>' +
          '</div>' +
          '<form id="oca-checkout-form">' +
            '<div class="modal-body" id="oca-modal-body">' +
              '<div class="oca-plan-toolbar">' +
                '<div class="oca-plan-subtitle text-muted">' + esc(subtitleText) + '</div>' +
                cycleToggleHtml +
              '</div>' +
              '<div class="' + gridColsCls + '" id="oca-plans-grid" role="radiogroup" aria-label="Available plans">' +
                planCardsHtml +
              '</div>' +
              (isTrialSelected
                ? '<div class="oca-plan-checkout-box oca-plan-checkout-box--instant">' +
                    '<i class="fa fa-bolt" aria-hidden="true"></i> ' +
                    '<strong>Instant 1-click activation for this store.</strong> No email address or credit card required.' +
                  '</div>'
                : '<div class="oca-plan-checkout-box">' +
                    '<div class="oca-plan-fields">' +
                      '<div class="form-group oca-plan-field">' +
                        '<label for="oca-checkout-email">Billing Email <span class="text-danger">*</span></label>' +
                        '<input id="oca-checkout-email" type="email" class="form-control input-sm" required placeholder="you@store.com" value="' + esc(state.checkoutEmail) + '" ' + (state.modalSubmitting ? 'disabled' : '') + ' />' +
                      '</div>' +
                      '<div class="form-group oca-plan-field">' +
                        '<label for="oca-checkout-name">Name / Company <span class="text-muted" style="font-weight:normal;">(optional)</span></label>' +
                        '<input id="oca-checkout-name" type="text" class="form-control input-sm" placeholder="Store Owner" value="' + esc(state.checkoutName) + '" ' + (state.modalSubmitting ? 'disabled' : '') + ' />' +
                      '</div>' +
                    '</div>' +
                  '</div>') +

              (state.modalError
                ? '<div class="alert alert-danger" style="margin:12px 0 0;padding:8px 12px;font-size:12px;" role="alert">' + esc(state.modalError) + '</div>'
                : '') +
            '</div>' +
            '<div class="modal-footer oca-modal-footer">' +
              '<span class="oca-footer-left text-muted" style="font-size:12px;">' +
                '<strong>' + esc(activeSelected.name) + '</strong> &middot; ' + esc(selectedCycleLabel) +
              '</span>' +
              '<button type="button" class="btn btn-default" id="oca-modal-cancel" ' + (state.modalSubmitting ? 'disabled' : '') + '>Cancel</button>' +
              '<button type="submit" id="oca-checkout-submit" class="btn ' + (isTrialSelected ? 'btn-success' : 'btn-primary') + '" ' + (state.modalSubmitting ? 'disabled' : '') + '>' +
                (state.modalSubmitting
                  ? '<i class="fa fa-spinner fa-spin" aria-hidden="true"></i> ' + (isTrialSelected ? 'Activating...' : 'Creating invoice...')
                  : isTrialSelected
                    ? 'Start ' + esc(activeSelected.name)
                    : 'Create Invoice &mdash; ' + esc(selectedPrice)) +
              '</button>' +
            '</div>' +
          '</form>' +
        '</div>' +
      '</div>' +
    '</div>'
  );
}

export function renderModal() {
  if (!state.modalOpen) return '';

  if (state.modalKind === 'checkout') {
    return renderCheckoutModal();
  }

  const limit = getMonthlySourceScanLimit();
  const used = getMonthlySourceScansUsed();
  const remaining = Math.max(0, limit - used);
  const items = state.targetsData && Array.isArray(state.targetsData.items) ? state.targetsData.items.filter(Boolean) : [];
  const totals = state.targetsData && state.targetsData.totals ? state.targetsData.totals : null;
  const zipSupported = !state.targetsData || state.targetsData.zip_supported !== false;
  const maxUncompressedBytes =
    (state.targetsData && safeInt(state.targetsData.max_uncompressed_bytes)) || DEFAULT_MAX_UNCOMPRESSED_BYTES;
  const maxFiles = (state.targetsData && safeInt(state.targetsData.max_files)) || DEFAULT_MAX_FILES;
  const summary = getCurrentSelectionSummary();
  const overSize = summary.bytes > maxUncompressedBytes;
  const overFiles = summary.files > maxFiles;
  const canSubmit =
    !state.modalLoading &&
    !state.modalSubmitting &&
    zipSupported &&
    remaining > 0 &&
    summary.count > 0 &&
    !overSize &&
    !overFiles;

  let bodyHtml = '';
  if (state.modalLoading) {
    bodyHtml = '<p class="text-muted text-center" style="padding:20px 0;"><i class="fa fa-spinner fa-spin" aria-hidden="true"></i> Loading installed extensions...</p>';
  } else if (!totals) {
    bodyHtml = '<div class="alert alert-danger" style="margin:0;" role="alert">' + esc(state.modalError || 'Could not load extensions list.') + '</div>';
  } else {
    const customItems = items.filter((i) => !i.is_bundled);
    const bundledItems = items.filter((i) => i.is_bundled);
    const filteredItems = getFilteredModalItems();
    const allVisibleSelected =
      filteredItems.length > 0 && filteredItems.every((item) => state.selectedIds.has(item.id));
    const isExactCustomSelected =
      customItems.length > 0 &&
      state.selectedIds.size === customItems.length &&
      customItems.every((i) => state.selectedIds.has(i.id));
    const isExactAllSelected =
      items.length > 0 &&
      state.selectedIds.size === items.length &&
      items.every((i) => state.selectedIds.has(i.id));

    const toolbarHtml =
      items.length > 0
        ? '<div class="oca-modal-toolbar">' +
            '<div class="btn-group btn-group-xs" role="group" aria-label="Quick selection">' +
              (customItems.length > 0 && bundledItems.length > 0
                ? '<button type="button" id="oca-pick-custom" class="btn ' + (isExactCustomSelected ? 'btn-primary' : 'btn-default') + '" ' + (state.modalSubmitting ? 'disabled' : '') + '>' +
                    'Third-party (' + customItems.length + ')' +
                  '</button>'
                : '') +
              '<button type="button" id="oca-pick-all" class="btn ' + (isExactAllSelected ? 'btn-primary' : 'btn-default') + '" ' + (state.modalSubmitting ? 'disabled' : '') + '>' +
                'All (' + items.length + ')' +
              '</button>' +
              '<button type="button" id="oca-pick-clear" class="btn btn-default" ' + (state.modalSubmitting || state.selectedIds.size === 0 ? 'disabled' : '') + '>' +
                'Clear' +
              '</button>' +
            '</div>' +
            (items.length > 5
              ? '<div class="oca-modal-search-wrap">' +
                  '<input id="oca-modal-search" type="search" class="form-control input-sm" aria-label="Search extensions" placeholder="Search extensions..." value="' + esc(state.pickerQuery) + '" ' + (state.modalSubmitting ? 'disabled' : '') + ' />' +
                '</div>'
              : '') +
          '</div>'
        : '';

    const tableHtml =
      items.length > 0
        ? '<div class="oca-picker-scroll" id="oca-picker-list">' +
            (filteredItems.length === 0
              ? '<p class="text-muted text-center" style="padding:18px;margin:0;">No extensions match your search.</p>'
              : '<table class="table table-bordered table-hover oca-picker-table">' +
                  '<thead>' +
                    '<tr>' +
                      '<th style="width:36px;text-align:center;">' +
                        '<input type="checkbox" id="oca-pick-toggle-all" aria-label="Select all visible extensions" ' + (allVisibleSelected ? 'checked' : '') + ' ' + (state.modalSubmitting ? 'disabled' : '') + ' />' +
                      '</th>' +
                      '<th>Extension</th>' +
                      '<th style="width:120px;">Type</th>' +
                      '<th class="text-right" style="width:135px;">Source</th>' +
                    '</tr>' +
                  '</thead>' +
                  '<tbody>' +
                    filteredItems
                      .map((item) => {
                        const isChecked = state.selectedIds.has(item.id);
                        return (
                          '<tr class="' + (isChecked ? 'info' : '') + '" data-pick-row="' + esc(item.id) + '">' +
                            '<td style="text-align:center;vertical-align:middle;">' +
                              '<input type="checkbox" data-pick-id="' + esc(item.id) + '" aria-label="Select ' + esc(item.name || item.code) + '" ' + (isChecked ? 'checked' : '') + ' ' + (state.modalSubmitting ? 'disabled' : '') + ' />' +
                            '</td>' +
                            '<td style="vertical-align:middle;">' +
                              '<strong>' + esc(item.name) + '</strong>' +
                              (item.version ? ' <span class="text-muted" style="font-size:11.5px;">v' + esc(item.version) + '</span>' : '') +
                            '</td>' +
                            '<td style="vertical-align:middle;">' + esc(formatExtensionType(item.type)) + '</td>' +
                            '<td class="text-right" style="vertical-align:middle;white-space:nowrap;">' +
                              (!item.is_bundled
                                ? '<span class="label label-info">Third-party</span>'
                                : '<span class="label label-default">Default OpenCart</span>') +
                            '</td>' +
                          '</tr>'
                        );
                      })
                      .join('') +
                  '</tbody>' +
                '</table>') +
          '</div>'
        : '';

    const previewFiles = [];
    const seenPreview = new Set();
    for (let i = 0; i < items.length; i++) {
      const it = items[i];
      if (!it || !state.selectedIds.has(it.id) || !Array.isArray(it.files_preview)) continue;
      for (let j = 0; j < it.files_preview.length; j++) {
        const fp = String(it.files_preview[j] || '').trim();
        if (!fp || seenPreview.has(fp)) continue;
        seenPreview.add(fp);
        previewFiles.push(fp);
      }
    }
    const maxShownPreview = 60;
    const shownPreview = previewFiles.slice(0, maxShownPreview);
    const hiddenPreviewCount = Math.max(0, summary.files - shownPreview.length);
    const previewHtml =
      shownPreview.length > 0
        ? '<details class="oca-files-preview">' +
            '<summary>Preview files to upload (' + summary.files + ' file' + (summary.files === 1 ? '' : 's') + ')</summary>' +
            '<div class="oca-files-preview-note text-muted">Private keys, credential files, and detected hardcoded API secrets are excluded or redacted automatically before upload.</div>' +
            '<ul class="oca-files-preview-list">' +
              shownPreview.map((fp) => '<li><code>' + esc(fp) + '</code></li>').join('') +
              (hiddenPreviewCount > 0 ? '<li class="text-muted">&hellip; and ' + hiddenPreviewCount + ' more file' + (hiddenPreviewCount === 1 ? '' : 's') + '</li>' : '') +
            '</ul>' +
          '</details>'
        : '';

    bodyHtml =
      '<div class="oca-modal-head-row">' +
        '<span>Select the extensions you want to check for security issues.</span>' +
        '<span class="text-muted"><strong>' + remaining + '</strong> of ' + limit + ' scans left this month</span>' +
      '</div>' +

      (!zipSupported
        ? '<div class="alert alert-danger" role="alert">Your server does not have PHP ZIP support enabled (<code>ext-zip</code>), which is required to run scans.</div>'
        : '') +
      (remaining <= 0
        ? '<div class="alert alert-warning" role="alert">You have used all ' + limit + ' monthly scans on your current plan.</div>'
        : '') +
      (items.length === 0
        ? '<div class="alert alert-info" style="margin-bottom:0;" role="status">No installed extensions were found to scan on this store.</div>'
        : '') +
      (overSize
        ? '<div class="alert alert-warning" role="alert">The selected extensions are too large to scan together (' + esc(formatBytes(summary.bytes)) + '). Select fewer extensions and scan them in smaller batches.</div>'
        : '') +
      (!overSize && overFiles
        ? '<div class="alert alert-warning" role="alert">Too many files selected (' + summary.files + ' files). Select fewer extensions and scan them in smaller batches.</div>'
        : '') +

      toolbarHtml +
      tableHtml +
      previewHtml +

      (state.modalSubmitting
        ? '<div style="margin-top:12px;">' +
            '<div class="text-muted" style="font-size:12px;margin-bottom:4px;">Preparing and uploading selected extensions...</div>' +
            '<div class="progress oca-ds-progress" style="margin-bottom:0;"><div class="progress-bar progress-bar-striped progress-bar-animated active" role="progressbar" aria-valuenow="100" aria-valuemin="0" aria-valuemax="100" style="width:100%;"></div></div>' +
          '</div>'
        : '') +

      (state.modalError
        ? '<div class="alert alert-danger" style="margin:12px 0 0;" role="alert">' + esc(state.modalError) + '</div>'
        : '');
  }

  return (
    '<div class="modal fade in show oca-modal-wrap" id="oca-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="oca-modal-title">' +
      '<div class="modal-dialog modal-lg">' +
        '<div class="modal-content">' +
          '<div class="modal-header">' +
            '<button type="button" class="close" id="oca-modal-close" aria-label="Close" ' + (state.modalSubmitting ? 'disabled' : '') + '>&times;</button>' +
            '<h4 class="modal-title" id="oca-modal-title"><i class="fa fa-search" aria-hidden="true"></i> New Deep Scan</h4>' +
          '</div>' +
          '<div class="modal-body" id="oca-modal-body">' + bodyHtml + '</div>' +
          '<div class="modal-footer oca-modal-footer">' +
            '<span class="text-muted oca-footer-left" style="font-size:12.5px;">' +
              (totals && summary.count > 0
                ? '<strong>' + summary.count + '</strong> extension' + (summary.count === 1 ? '' : 's') + ' selected'
                : 'Select at least one extension') +
            '</span>' +
            '<button type="button" class="btn btn-default" id="oca-modal-cancel" ' + (state.modalSubmitting ? 'disabled' : '') + '>Cancel</button>' +
            '<button type="button" class="btn btn-primary" id="oca-modal-submit" ' + (!canSubmit ? 'disabled' : '') + '>' +
              (state.modalSubmitting ? '<i class="fa fa-spinner fa-spin" aria-hidden="true"></i> Starting...' : 'Start Scan') +
            '</button>' +
          '</div>' +
        '</div>' +
      '</div>' +
    '</div>'
  );
}
