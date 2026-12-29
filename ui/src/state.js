// ---------------------------------------------------------------------------
// Constants, Configuration, Application State & License/Quota Helpers
// ---------------------------------------------------------------------------

export const SERVICE_UNAVAILABLE_MSG =
  'OCAudit service is temporarily unavailable. Please try again in a few minutes.';
export const POLL_INTERVAL_MS = 10000;
export const ACTIVE_SCAN_POLL_INTERVAL_MS = 4000;
export const MS_PER_DAY = 86400000;
export const KEY_PREFIX_LEN = 17;
export const DISMISSED_UPDATE_STORAGE_KEY = 'ocaudit_dismissed_update';

// Must stay aligned with ExtensionPackager::MAX_UNCOMPRESSED_BYTES / MAX_FILES
export const DEFAULT_MAX_UNCOMPRESSED_BYTES = 300 * 1024 * 1024;
export const DEFAULT_MAX_FILES = 10000;

export const SCORE_WEIGHTS = { critical: 30, high: 15, medium: 7, low: 2 };
export const SEVERITY_SORT_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export const root = typeof document !== 'undefined' ? document.getElementById('ocaudit-root') : null;

const ds = (root && root.dataset) || {};

export const cfg = {
  ajaxUrl: ds.ajaxUrl || '',
  ocVersion: ds.ocVersion || 'unknown',
  phpVersion: ds.phpVersion || 'unknown',
  pluginVersion: ds.pluginVersion || '1.0.2',
  hasApiKey: ds.hasApiKey === '1',
  keyPrefix: ds.keyPrefix || '',
  uiTheme: ds.uiTheme || 'bs3',
};

export const state = {
  loadingInitial: true,
  canModify: true,
  apiOnline: true,
  apiErrorMsg: null,
  retryingConnection: false,
  scanning: false,
  progressPct: 0,
  progressLabel: '',
  scanError: null,
  activeTab: 'findings',
  severityFilter: 'issues',
  license: null,
  licenseMsg: null,
  editingKey: false,
  savingKey: false,
  startingTrial: false,
  apiKeyDraft: '',
  plans: [],
  plansLoaded: false,
  pendingOrder: null,
  updateInfo: null,
  checkingUpdates: false,
  updateCheckFailed: false,
  updateDismissedVersion: null,
  scannedAt: null,
  findings: [],
  inventory: [],
  lockedFindings: { critical: 0, high: 0, total: 0 },
  evaluationMeta: null,
  score: null,

  // Deep Source Code Scan state
  sourceScans: [],
  sourceQuota: null,
  sourceScansLoading: false,
  sourceScansError: null,
  activeReportScanId: null,
  reportSeverityFilter: 'all',
  reportTechOpen: false,
  selectedFindingIdx: 0,
  sourceScanReports: {},
  loadingReportId: null,
  deletingScanId: null,
  copiedKey: null,

  // Modal state ('scan' | 'upgrade' | 'checkout')
  modalOpen: false,
  modalKind: 'scan',
  modalLoading: false,
  modalSubmitting: false,
  modalError: null,
  targetsData: null,
  selectedIds: new Set(),
  pickerQuery: '',

  // Checkout modal state (starts empty so merchants explicitly enter their billing email)
  checkoutTab: '',
  checkoutBillingCycle: 'monthly',
  checkoutReason: null,
  checkoutEmail: '',
  checkoutName: '',
  checkoutChecking: false,
  checkoutInfo: null,
};

export const runtime = {
  pollTimer: null,
  orderPollTimer: null,
  copyResetTimer: null,
  bootstrapInFlight: false,
  sourceScansInFlight: false,
  modalRequestId: 0,
  orderActionSeq: 0,
  pendingModalFocus: false,
  lastModalTriggerId: null,
};

// ---------------------------------------------------------------------------
// Callback Indirection (prevents circular imports across core & view modules)
// ---------------------------------------------------------------------------

let renderHandler = null;
let orderPollHandler = null;

export function setRenderHandler(fn) {
  renderHandler = typeof fn === 'function' ? fn : null;
}

export function triggerRender() {
  if (typeof renderHandler === 'function') {
    renderHandler();
  }
}

export function setOrderPollHandler(fn) {
  orderPollHandler = typeof fn === 'function' ? fn : null;
}

export function getOrderPollHandler() {
  return orderPollHandler;
}

// ---------------------------------------------------------------------------
// Plan, License & Quota Helpers
// ---------------------------------------------------------------------------

function toNonNegInt(val) {
  const n = Number(val);
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.floor(n));
}

function formatPlanPrice(amount, currency) {
  const num = Number(amount);
  const safeNum = Number.isFinite(num) ? num : 0;
  const val = Number.isInteger(safeNum) ? String(safeNum) : safeNum.toFixed(2);
  const code = String(currency || 'USD').toUpperCase();
  if (code === 'EUR') return '€' + val;
  if (code === 'GBP') return '£' + val;
  if (code === 'USD') return '$' + val;
  return code + ' ' + val;
}

export function getLicenseData() {
  return state.license && state.license.ok && state.license.data ? state.license.data : null;
}

function getLoadedPlans() {
  if (!Array.isArray(state.plans) || state.plans.length === 0) return [];
  return state.plans
    .filter((p) => p && typeof p === 'object' && typeof p.tier === 'string' && p.tier.trim() !== '')
    .slice()
    .sort((a, b) => Number(a.sort_order || 0) - Number(b.sort_order || 0));
}

export function getPlanByTier(tier) {
  if (!tier) return null;
  const t = String(tier).toLowerCase();
  return getLoadedPlans().find((p) => String(p.tier || '').toLowerCase() === t) || null;
}

export function isTrialPlanObj(plan) {
  return Boolean(plan && Number(plan.trial_days || 0) > 0 && !plan.purchasable);
}

export function getTrialPlan() {
  return getLoadedPlans().find((p) => isTrialPlanObj(p)) || null;
}

export function getPurchasablePlans() {
  return getLoadedPlans().filter((p) => Boolean(p.purchasable) && Number(p.price_amount || 0) > 0);
}

export function getDefaultPaidPlan() {
  const paid = getPurchasablePlans();
  if (paid.length === 0) return null;
  return paid.find((p) => Number(p.billing_period_days || 0) < 300) || paid[0];
}

export function getCheckoutOptions() {
  const lic = getLicenseData();
  const trial = getTrialPlan();
  const paidPlans = getPurchasablePlans();
  const options = [];
  if (!lic && trial) options.push(trial);
  for (let i = 0; i < paidPlans.length; i++) {
    options.push(paidPlans[i]);
  }
  return options;
}

/**
 * Single source of truth for the currently selected checkout plan so the rendered
 * card, submit button label, and form submit handler can never disagree.
 */
export function getSelectedCheckoutPlan() {
  const options = getCheckoutOptions();
  if (options.length === 0) return null;
  return options.find((p) => p.tier === state.checkoutTab) || options[0];
}

export function getPaidCtaLabel() {
  const paid = getPurchasablePlans();
  if (paid.length === 0) return 'Upgrade';
  if (paid.length > 1) return 'Upgrade Plans';
  const p = paid[0];
  return 'Buy ' + String(p.name || 'Plan') + ' (' + formatPlanPrice(p.price_amount, p.price_currency) + ')';
}

export function isPaidPlanActive() {
  const lic = getLicenseData();
  if (!lic) return false;
  const t = String(lic.plan_tier || '').toLowerCase();
  return t !== 'free' && t !== 'trial' && lic.subscription_status === 'active';
}

export function getMonthlySourceScanLimit() {
  if (state.sourceQuota && Number.isFinite(Number(state.sourceQuota.monthly_limit))) {
    return toNonNegInt(state.sourceQuota.monthly_limit);
  }
  const lic = getLicenseData();
  if (lic && lic.features && Number.isFinite(Number(lic.features.source_scans_per_month))) {
    return toNonNegInt(lic.features.source_scans_per_month);
  }
  return 0;
}

export function getMonthlySourceScansUsed() {
  if (state.sourceQuota && Number.isFinite(Number(state.sourceQuota.used_this_month))) {
    return toNonNegInt(state.sourceQuota.used_this_month);
  }
  return 0;
}

export function hasSourceScanAccess() {
  return getMonthlySourceScanLimit() > 0;
}

export function hasActiveSourceScan() {
  return state.sourceScans.some((s) => s && (s.status === 'queued' || s.status === 'running'));
}

export function severityLabelClass(sev) {
  if (sev === 'critical') return 'label-danger';
  if (sev === 'high') return 'label-high';
  if (sev === 'medium') return 'label-medium';
  if (sev === 'low') return 'label-info';
  if (sev === 'pass' || sev === 'info') return 'label-success';
  return 'label-default';
}
