import {
  DISMISSED_UPDATE_STORAGE_KEY,
  root,
  cfg,
  state,
  runtime,
  setRenderHandler,
  setOrderPollHandler,
  getLicenseData,
  getTrialPlan,
  getPurchasablePlans,
  getDefaultPaidPlan,
  getSelectedCheckoutPlan,
  isTrialPlanObj,
  getPaidCtaLabel,
  isPaidPlanActive,
  getMonthlySourceScanLimit,
  getMonthlySourceScansUsed,
  hasSourceScanAccess,
  hasActiveSourceScan,
} from './state.js';
import {
  esc,
  safeInt,
  formatDate,
  formatShortDate,
  daysUntil,
  copyToClipboard,
} from './formatters.js';
import {
  loadInitialState,
  refreshSourceScans,
  openSourceReport,
  closeSourceReport,
  deleteSourceScan,
  handleSaveKey,
  runAudit,
  handleCheckUpdates,
  bindLifecycleListeners,
} from './api.js';
import {
  renderFindings,
  renderApiOfflineBanner,
  renderUpdateBanner,
  renderDiagnostics,
} from './store-audit.js';
import { renderSourceScansTab } from './deep-scans.js';
import {
  openCheckoutModal,
  switchCheckoutBillingCycle,
  handleCreateProOrder,
  handleInstantTrial,
  handleStartTrial,
  checkPendingOrder,
  handleClearPendingOrder,
  openSourceScanModal,
  closeModal,
  getFilteredModalItems,
  handleStartSourceScan,
  renderModal,
} from './modals.js';

function render() {
  if (!root) return;

  // Capture scroll and text input focus state before replacing DOM so background
  // polling or interactive filtering never jumps scrollbars or drops keystrokes.
  const prevPickerList = root.querySelector('#oca-picker-list');
  const savedPickerScroll = prevPickerList ? prevPickerList.scrollTop : 0;
  const prevModalBody = root.querySelector('#oca-modal-body');
  const savedModalBodyScroll = prevModalBody ? prevModalBody.scrollTop : 0;
  const prevFindingRail = root.querySelector('#oca-finding-rail');
  const savedFindingRailScroll = prevFindingRail ? prevFindingRail.scrollTop : 0;

  const activeEl = document.activeElement;
  let savedFocusId = null;
  let savedRadioName = null;
  let savedPickId = null;
  let savedSelStart = null;
  let savedSelEnd = null;
  if (activeEl && root.contains(activeEl) && activeEl.tagName === 'INPUT') {
    if (activeEl.id) {
      savedFocusId = activeEl.id;
      try {
        if (typeof activeEl.selectionStart === 'number') {
          savedSelStart = activeEl.selectionStart;
          savedSelEnd = activeEl.selectionEnd;
        }
      } catch (_e) {}
    } else if (activeEl.type === 'radio' && (activeEl.name === 'oca_plan' || activeEl.name === 'oca_scope')) {
      savedRadioName = activeEl.name;
    } else if (activeEl.type === 'checkbox' && activeEl.dataset && activeEl.dataset.pickId) {
      savedPickId = activeEl.dataset.pickId;
    }
  }

  const licData = getLicenseData();
  const trial = getTrialPlan();
  const paidPlans = getPurchasablePlans();
  const defaultPaid = getDefaultPaidPlan();
  const daysLeft = licData ? daysUntil(licData.current_period_end) : null;
  const srcLimit = getMonthlySourceScanLimit();
  const srcUsed = getMonthlySourceScansUsed();
  const srcRemaining = Math.max(0, srcLimit - srcUsed);
  const srcUnlocked = hasSourceScanAccess();
  const activeSrc = hasActiveSourceScan();
  const paidActive = isPaidPlanActive();

  const savedKeyOffline = cfg.hasApiKey && !licData && state.apiOnline === false;
  const readOnly = state.canModify === false;
  const showKeyInput = !readOnly && ((!licData && !savedKeyOffline) || state.editingKey);

  const deepScanBtn = srcUnlocked
    ? '<button type="button" id="oca-open-source-scan" class="btn btn-info" ' + (readOnly ? 'disabled' : '') + '>' +
        '<i class="fa fa-code" aria-hidden="true"></i> Run Deep Scan <span class="badge">' + srcRemaining + ' left</span>' +
      '</button>'
    : '<button type="button" id="oca-open-source-scan" class="btn btn-default" ' + (readOnly ? 'disabled' : '') + '>' +
        '<i class="fa fa-lock" aria-hidden="true"></i> Run Deep Scan' +
      '</button>';

  let upgradeBtn = '';
  if (!readOnly && !paidActive && !savedKeyOffline) {
    if (state.pendingOrder) {
      upgradeBtn =
        '<button type="button" id="oca-complete-payment-btn" class="btn btn-warning" data-open-checkout="' + esc(state.pendingOrder.plan_tier || 'pro') + '">' +
          '<i class="fa fa-clock-o" aria-hidden="true"></i> Complete Payment' +
        '</button>';
    } else if (!licData) {
      const trialLabel = trial
        ? (/^start\b/i.test(String(trial.name || '')) ? String(trial.name) : 'Start ' + String(trial.name || '7-Day Free Trial'))
        : '';
      upgradeBtn =
        (trial
          ? '<button type="button" id="oca-start-trial-btn" class="btn btn-success" data-start-instant-trial="1" ' + (state.startingTrial ? 'disabled' : '') + '>' +
              (state.startingTrial
                ? '<i class="fa fa-spinner fa-spin" aria-hidden="true"></i> Activating Trial...'
                : '<i class="fa fa-bolt" aria-hidden="true"></i> ' + esc(trialLabel)) +
            '</button>'
          : '') +
        (defaultPaid
          ? '<button type="button" id="oca-upgrade-btn" class="btn btn-default" data-open-checkout="' + esc(defaultPaid.tier) + '">' +
              '<i class="fa fa-shopping-cart" aria-hidden="true"></i> ' + esc(getPaidCtaLabel()) +
            '</button>'
          : '');
    } else if (defaultPaid) {
      upgradeBtn =
        '<button type="button" id="oca-upgrade-btn" class="btn btn-success" data-open-checkout="' + esc(defaultPaid.tier) + '">' +
          '<i class="fa fa-shopping-cart" aria-hidden="true"></i> ' + esc(getPaidCtaLabel()) +
        '</button>';
    }
  }

  let licenseBlock = '';
  if (licData && !showKeyInput) {
    const expiryStr = licData.current_period_end
      ? 'Expires: <strong>' + esc(formatShortDate(licData.current_period_end)) + '</strong>' + (daysLeft !== null ? ' (' + daysLeft + 'd left)' : '')
      : 'Active';
    const tierBadge = String(licData.plan_tier || 'active').toUpperCase();
    licenseBlock =
      '<div class="oca-license-meta">' +
        '<span class="label label-success">' + esc(tierBadge) + '</span> ' +
        expiryStr +
        (srcUnlocked ? ' · Deep scans: <strong>' + srcUsed + '/' + srcLimit + '</strong>' : '') +
        (!readOnly ? ' · <a href="#" id="oca-toggle-key-edit">Change key</a>' : '') +
      '</div>';
  } else if (savedKeyOffline && !showKeyInput) {
    licenseBlock =
      '<div class="oca-license-meta">' +
        '<span class="label label-warning">OFFLINE</span> ' +
        'License key saved' + (cfg.keyPrefix ? ' (<code>' + esc(cfg.keyPrefix) + '...</code>)' : '') +
        ' — status will sync automatically once OCAudit API is reachable.' +
        (!readOnly ? ' · <a href="#" id="oca-toggle-key-edit">Change key</a>' : '') +
      '</div>';
  } else if (readOnly) {
    licenseBlock =
      '<div class="oca-license-meta"><span class="label label-default">READ-ONLY</span> Modify permission is required to run scans, manage keys, or view Deep Source Scan reports.</div>';
  } else {
    const freeHints = [];
    if (trial) freeHints.push('start a ' + String(trial.name || 'Free Trial').toLowerCase());
    if (paidPlans.length === 1) freeHints.push('upgrade to ' + String(paidPlans[0].name || 'Pro'));
    else if (paidPlans.length > 1) freeHints.push('choose a paid plan');
    freeHints.push('enter an existing key above');
    const freeHintText =
      freeHints.length > 1
        ? freeHints.slice(0, -1).join(', ') + ', or ' + freeHints[freeHints.length - 1]
        : freeHints[0];
    const canCancelEdit = Boolean(licData || savedKeyOffline);

    licenseBlock =
      '<form id="oca-key-form" style="margin-top:12px;">' +
        '<div class="input-group input-group-sm">' +
          '<input id="oca-api-key-input" type="password" class="form-control" aria-label="License API key" placeholder="Already have a license key? (oca_live_...)" autocomplete="off" ' + (state.savingKey ? 'disabled' : '') + ' />' +
          '<span class="input-group-btn">' +
            '<button type="submit" class="btn btn-default" ' + (state.savingKey ? 'disabled' : '') + '>' +
              (state.savingKey
                ? '<i class="fa fa-spinner fa-spin" aria-hidden="true"></i> Activating...'
                : '<i class="fa fa-key" aria-hidden="true"></i> Activate') +
            '</button>' +
            (canCancelEdit
              ? '<button type="button" id="oca-cancel-key-edit" class="btn btn-default" ' + (state.savingKey ? 'disabled' : '') + '>Cancel</button>'
              : '') +
          '</span>' +
        '</div>' +
      '</form>' +
      (!canCancelEdit
        ? '<div class="oca-license-meta"><span class="label label-default">FREE</span> ' + esc(freeHintText.charAt(0).toUpperCase() + freeHintText.slice(1)) + '.</div>'
        : '');
  }

  const licenseAlert = state.licenseMsg
    ? '<div class="alert ' + (state.licenseMsg.ok ? 'alert-success' : 'alert-danger') + '" style="margin:10px 0 0;padding:8px 12px;font-size:12px;" role="' + (state.licenseMsg.ok ? 'status' : 'alert') + '">' + esc(state.licenseMsg.text) + '</div>'
    : '';

  const scoreHtml = state.score
    ? '<div class="oca-score-row">' +
        '<div class="oca-score-val ' + state.score.cls + '">' + state.score.score + '</div>' +
        '<div>' +
          '<div><strong>' + esc(state.score.band) + '</strong></div>' +
          '<div class="oca-labels-row">' +
            '<span class="label label-danger">Critical: ' + state.score.counts.critical + '</span>' +
            '<span class="label label-high">High: ' + state.score.counts.high + '</span>' +
            '<span class="label label-medium">Medium: ' + state.score.counts.medium + '</span>' +
            '<span class="label label-info">Low: ' + state.score.counts.low + '</span>' +
            '<span class="label label-success">Pass: ' + state.score.counts.pass + '</span>' +
          '</div>' +
          (state.scannedAt ? '<div class="text-muted" style="font-size:11.5px;margin-top:5px;">Last scan: ' + esc(formatDate(state.scannedAt)) + '</div>' : '') +
        '</div>' +
      '</div>'
    : '<p class="text-muted" style="margin:0;">' + (state.loadingInitial ? 'Loading...' : 'No scan saved yet.') + '</p>';

  const clampedPct = Math.max(0, Math.min(100, safeInt(state.progressPct)));

  root.innerHTML =
    renderApiOfflineBanner() +
    renderUpdateBanner() +
    '<div class="row oca-top-panels">' +
      '<div class="col-md-7">' +
        '<div class="panel panel-default">' +
          '<div class="panel-heading">' +
            '<h3 class="panel-title"><i class="fa fa-shield" aria-hidden="true"></i> Security Scanner</h3>' +
          '</div>' +
          '<div class="panel-body">' +
            '<div class="oca-btn-bar">' +
              '<button type="button" id="oca-run-scan" class="btn btn-primary" ' + (state.scanning || readOnly ? 'disabled' : '') + '>' +
                (state.scanning ? '<i class="fa fa-spinner fa-spin" aria-hidden="true"></i> Scanning...' : '<i class="fa fa-play" aria-hidden="true"></i> Start Scan') +
              '</button>' +
              deepScanBtn +
              upgradeBtn +
            '</div>' +
            licenseBlock +
            '<div class="text-muted" style="margin-top:8px;font-size:11.5px;line-height:1.45;">' +
              'Start Scan sends your store domain, OpenCart/PHP versions, security configuration checks, and extension metadata/hashes to the OCAudit API. No personal customer or order records are read or sent.' +
            '</div>' +
            licenseAlert +
          '</div>' +
        '</div>' +
      '</div>' +
      '<div class="col-md-5">' +
        '<div class="panel panel-default">' +
          '<div class="panel-heading">' +
            '<h3 class="panel-title"><i class="fa fa-tachometer" aria-hidden="true"></i> Security Score</h3>' +
          '</div>' +
          '<div class="panel-body">' +
            scoreHtml +
          '</div>' +
        '</div>' +
      '</div>' +
    '</div>' +

    (state.progressLabel
      ? '<div class="alert alert-info" style="margin-bottom:15px;" role="status">' +
          '<div style="margin-bottom:6px;">' + esc(state.progressLabel) + '</div>' +
          (state.scanning
            ? '<div class="progress" style="margin-bottom:0;height:8px;"><div class="progress-bar progress-bar-striped progress-bar-animated active" role="progressbar" aria-valuenow="' + clampedPct + '" aria-valuemin="0" aria-valuemax="100" style="width:' + clampedPct + '%;"></div></div>'
            : '') +
        '</div>'
      : '') +

    (state.scanError && state.apiOnline !== false
      ? '<div class="alert alert-warning" style="margin-bottom:15px;" role="alert"><i class="fa fa-exclamation-triangle" aria-hidden="true"></i> ' + esc(state.scanError) + '</div>'
      : '') +

    '<div class="panel panel-default">' +
      '<div class="panel-heading">' +
        '<h3 class="panel-title"><i class="fa fa-list" aria-hidden="true"></i> Results</h3>' +
      '</div>' +
      '<div class="panel-body">' +
        '<ul class="nav nav-tabs" role="tablist" style="margin-bottom:15px;">' +
          '<li role="presentation" class="' + (state.activeTab === 'findings' ? 'active' : '') + '"><a href="#" role="tab" aria-selected="' + (state.activeTab === 'findings' ? 'true' : 'false') + '" data-tab="findings">Store Audit (' + state.findings.length + ')</a></li>' +
          '<li role="presentation" class="' + (state.activeTab === 'source_scans' ? 'active' : '') + '"><a href="#" role="tab" aria-selected="' + (state.activeTab === 'source_scans' ? 'true' : 'false') + '" data-tab="source_scans">' +
            (activeSrc ? '<i class="fa fa-spinner fa-spin oca-tab-spinner" aria-hidden="true"></i> ' : '') +
            'Deep Source Scans (' + state.sourceScans.length + ')' +
          '</a></li>' +
          '<li role="presentation" class="' + (state.activeTab === 'diagnostics' ? 'active' : '') + '"><a href="#" role="tab" aria-selected="' + (state.activeTab === 'diagnostics' ? 'true' : 'false') + '" data-tab="diagnostics">Diagnostics</a></li>' +
        '</ul>' +
        '<div role="tabpanel">' +
          (state.activeTab === 'findings'
            ? renderFindings()
            : state.activeTab === 'source_scans'
              ? renderSourceScansTab()
              : renderDiagnostics()) +
        '</div>' +
      '</div>' +
    '</div>' +
    renderModal();

  // Restore key input value via DOM property (never serialized into HTML markup)
  const apiKeyInput = root.querySelector('#oca-api-key-input');
  if (apiKeyInput && state.apiKeyDraft) {
    apiKeyInput.value = state.apiKeyDraft;
  }

  // Preserve scrollable regions across re-renders
  const nextPickerList = root.querySelector('#oca-picker-list');
  if (nextPickerList && savedPickerScroll > 0) {
    nextPickerList.scrollTop = savedPickerScroll;
  }
  const nextModalBody = root.querySelector('#oca-modal-body');
  if (nextModalBody && savedModalBodyScroll > 0) {
    nextModalBody.scrollTop = savedModalBodyScroll;
  }
  const nextFindingRail = root.querySelector('#oca-finding-rail');
  if (nextFindingRail && savedFindingRailScroll > 0) {
    nextFindingRail.scrollTop = savedFindingRailScroll;
  }

  // Move initial focus into newly opened modal, or restore active input focus
  if (runtime.pendingModalFocus && state.modalOpen) {
    runtime.pendingModalFocus = false;
    const focusTarget =
      root.querySelector('#oca-checkout-email') ||
      root.querySelector('#oca-checkout-submit') ||
      root.querySelector('#oca-modal-close') ||
      root.querySelector('#oca-modal-cancel');
    if (focusTarget && typeof focusTarget.focus === 'function') {
      focusTarget.focus();
    }
  } else if (savedFocusId) {
    const nextFocused = document.getElementById(savedFocusId);
    if (nextFocused && root.contains(nextFocused) && !nextFocused.disabled) {
      nextFocused.focus();
      if (typeof savedSelStart === 'number' && typeof savedSelEnd === 'number') {
        try {
          nextFocused.setSelectionRange(savedSelStart, savedSelEnd);
        } catch (_e) {
          // type="email" inputs do not support setSelectionRange in Chromium/Firefox
        }
      }
    }
  } else if (savedRadioName) {
    const nextRadio = root.querySelector('input[name="' + savedRadioName + '"]:checked');
    if (nextRadio && !nextRadio.disabled) nextRadio.focus();
  } else if (savedPickId) {
    const checkboxes = root.querySelectorAll('input[data-pick-id]');
    for (let i = 0; i < checkboxes.length; i++) {
      if (checkboxes[i].dataset.pickId === savedPickId && !checkboxes[i].disabled) {
        checkboxes[i].focus();
        break;
      }
    }
  }

  // Bind main listeners
  const retryApiBtn = root.querySelector('#oca-retry-api');
  if (retryApiBtn) retryApiBtn.addEventListener('click', () => loadInitialState(true));

  const scanBtn = root.querySelector('#oca-run-scan');
  if (scanBtn) scanBtn.addEventListener('click', runAudit);

  const openSrcBtn = root.querySelector('#oca-open-source-scan');
  if (openSrcBtn) openSrcBtn.addEventListener('click', openSourceScanModal);

  const openSrcTabBtn = root.querySelector('#oca-open-source-modal-tab');
  if (openSrcTabBtn) openSrcTabBtn.addEventListener('click', openSourceScanModal);

  const openSrcEmptyBtn = root.querySelector('#oca-open-source-modal-empty');
  if (openSrcEmptyBtn) openSrcEmptyBtn.addEventListener('click', openSourceScanModal);

  const refreshSrcBtn = root.querySelector('#oca-refresh-source-scans');
  if (refreshSrcBtn) refreshSrcBtn.addEventListener('click', () => refreshSourceScans(false));

  const keyForm = root.querySelector('#oca-key-form');
  if (keyForm) keyForm.addEventListener('submit', handleSaveKey);

  if (apiKeyInput) {
    apiKeyInput.addEventListener('input', (ev) => {
      state.apiKeyDraft = ev.target.value;
    });
  }

  const checkUpdBtn = root.querySelector('#oca-check-updates');
  if (checkUpdBtn) checkUpdBtn.addEventListener('click', handleCheckUpdates);

  const dismissUpdBtn = root.querySelector('#oca-dismiss-update');
  if (dismissUpdBtn) {
    dismissUpdBtn.addEventListener('click', () => {
      const ver = state.updateInfo && state.updateInfo.latest_version;
      if (ver) {
        state.updateDismissedVersion = ver;
        try {
          window.localStorage.setItem(DISMISSED_UPDATE_STORAGE_KEY, ver);
        } catch (_e) {}
        render();
      }
    });
  }

  root.querySelectorAll('[data-start-instant-trial]').forEach((el) => {
    el.addEventListener('click', (ev) => {
      ev.preventDefault();
      handleInstantTrial();
    });
  });

  root.querySelectorAll('[data-open-checkout]').forEach((el) => {
    el.addEventListener('click', (ev) => {
      ev.preventDefault();
      openCheckoutModal(el.dataset.openCheckout || '');
    });
  });

  const toggleKeyEdit = root.querySelector('#oca-toggle-key-edit');
  if (toggleKeyEdit) {
    toggleKeyEdit.addEventListener('click', (ev) => {
      ev.preventDefault();
      state.editingKey = true;
      state.apiKeyDraft = '';
      state.licenseMsg = null;
      render();
      const keyInput = root.querySelector('#oca-api-key-input');
      if (keyInput) keyInput.focus();
    });
  }

  const cancelKeyEdit = root.querySelector('#oca-cancel-key-edit');
  if (cancelKeyEdit) {
    cancelKeyEdit.addEventListener('click', () => {
      if (state.savingKey) return;
      state.editingKey = false;
      state.apiKeyDraft = '';
      state.licenseMsg = null;
      render();
    });
  }

  root.querySelectorAll('[data-tab]').forEach((link) => {
    link.addEventListener('click', (ev) => {
      ev.preventDefault();
      const nextTab = link.dataset.tab || 'findings';
      if (nextTab === 'source_scans' && state.activeTab === 'source_scans' && state.activeReportScanId) {
        state.activeReportScanId = null;
      }
      state.activeTab = nextTab;
      render();
      if (state.activeTab === 'source_scans' && cfg.hasApiKey) {
        refreshSourceScans(true);
      }
    });
  });

  root.querySelectorAll('[data-filter]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.severityFilter = btn.dataset.filter || 'all';
      render();
    });
  });

  root.querySelectorAll('[data-open-report]').forEach((btn) => {
    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      const scanId = btn.dataset.openReport;
      if (scanId && state.deletingScanId !== scanId) {
        openSourceReport(scanId);
      }
    });
  });

  root.querySelectorAll('[data-delete-scan]').forEach((btn) => {
    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      const scanId = btn.dataset.deleteScan;
      if (!scanId || state.deletingScanId) return;
      const scanName = btn.dataset.deleteName || 'this scan';
      if (typeof window !== 'undefined' && typeof window.confirm === 'function') {
        if (!window.confirm('Remove deep scan for "' + scanName + '" from your scan history?')) {
          return;
        }
      }
      deleteSourceScan(scanId);
    });
  });

  root.querySelectorAll('[data-open-report-card]').forEach((card) => {
    card.addEventListener('click', (ev) => {
      if (ev.target && ev.target.closest && ev.target.closest('a, button')) {
        return;
      }
      const scanId = card.dataset.openReportCard;
      if (scanId && state.deletingScanId !== scanId) {
        openSourceReport(scanId);
      }
    });
  });

  const reportBackBtn = root.querySelector('#oca-report-back');
  if (reportBackBtn) {
    reportBackBtn.addEventListener('click', closeSourceReport);
  }

  const toggleTechBtn = root.querySelector('#oca-toggle-tech-details');
  if (toggleTechBtn) {
    toggleTechBtn.addEventListener('click', () => {
      state.reportTechOpen = !state.reportTechOpen;
      render();
    });
  }

  root.querySelectorAll('[data-report-sev]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.reportSeverityFilter = btn.dataset.reportSev || 'all';
      state.selectedFindingIdx = 0;
      render();
    });
  });

  root.querySelectorAll('[data-select-finding]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.selectedFindingIdx = safeInt(btn.dataset.selectFinding);
      render();
    });
  });

  root.querySelectorAll('[data-copy-kind]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const scanId = state.activeReportScanId;
      const detail = scanId ? state.sourceScanReports[scanId] : null;
      const allFindings = detail && detail.report && Array.isArray(detail.report.findings) ? detail.report.findings : [];
      const filtered = allFindings.filter((f) => {
        if (!f) return false;
        if (state.reportSeverityFilter === 'all') return true;
        return String(f.severity || 'medium').toLowerCase() === state.reportSeverityFilter;
      });
      const active = filtered[Math.max(0, Math.min(filtered.length - 1, safeInt(state.selectedFindingIdx)))];
      if (!active) return;
      const kind = btn.dataset.copyKind;
      const key = btn.dataset.copyKey || kind;
      if (kind === 'loc' && active.file_path) {
        const safeLine = safeInt(active.line_start);
        copyToClipboard(String(active.file_path) + (safeLine > 0 ? ':' + safeLine : ''), key);
      } else if (kind === 'poc' && active.evidence_poc) {
        copyToClipboard(active.evidence_poc, key);
      } else if (kind === 'diff' && active.patch_unified_diff) {
        copyToClipboard(active.patch_unified_diff, key);
      }
    });
  });

  const prevFindingBtn = root.querySelector('#oca-finding-prev');
  if (prevFindingBtn) {
    prevFindingBtn.addEventListener('click', () => {
      if (state.selectedFindingIdx > 0) {
        state.selectedFindingIdx--;
        render();
      }
    });
  }

  const nextFindingBtn = root.querySelector('#oca-finding-next');
  if (nextFindingBtn) {
    nextFindingBtn.addEventListener('click', () => {
      state.selectedFindingIdx++;
      render();
    });
  }

  // Bind Modal listeners
  if (state.modalOpen) {
    const backdrop = root.querySelector('#oca-modal-backdrop');
    if (backdrop) {
      backdrop.addEventListener('click', (ev) => {
        if (ev.target === backdrop) closeModal();
      });
    }
    const closeBtn = root.querySelector('#oca-modal-close');
    if (closeBtn) closeBtn.addEventListener('click', closeModal);
    const cancelBtn = root.querySelector('#oca-modal-cancel');
    if (cancelBtn) cancelBtn.addEventListener('click', closeModal);
    const modalRetryBtn = root.querySelector('#oca-modal-retry-api');
    if (modalRetryBtn) modalRetryBtn.addEventListener('click', () => loadInitialState(true));
    const submitBtn = root.querySelector('#oca-modal-submit');
    if (submitBtn) submitBtn.addEventListener('click', handleStartSourceScan);

    // Checkout modal listeners
    const checkoutForm = root.querySelector('#oca-checkout-form');
    if (checkoutForm) {
      checkoutForm.addEventListener('submit', (ev) => {
        const selectedPlan = getSelectedCheckoutPlan();
        if (selectedPlan && isTrialPlanObj(selectedPlan)) handleStartTrial(ev);
        else handleCreateProOrder(ev);
      });
    }

    const emailEl = root.querySelector('#oca-checkout-email');
    if (emailEl) {
      emailEl.addEventListener('input', (ev) => {
        state.checkoutEmail = ev.target.value;
      });
    }

    const nameEl = root.querySelector('#oca-checkout-name');
    if (nameEl) {
      nameEl.addEventListener('input', (ev) => {
        state.checkoutName = ev.target.value;
      });
    }

    root.querySelectorAll('[data-billing-cycle]').forEach((btn) => {
      btn.addEventListener('click', () => {
        switchCheckoutBillingCycle(btn.dataset.billingCycle || 'yearly');
      });
    });

    root.querySelectorAll('[data-checkout-plan]').forEach((card) => {
      const selectCard = () => {
        if (state.modalSubmitting) return;
        const nextTier = card.dataset.checkoutPlan || '';
        if (nextTier === state.checkoutTab) return;
        state.checkoutTab = nextTier;
        state.modalError = null;
        render();
      };
      card.addEventListener('click', selectCard);
      card.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          selectCard();
        }
      });
    });

    root.querySelectorAll('input[name="oca_plan"]').forEach((radio) => {
      radio.addEventListener('change', () => {
        if (state.modalSubmitting) return;
        state.checkoutTab = radio.value || '';
        state.modalError = null;
        render();
      });
    });

    const checkOrderBtn = root.querySelector('#oca-check-order');
    if (checkOrderBtn) {
      checkOrderBtn.addEventListener('click', () => checkPendingOrder(false));
    }

    const clearOrderBtn = root.querySelector('#oca-clear-pending-order');
    if (clearOrderBtn) {
      clearOrderBtn.addEventListener('click', (ev) => {
        ev.preventDefault();
        handleClearPendingOrder();
      });
    }

    // Source scan modal listeners
    const modalSearch = root.querySelector('#oca-modal-search');
    if (modalSearch) {
      modalSearch.addEventListener('input', (ev) => {
        if (state.modalSubmitting) return;
        state.pickerQuery = ev.target.value;
        render();
      });
    }

    const pickToggleAll = root.querySelector('#oca-pick-toggle-all');
    if (pickToggleAll) {
      pickToggleAll.addEventListener('change', (ev) => {
        if (state.modalSubmitting) return;
        const items = getFilteredModalItems();
        for (let i = 0; i < items.length; i++) {
          if (ev.target.checked) state.selectedIds.add(items[i].id);
          else state.selectedIds.delete(items[i].id);
        }
        state.modalError = null;
        render();
      });
    }

    root.querySelectorAll('tr[data-pick-row]').forEach((row) => {
      row.addEventListener('click', (ev) => {
        if (state.modalSubmitting) return;
        if (ev.target && ev.target.tagName === 'INPUT') return;
        const id = row.dataset.pickRow;
        if (!id) return;
        if (state.selectedIds.has(id)) state.selectedIds.delete(id);
        else state.selectedIds.add(id);
        state.modalError = null;
        render();
      });
    });

    root.querySelectorAll('input[data-pick-id]').forEach((cb) => {
      cb.addEventListener('change', (ev) => {
        if (state.modalSubmitting) return;
        const id = cb.dataset.pickId;
        if (!id) return;
        if (ev.target.checked) state.selectedIds.add(id);
        else state.selectedIds.delete(id);
        state.modalError = null;
        render();
      });
    });

    const pickAll = root.querySelector('#oca-pick-all');
    if (pickAll) {
      pickAll.addEventListener('click', () => {
        if (state.modalSubmitting) return;
        const items = (state.targetsData && state.targetsData.items) || [];
        state.selectedIds = new Set(items.filter(Boolean).map((i) => i.id));
        state.modalError = null;
        render();
      });
    }

    const pickCustom = root.querySelector('#oca-pick-custom');
    if (pickCustom) {
      pickCustom.addEventListener('click', () => {
        if (state.modalSubmitting) return;
        const items = (state.targetsData && state.targetsData.items) || [];
        state.selectedIds = new Set(items.filter((i) => i && !i.is_bundled).map((i) => i.id));
        state.modalError = null;
        render();
      });
    }

    const pickClear = root.querySelector('#oca-pick-clear');
    if (pickClear) {
      pickClear.addEventListener('click', () => {
        if (state.modalSubmitting) return;
        state.selectedIds = new Set();
        state.modalError = null;
        render();
      });
    }
  }
}

if (root) {
  setRenderHandler(render);
  setOrderPollHandler(checkPendingOrder);
  bindLifecycleListeners();

  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && state.modalOpen && !state.modalSubmitting) {
      closeModal();
    }
  });

  render();
  loadInitialState(false);
}
