import { MS_PER_DAY, state, runtime, triggerRender } from './state.js';

// ---------------------------------------------------------------------------
// Security & Formatting Helpers
// ---------------------------------------------------------------------------

export function esc(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Allows only explicit http:// or https:// URLs on rendered links so API data
 * can never inject javascript:, data:, vbscript:, or protocol-relative hrefs.
 */
export function safeUrl(rawUrl) {
  if (typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || /[\u0000-\u001f\u007f]/.test(trimmed)) return null;
  if (!/^https?:\/\//i.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return parsed.href;
  } catch (_e) {
    return null;
  }
}

/**
 * Allows only HTTPS release/download URLs pointing to the official OCAudit GitHub repository
 * or opencartaudit.com hosts.
 */
export function safeReleaseUrl(rawUrl) {
  const clean = safeUrl(rawUrl);
  if (!clean) return null;
  try {
    const parsed = new URL(clean);
    if (parsed.protocol !== 'https:') return null;
    if (parsed.port && parsed.port !== '443') return null;
    if (parsed.username || parsed.password) return null;
    const host = parsed.hostname.toLowerCase();
    if (host === 'github.com') {
      const path = parsed.pathname || '';
      let decoded = path;
      try {
        decoded = decodeURIComponent(path);
      } catch (_e) {
        return null;
      }
      if (path.indexOf('/ocaudit/ocaudit-extension/') !== 0 && path !== '/ocaudit/ocaudit-extension') {
        return null;
      }
      if (
        path.indexOf('..') !== -1 ||
        path.indexOf('//') !== -1 ||
        decoded.indexOf('..') !== -1 ||
        decoded.indexOf('//') !== -1 ||
        decoded.indexOf('\\') !== -1 ||
        /[\u0000-\u001f\u007f]/.test(decoded)
      ) {
        return null;
      }
      return parsed.href;
    }
    if (
      host === 'opencartaudit.com' ||
      host === 'www.opencartaudit.com' ||
      host === 'extension.opencartaudit.com'
    ) {
      return parsed.href;
    }
    return null;
  } catch (_e) {
    return null;
  }
}

export function safeInt(val, fallback) {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback || 0;
  return Math.max(0, Math.floor(n));
}

export function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

export function formatDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString();
}

export function formatShortDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleDateString();
}

export function formatBytes(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  if (n < 1024) return Math.round(n) + ' B';
  if (n < 1024 * 1024) return (n / 1024).toFixed(n < 10240 ? 1 : 0) + ' KB';
  return (n / (1024 * 1024)).toFixed(2) + ' MB';
}

export function formatPrice(amount, currency) {
  const num = Number(amount);
  const safeNum = Number.isFinite(num) ? num : 0;
  const val = Number.isInteger(safeNum) ? String(safeNum) : safeNum.toFixed(2);
  const code = String(currency || 'USD').toUpperCase();
  if (code === 'EUR') return '€' + val;
  if (code === 'GBP') return '£' + val;
  if (code === 'USD') return '$' + val;
  return code + ' ' + val;
}

export function formatInvoiceStatus(code) {
  const map = {
    D: 'Draft',
    S: 'Sent — awaiting payment',
    V: 'Viewed — awaiting payment',
    F: 'Billing details filled — awaiting payment',
    R: 'Partially paid',
    P: 'Paid',
    O: 'Overdue',
    C: 'Canceled',
    E: 'Refunded',
  };
  return map[String(code || '').toUpperCase()] || 'Awaiting payment';
}

export function daysUntil(iso) {
  if (!iso) return null;
  const ms = new Date(iso).getTime() - Date.now();
  if (Number.isNaN(ms)) return null;
  return Math.max(0, Math.ceil(ms / MS_PER_DAY));
}

export function formatDuration(startIso, endIso) {
  let sec = null;
  if (startIso && endIso) {
    const ms = new Date(endIso).getTime() - new Date(startIso).getTime();
    if (Number.isFinite(ms) && ms > 0) sec = ms / 1000;
  } else if (startIso) {
    const ms = Date.now() - new Date(startIso).getTime();
    if (Number.isFinite(ms) && ms > 0) sec = ms / 1000;
  }
  if (sec === null) return null;
  if (sec < 60) return sec.toFixed(sec < 10 ? 1 : 0) + 's';
  const mins = Math.floor(sec / 60);
  const rem = Math.round(sec % 60);
  return mins + 'm ' + (rem < 10 ? '0' : '') + rem + 's';
}

export function shortFileName(filePath) {
  if (!filePath) return '';
  const parts = String(filePath).replace(/\\/g, '/').split('/');
  return parts[parts.length - 1] || String(filePath);
}

export function copyToClipboard(text, key) {
  const str = String(text ?? '');
  if (!str) return;
  const markCopied = () => {
    state.copiedKey = key;
    triggerRender();
    const clearTimer = typeof window !== 'undefined' ? window.clearTimeout.bind(window) : clearTimeout;
    const setTimer = typeof window !== 'undefined' ? window.setTimeout.bind(window) : setTimeout;
    if (runtime.copyResetTimer) clearTimer(runtime.copyResetTimer);
    runtime.copyResetTimer = setTimer(() => {
      if (state.copiedKey === key) {
        state.copiedKey = null;
        triggerRender();
      }
    }, 1800);
  };
  if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    navigator.clipboard.writeText(str).then(markCopied).catch(() => {
      fallbackCopy(str, markCopied);
    });
  } else {
    fallbackCopy(str, markCopied);
  }
}

function fallbackCopy(str, onDone) {
  if (typeof document === 'undefined') return;
  try {
    const ta = document.createElement('textarea');
    ta.value = str;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
    onDone();
  } catch (_e) {}
}

/**
 * Renders a unified diff with GitHub-style red/green/hunk highlighting.
 * Every line is HTML-escaped first so untrusted source code can never inject markup.
 */
export function renderDiffLines(rawDiff) {
  const lines = String(rawDiff ?? '').replace(/\r\n?/g, '\n').split('\n');
  return lines
    .map((rawLine) => {
      let cls = 'oca-diff-ctx';
      if (rawLine.startsWith('+++') || rawLine.startsWith('---') || rawLine.startsWith('diff --git')) {
        cls = 'oca-diff-meta';
      } else if (rawLine.startsWith('@@')) {
        cls = 'oca-diff-hunk';
      } else if (rawLine.startsWith('+')) {
        cls = 'oca-diff-add';
      } else if (rawLine.startsWith('-')) {
        cls = 'oca-diff-del';
      }
      return '<span class="oca-diff-line ' + cls + '">' + (esc(rawLine) || ' ') + '</span>';
    })
    .join('');
}

/**
 * Strips redundant header/PoC/Patch sections from report_markdown when the inspector
 * already displays structured Location, Proof of Concept, and Verified Fix Patch cards.
 */
export function extractNarrativeMarkdown(finding) {
  if (!finding) return '';
  let text = String(finding.body || finding.report_markdown || '').replace(/\r\n?/g, '\n').trim();
  if (!text) return '';

  // Remove leading "**Location:** ..." metadata line if we already show the structured Location grid
  if (finding.file_path) {
    text = text.replace(/^\*\*Location:\*\*[^\n]*\n+/i, '');
  }
  // Remove trailing "### Verified/Recommended Fix Patch..." section when rendered in dedicated diff card
  if (finding.patch_unified_diff) {
    text = text.replace(/\n*###\s+(?:Verified|Recommended)\s+Fix\s+Patch[\s\S]*$/i, '');
  }
  // Remove "### Proof of Concept..." section when rendered in dedicated PoC card
  if (finding.evidence_poc) {
    text = text.replace(/\n*###\s+Proof of Concept[\s\S]*?(?=\n###\s+|$)/i, '');
  }
  return text.trim();
}

/**
 * Renders a minimal, XSS-safe subset of Markdown (fenced code/diff blocks, headings,
 * ordered & bullet lists, paragraphs, inline code, bold). Input is HTML-escaped first so
 * zero raw HTML tags, attributes, or links can ever be emitted.
 */
export function renderSafeMarkdown(rawText) {
  const normalized = String(rawText ?? '').replace(/\r\n?/g, '\n');
  const rawLines = normalized.split('\n');
  const out = [];
  let inCodeBlock = false;
  let codeLang = '';
  let codeLines = [];
  let listTag = null;

  function closeList() {
    if (listTag) {
      out.push('</' + listTag + '>');
      listTag = null;
    }
  }

  function flushCode() {
    if (codeLang === 'diff') {
      out.push('<pre class="oca-diff-pre">' + renderDiffLines(codeLines.join('\n')) + '</pre>');
    } else {
      out.push('<pre><code>' + codeLines.map(esc).join('\n') + '</code></pre>');
    }
  }

  for (let i = 0; i < rawLines.length; i++) {
    const rawLine = rawLines[i];
    const fenceMatch = rawLine.match(/^```([a-zA-Z0-9_-]*)\s*$/);

    if (fenceMatch) {
      closeList();
      if (!inCodeBlock) {
        inCodeBlock = true;
        codeLang = String(fenceMatch[1] || '').toLowerCase();
        codeLines = [];
      } else {
        flushCode();
        inCodeBlock = false;
        codeLang = '';
        codeLines = [];
      }
      continue;
    }

    if (inCodeBlock) {
      codeLines.push(rawLine);
      continue;
    }

    const line = esc(rawLine);
    const trimmed = line.trim();
    if (trimmed === '') {
      closeList();
      continue;
    }

    if (/^#{1,6}\s+/.test(line)) {
      closeList();
      out.push('<h4>' + formatInlineMd(line.replace(/^#{1,6}\s+/, '')) + '</h4>');
    } else if (/^\d+\.\s+/.test(trimmed)) {
      if (listTag !== 'ol') {
        closeList();
        out.push('<ol>');
        listTag = 'ol';
      }
      out.push('<li>' + formatInlineMd(trimmed.replace(/^\d+\.\s+/, '')) + '</li>');
    } else if (/^[-*]\s+/.test(trimmed)) {
      if (listTag !== 'ul') {
        closeList();
        out.push('<ul>');
        listTag = 'ul';
      }
      out.push('<li>' + formatInlineMd(trimmed.replace(/^[-*]\s+/, '')) + '</li>');
    } else {
      closeList();
      out.push('<p>' + formatInlineMd(line) + '</p>');
    }
  }

  if (inCodeBlock && codeLines.length > 0) {
    flushCode();
  }
  closeList();
  return out.join('');
}

/**
 * Applies inline `code` and **bold** formatting to an already HTML-escaped line.
 * Splits code spans first so `**` inside backticks never produces overlapping tags.
 */
export function formatInlineMd(escapedLine) {
  const parts = escapedLine.split(/(`[^`]+`)/g);
  return parts
    .map((part) => {
      if (part.length >= 2 && part.charAt(0) === '`' && part.charAt(part.length - 1) === '`') {
        return '<code>' + part.slice(1, -1) + '</code>';
      }
      return part.replace(/\*\*([^*\n]+)\*\*/g, '<strong>$1</strong>');
    })
    .join('');
}
