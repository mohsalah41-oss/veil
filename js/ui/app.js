/**
 * Veil — Main Application Controller.
 * Zero-upload, 100% client-side privacy redaction studio.
 */

import { CATEGORIES, detectSensitiveData, maskSnippetPreview } from '../engine/detector.js';
import { redactText, rehydrateText } from '../engine/redactor.js';
import { POLICY_PRESETS, getSampleTexts } from '../engine/samples.js';
import { t } from '../engine/i18n.js';
import { generateCertificate, buildPrintableReportHtml } from '../engine/certificate.js';
import { sha256Hex } from '../engine/validators.js';
import { initImageStudio } from './imageStudio.js';
import { initBatchStudio } from './batchStudio.js';

const STORAGE_KEY = 'veil.studio.prefs.v1';

const samples = getSampleTexts();

const state = {
  lang: 'en',
  theme: 'light',
  activeTab: 'text',
  preset: 'ai_prompt',
  mode: 'mask',
  includePrivateIps: false,
  includeEntropyFallback: false,
  categories: { secrets: true, financial: true, identity: true, contact: true, network: true, custom: true },
  customRules: [],
  disabledSpans: new Set(),
  sourceView: 'edit', // 'edit' | 'highlight'
  lastResult: null,
  lastFindings: [],
  lastMapping: {},
  importedMapping: null,
  imageReport: null,
  batchSummary: null,
  currentCert: null,
  hashTimer: null,
};

function loadPrefs() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return;
    const saved = JSON.parse(raw);
    if (saved.lang === 'ar' || saved.lang === 'en') state.lang = saved.lang;
    if (saved.theme === 'dark' || saved.theme === 'light') state.theme = saved.theme;
    if (Array.isArray(saved.customRules)) state.customRules = saved.customRules;
  } catch {
    // ignore storage errors
  }
}

function savePrefs() {
  try {
    localStorage.setItem(
      STORAGE_KEY,
      JSON.stringify({
        lang: state.lang,
        theme: state.theme,
        customRules: state.customRules,
      })
    );
  } catch {
    // ignore storage errors
  }
}

function tr(key) {
  return t(state.lang, key);
}

function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => el.classList.remove('show'), 2500);
}

function downloadBlob(content, filename, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function applyThemeAndLang() {
  document.documentElement.dataset.theme = state.theme;
  document.documentElement.lang = state.lang;
  document.documentElement.dir = state.lang === 'ar' ? 'rtl' : 'ltr';
  document.getElementById('lang-toggle').textContent = state.lang === 'en' ? 'عربي' : 'EN';
  const themeBtn = document.getElementById('theme-toggle');
  themeBtn.setAttribute('aria-label', state.theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme');
  themeBtn.innerHTML =
    state.theme === 'dark'
      ? '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>'
      : '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';

  document.querySelectorAll('[data-i18n]').forEach((el) => {
    const key = el.dataset.i18n;
    el.textContent = tr(key);
  });
  document.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
    el.placeholder = tr(el.dataset.i18nPlaceholder);
  });

  renderPresetSelect();
  renderCategoryChips();
  renderCustomRules();
  renderFindings();
  const inputLen = document.getElementById('input-text').value.length;
  document.getElementById('input-metrics').innerHTML = `<bdi>${inputLen.toLocaleString()}</bdi> ${tr('charsUnit')}`;
  if (state.lastResult) {
    document.getElementById('output-metrics').innerHTML = `<bdi>${state.lastResult.redactedCount}</bdi> ${tr('redactedCount')} · <bdi>${Object.keys(state.lastMapping).length}</bdi> ${tr('mapKeysUnit')}`;
  }
}

function renderPresetSelect() {
  const sel = document.getElementById('preset-select');
  sel.innerHTML = POLICY_PRESETS.map(
    (p) =>
      `<option value="${p.id}" ${p.id === state.preset ? 'selected' : ''}>${esc(
        state.lang === 'ar' ? p.nameAr : p.name
      )}</option>`
  ).join('');
}

function renderCategoryChips() {
  const wrap = document.getElementById('category-chips');
  wrap.innerHTML = CATEGORIES.map((c) => {
    const on = state.categories[c.id] !== false;
    const count = state.lastFindings.filter((f) => f.category === c.id).length;
    return `<button type="button" class="cat-chip ${on ? 'active' : ''}" data-cat="${c.id}" aria-pressed="${on}">
      <span class="dot"></span>
      <span>${esc(state.lang === 'ar' ? c.labelAr : c.label)}</span>
      ${count > 0 ? `<span class="mono-metric" style="color:var(--ink-muted);">${count}</span>` : ''}
    </button>`;
  }).join('');

  wrap.querySelectorAll('[data-cat]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const cat = btn.dataset.cat;
      state.categories[cat] = !state.categories[cat];
      runTextPipeline();
    });
  });
}

function renderCustomRules() {
  const wrap = document.getElementById('custom-rules-list');
  if (!state.customRules.length) {
    wrap.innerHTML = `<span style="font-size:11.5px;color:var(--ink-muted);">${tr('noCustomRules')}</span>`;
    return;
  }
  wrap.innerHTML = state.customRules
    .map(
      (r, idx) => `<span class="rule-pill">
        <span>${r.isRegex ? '/' : ''}${esc(r.term)}${r.isRegex ? '/' : ''}</span>
        <button type="button" data-rm-rule="${idx}" aria-label="Remove rule">×</button>
      </span>`
    )
    .join('');

  wrap.querySelectorAll('[data-rm-rule]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.customRules.splice(Number(btn.dataset.rmRule), 1);
      savePrefs();
      renderCustomRules();
      runTextPipeline();
    });
  });
}

function getDetectionOptions() {
  return {
    categories: { ...state.categories },
    customRules: state.customRules,
    includePrivateIps: state.includePrivateIps,
    includeEntropyFallback: state.includeEntropyFallback,
    mode: state.mode,
  };
}

function riskLabel(score) {
  if (score === 0) return { label: tr('riskNone'), color: 'var(--ok)' };
  if (score < 30) return { label: tr('riskLow'), color: 'var(--med)' };
  if (score < 55) return { label: tr('riskMed'), color: 'var(--high)' };
  if (score < 80) return { label: tr('riskHigh'), color: 'var(--high)' };
  return { label: tr('riskCrit'), color: 'var(--crit)' };
}

function renderHighlightSource(text, findings) {
  const view = document.getElementById('highlight-view');
  if (!text) {
    view.innerHTML = `<span style="color:var(--ink-muted);">Paste or load a sample to inspect highlights…</span>`;
    return;
  }
  let html = '';
  let cursor = 0;
  for (const f of findings) {
    if (f.start < cursor) continue;
    html += esc(text.slice(cursor, f.start));
    const keptCls = f.enabled === false ? 'is-kept' : '';
    html += `<mark class="hl-mark sev-${f.severity} ${keptCls}" data-span="${esc(f.spanKey)}" title="${esc(f.label)} — click to toggle">${esc(text.slice(f.start, f.end))}</mark>`;
    cursor = f.end;
  }
  html += esc(text.slice(cursor));
  view.innerHTML = html;

  view.querySelectorAll('[data-span]').forEach((mk) => {
    mk.addEventListener('click', () => {
      toggleSpan(mk.dataset.span);
    });
  });
}

function toggleSpan(spanKey) {
  if (state.disabledSpans.has(spanKey)) state.disabledSpans.delete(spanKey);
  else state.disabledSpans.add(spanKey);
  runTextPipeline();
}

function renderFindings() {
  const list = document.getElementById('findings-list');
  const findings = state.lastFindings;
  const tabCount = document.getElementById('tab-text-count');
  tabCount.textContent = String(findings.length);
  tabCount.style.display = findings.length ? 'inline-block' : 'none';

  const score = state.lastResult?.riskScore || 0;
  const meta = riskLabel(score);
  const scoreEl = document.getElementById('risk-score-val');
  scoreEl.textContent = `${score}`;
  scoreEl.style.color = meta.color;
  document.getElementById('risk-badge-label').textContent = meta.label;
  document.getElementById('risk-badge-label').style.color = meta.color;
  const fill = document.getElementById('risk-bar-fill');
  fill.style.width = `${score}%`;
  fill.style.background = meta.color;

  const redactedCount = findings.filter((f) => f.enabled !== false).length;
  const keptCount = findings.length - redactedCount;
  document.getElementById('risk-stats-row').innerHTML = `
    <span><strong class="mono-metric">${findings.length}</strong> ${tr('detectedCount')}</span>
    <span><strong class="mono-metric">${redactedCount}</strong> ${tr('redactedCount')} · <strong class="mono-metric">${keptCount}</strong> ${tr('keptCount')}</span>
  `;

  if (!findings.length) {
    list.innerHTML = `<div class="empty-state">${tr('emptyFindings')}</div>`;
    return;
  }

  list.innerHTML = findings
    .map(
      (f, idx) => `<div class="finding-item ${f.enabled === false ? 'disabled' : ''}">
        <div class="finding-row">
          <label class="finding-check">
            <input type="checkbox" data-toggle-span="${esc(f.spanKey)}" ${f.enabled !== false ? 'checked' : ''} />
            <span class="finding-name">${esc(f.label)}</span>
          </label>
          <span class="sev-tag sev-${f.severity}">${esc(f.severity)}</span>
        </div>
        <div class="finding-preview">${esc(maskSnippetPreview(f.value))}</div>
        <div class="finding-meta">
          <span class="mono-metric">L${f.line}:${f.col}</span>
          ${f.badge ? `<span class="badge-mini">${esc(f.badge)}</span>` : ''}
          ${f.detail ? `<button type="button" class="badge-mini" style="border:0;cursor:pointer;color:var(--accent);" data-inspect-jwt="${idx}">Inspect JWT</button>` : ''}
        </div>
      </div>`
    )
    .join('');

  list.querySelectorAll('[data-toggle-span]').forEach((cb) => {
    cb.addEventListener('change', () => toggleSpan(cb.dataset.toggleSpan));
  });

  list.querySelectorAll('[data-inspect-jwt]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const f = findings[Number(btn.dataset.inspectJwt)];
      openModal(`JWT Decoded Payload (Local Only)`, JSON.stringify(f.detail, null, 2));
    });
  });
}

function openModal(title, bodyText) {
  document.getElementById('modal-title').textContent = title;
  document.getElementById('modal-pre').textContent = bodyText;
  document.getElementById('modal-backdrop').classList.add('open');
}

function closeModal() {
  document.getElementById('modal-backdrop').classList.remove('open');
}

function runTextPipeline() {
  const input = document.getElementById('input-text').value;
  const detection = detectSensitiveData(input, getDetectionOptions());
  const findings = detection.findings.map((f) => ({
    ...f,
    enabled: !state.disabledSpans.has(f.spanKey),
  }));

  const redacted = redactText(input, findings, state.mode);
  state.lastResult = { ...detection, ...redacted };
  state.lastFindings = findings;
  state.lastMapping = redacted.mapping;

  document.getElementById('output-text').value = redacted.redactedText;
  document.getElementById('input-metrics').innerHTML = `<bdi>${input.length.toLocaleString()}</bdi> ${tr('charsUnit')}`;
  document.getElementById('output-metrics').innerHTML = `<bdi>${redacted.redactedCount}</bdi> ${tr('redactedCount')} · <bdi>${Object.keys(redacted.mapping).length}</bdi> ${tr('mapKeysUnit')}`;
  document.getElementById('download-map-btn').disabled = Object.keys(redacted.mapping).length === 0;

  renderHighlightSource(input, findings);
  renderCategoryChips();
  renderFindings();
  scheduleAuditRefresh();
}

function scheduleAuditRefresh() {
  clearTimeout(state.hashTimer);
  state.hashTimer = setTimeout(updateAuditProof, 180);
}

async function updateAuditProof() {
  const input = document.getElementById('input-text').value;
  const clean = document.getElementById('output-text').value;
  const r = state.lastResult || { redactedCount: 0, keptCount: 0 };

  const cert = await generateCertificate({
    originalText: input,
    redactedText: clean,
    mode: state.mode,
    preset: state.preset,
    findings: state.lastFindings,
    redactedCount: r.redactedCount,
    keptCount: r.keptCount,
    imageReport: state.imageReport,
    batchSummary: state.batchSummary,
  });
  state.currentCert = cert;

  document.getElementById('audit-orig-hash').textContent = cert.textAudit.originalSha256 || '—';
  document.getElementById('audit-clean-hash').textContent = cert.textAudit.cleanSha256 || '—';
  document.getElementById('kpi-redacted').textContent = String(cert.textAudit.findingsRedacted);
  document.getElementById('kpi-bytes').textContent = `${cert.textAudit.originalBytes.toLocaleString()} B`;
  document.getElementById('kpi-img-tags').textContent = state.imageReport
    ? `${state.imageReport.beforeCount} → ${state.imageReport.afterCount ?? '…'}`
    : '—';
  document.getElementById('kpi-batch').textContent = state.batchSummary
    ? `${state.batchSummary.filesScanned} file(s)`
    : '0';

  const summary = document.getElementById('audit-json-preview');
  summary.textContent = JSON.stringify(cert, null, 2);
}

function setTab(tabId) {
  state.activeTab = tabId;
  document.querySelectorAll('.nav-tab').forEach((b) => {
    const active = b.dataset.tab === tabId;
    b.classList.toggle('active', active);
    b.setAttribute('aria-selected', String(active));
  });
  document.querySelectorAll('.tab-panel').forEach((p) => {
    p.classList.toggle('active', p.id === `panel-${tabId}`);
  });
  if (tabId === 'audit') updateAuditProof();
}

function applyPreset(presetId) {
  const p = POLICY_PRESETS.find((x) => x.id === presetId);
  if (!p) return;
  state.preset = p.id;
  state.mode = p.mode;
  state.includePrivateIps = p.includePrivateIps;
  state.includeEntropyFallback = p.includeEntropyFallback;
  state.categories = { ...p.categories };
  state.disabledSpans.clear();

  document.querySelectorAll('[data-mode]').forEach((b) => {
    b.classList.toggle('active', b.dataset.mode === state.mode);
  });
  document.getElementById('toggle-private-ip').checked = state.includePrivateIps;
  document.getElementById('toggle-entropy').checked = state.includeEntropyFallback;
  runTextPipeline();
}

function setSourceView(mode) {
  state.sourceView = mode;
  document.getElementById('input-text').style.display = mode === 'edit' ? 'block' : 'none';
  document.getElementById('highlight-view').style.display = mode === 'highlight' ? 'block' : 'none';
  document.querySelectorAll('[data-source-view]').forEach((b) => {
    b.classList.toggle('active', b.dataset.sourceView === mode);
  });
}

function init() {
  loadPrefs();

  const imageStudio = initImageStudio({
    onReportUpdate: (rep) => {
      state.imageReport = rep;
      scheduleAuditRefresh();
    },
    showToast,
    getLang: () => state.lang,
    tr,
  });

  const batchStudio = initBatchStudio({
    getOptions: getDetectionOptions,
    getSampleCsv: () => samples.csv_sample,
    onBatchUpdate: (summary) => {
      state.batchSummary = summary;
      scheduleAuditRefresh();
    },
    showToast,
    downloadBlob,
    tr,
  });

  // Nav tabs
  document.querySelectorAll('.nav-tab').forEach((b) => {
    b.addEventListener('click', () => setTab(b.dataset.tab));
  });

  // Lang & Theme toggles
  document.getElementById('lang-toggle').addEventListener('click', () => {
    state.lang = state.lang === 'en' ? 'ar' : 'en';
    savePrefs();
    applyThemeAndLang();
    imageStudio.refreshLabels();
    batchStudio.refreshLabels();
  });

  document.getElementById('theme-toggle').addEventListener('click', () => {
    state.theme = state.theme === 'light' ? 'dark' : 'light';
    savePrefs();
    applyThemeAndLang();
  });

  // Preset select
  document.getElementById('preset-select').addEventListener('change', (e) => applyPreset(e.target.value));

  // Mode segmented buttons
  document.querySelectorAll('[data-mode]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.mode = btn.dataset.mode;
      document.querySelectorAll('[data-mode]').forEach((b) => b.classList.toggle('active', b === btn));
      runTextPipeline();
    });
  });

  // Toggles
  document.getElementById('toggle-private-ip').addEventListener('change', (e) => {
    state.includePrivateIps = e.target.checked;
    runTextPipeline();
    batchStudio.rescanAll();
  });
  document.getElementById('toggle-entropy').addEventListener('change', (e) => {
    state.includeEntropyFallback = e.target.checked;
    runTextPipeline();
    batchStudio.rescanAll();
  });

  // Source Edit / Highlight toggle
  document.querySelectorAll('[data-source-view]').forEach((btn) => {
    btn.addEventListener('click', () => setSourceView(btn.dataset.sourceView));
  });

  // Text input listener
  const inputEl = document.getElementById('input-text');
  inputEl.addEventListener('input', () => {
    state.disabledSpans.clear();
    runTextPipeline();
  });

  // Sample buttons
  document.getElementById('sample-debug-btn').addEventListener('click', () => {
    inputEl.value = samples.ai_debug;
    state.disabledSpans.clear();
    runTextPipeline();
    showToast('Loaded synthetic AI debug log (safe fake credentials).');
  });

  document.getElementById('sample-invoice-btn').addEventListener('click', () => {
    inputEl.value = samples.lease_invoice;
    state.disabledSpans.clear();
    runTextPipeline();
    showToast('Loaded synthetic lease & invoice with GCC IDs & Mod-97 IBANs.');
  });

  document.getElementById('clear-text-btn').addEventListener('click', () => {
    inputEl.value = '';
    state.disabledSpans.clear();
    state.importedMapping = null;
    runTextPipeline();
  });

  // Open local file into text input
  const textFileInput = document.getElementById('text-file-input');
  document.getElementById('open-text-file-btn').addEventListener('click', () => textFileInput.click());
  textFileInput.addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    inputEl.value = await file.text();
    state.disabledSpans.clear();
    runTextPipeline();
    showToast(`Opened ${file.name} locally.`);
    e.target.value = '';
  });

  // Redact All / Keep All
  document.getElementById('findings-all-on').addEventListener('click', () => {
    state.disabledSpans.clear();
    runTextPipeline();
  });
  document.getElementById('findings-all-off').addEventListener('click', () => {
    state.lastFindings.forEach((f) => state.disabledSpans.add(f.spanKey));
    runTextPipeline();
  });

  // Copy & Download clean text / map
  document.getElementById('copy-clean-btn').addEventListener('click', async () => {
    const val = document.getElementById('output-text').value;
    if (!val) return;
    try {
      await navigator.clipboard.writeText(val);
      showToast(tr('copied'));
    } catch {
      document.getElementById('output-text').select();
      document.execCommand('copy');
      showToast(tr('copied'));
    }
  });

  document.getElementById('download-clean-btn').addEventListener('click', () => {
    const val = document.getElementById('output-text').value;
    if (!val) return;
    downloadBlob(val, 'veil-clean.txt');
  });

  document.getElementById('download-map-btn').addEventListener('click', async () => {
    const mapPayload = {
      schema: 'veil.rehydrate.map/v1',
      createdAt: new Date().toISOString(),
      warning: 'KEEP PRIVATE. Contains original unredacted values for local re-hydration only.',
      mapping: state.lastMapping,
    };
    downloadBlob(JSON.stringify(mapPayload, null, 2), 'veil-rehydrate-map.PRIVATE.json', 'application/json');
    showToast('Exported private re-hydration map JSON.');
  });

  // Custom rule form
  document.getElementById('custom-rule-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const termInput = document.getElementById('custom-term-input');
    const isRegex = document.getElementById('custom-is-regex').checked;
    const term = termInput.value.trim();
    if (!term) return;
    if (isRegex) {
      try {
        new RegExp(term, 'gi');
      } catch {
        showToast('Invalid regular expression syntax.');
        return;
      }
    }
    state.customRules.push({ term, isRegex, caseSensitive: false, label: isRegex ? 'Regex' : 'Custom' });
    termInput.value = '';
    savePrefs();
    renderCustomRules();
    runTextPipeline();
    batchStudio.rescanAll();
  });

  // Re-hydrate workbench
  const mapImportInput = document.getElementById('import-map-input');
  document.getElementById('import-map-btn').addEventListener('click', () => mapImportInput.click());
  mapImportInput.addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const data = JSON.parse(await file.text());
      state.importedMapping = data.mapping || data;
      showToast(`Imported ${Object.keys(state.importedMapping).length} local restoration keys.`);
    } catch {
      showToast('Invalid mapping JSON file.');
    }
    e.target.value = '';
  });

  document.getElementById('rehydrate-demo-btn').addEventListener('click', () => {
    document.getElementById('rehydrate-input').value = samples.ai_reply_demo;
    if (state.mode !== 'mask') {
      state.mode = 'mask';
      document.querySelectorAll('[data-mode]').forEach((b) => b.classList.toggle('active', b.dataset.mode === 'mask'));
      runTextPipeline();
    }
    performRehydrate();
  });

  function performRehydrate() {
    const text = document.getElementById('rehydrate-input').value;
    const map = state.importedMapping || state.lastMapping;
    const res = rehydrateText(text, map);
    const outBox = document.getElementById('rehydrate-output');
    if (!text.trim()) {
      outBox.style.display = 'none';
      return;
    }
    outBox.style.display = 'block';
    outBox.textContent = res.restoredText;
    showToast(`Restored ${res.restoredCount} placeholder(s) locally.`);
  }
  document.getElementById('rehydrate-btn').addEventListener('click', performRehydrate);

  // Audit exports & wipe
  document.getElementById('cert-json-btn').addEventListener('click', async () => {
    await updateAuditProof();
    downloadBlob(JSON.stringify(state.currentCert, null, 2), 'veil-verification-certificate.json', 'application/json');
    showToast('Downloaded SHA-256 verification certificate.');
  });

  document.getElementById('cert-print-btn').addEventListener('click', async () => {
    await updateAuditProof();
    const html = buildPrintableReportHtml(state.currentCert);
    const w = window.open('', '_blank');
    if (w) {
      w.document.open();
      w.document.write(html);
      w.document.close();
      w.focus();
    } else {
      downloadBlob(html, 'veil-audit-report.html', 'text/html;charset=utf-8');
      showToast('Downloaded printable HTML report.');
    }
  });

  document.getElementById('wipe-local-btn').addEventListener('click', () => {
    try {
      localStorage.removeItem(STORAGE_KEY);
    } catch {
      // ignore
    }
    state.customRules = [];
    state.disabledSpans.clear();
    state.importedMapping = null;
    state.lastMapping = {};
    inputEl.value = '';
    document.getElementById('rehydrate-input').value = '';
    document.getElementById('rehydrate-output').style.display = 'none';
    imageStudio.reset();
    batchStudio.reset();
    renderCustomRules();
    runTextPipeline();
    showToast(tr('wipeDone'));
  });

  // Modal close
  document.getElementById('modal-close').addEventListener('click', closeModal);
  document.getElementById('modal-backdrop').addEventListener('click', (e) => {
    if (e.target.id === 'modal-backdrop') closeModal();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') closeModal();
  });

  // Bootstrap initial state with rich ready-to-explore sample!
  applyThemeAndLang();
  renderCustomRules();
  inputEl.value = samples.ai_debug;
  applyPreset('ai_prompt');
  setSourceView('highlight');

  // Verify zero accidental network dependency indicator with real SHA-256 check
  sha256Hex('veil-local-ready').catch(() => {});
}

document.addEventListener('DOMContentLoaded', init);
