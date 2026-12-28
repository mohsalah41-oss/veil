/**
 * Veil — Batch File Leak Auditor & RFC-4180 CSV Structured Column Scrubber.
 */

import { detectSensitiveData, maskSnippetPreview } from '../engine/detector.js';
import {
  redactText,
  parseCSV,
  serializeCSV,
  autoClassifyColumns,
  scrubTabularData,
} from '../engine/redactor.js';
import { formatAuditMarkdown } from '../engine/certificate.js';

export function initBatchStudio({ getOptions, getSampleCsv, onBatchUpdate, showToast, downloadBlob, tr }) {
  const dropzone = document.getElementById('batch-dropzone');
  const fileInput = document.getElementById('batch-file-input');
  const resultsWrap = document.getElementById('batch-results');
  const csvPanel = document.getElementById('csv-panel');
  const csvColsWrap = document.getElementById('csv-col-controls');
  const csvPreviewWrap = document.getElementById('csv-preview');
  const exportMdBtn = document.getElementById('batch-export-md');
  const csvDownloadBtn = document.getElementById('csv-download-btn');

  let scannedFiles = [];
  let activeCsv = null; // { name, headers, rows, plan }

  function renderBatchTable() {
    if (!scannedFiles.length) {
      resultsWrap.innerHTML = `<div class="empty-state">${tr('batchScanEmpty')}</div>`;
      exportMdBtn.disabled = true;
      return;
    }
    exportMdBtn.disabled = false;
    const rows = scannedFiles
      .map(
        (bf, idx) => `<tr>
          <td><strong>${escBatch(bf.name)}</strong><div style="font-size:11px;color:var(--ink-muted);">${(bf.size / 1024).toFixed(1)} KB</div></td>
          <td><span class="mono-metric" style="font-weight:700;color:${scoreColor(bf.riskScore)}">${bf.riskScore}/100</span></td>
          <td class="mono-metric">${bf.stats.total}</td>
          <td>
            ${bf.stats.bySeverity.critical ? `<span class="sev-tag sev-critical">${bf.stats.bySeverity.critical} crit</span> ` : ''}
            ${bf.stats.bySeverity.high ? `<span class="sev-tag sev-high">${bf.stats.bySeverity.high} high</span> ` : ''}
            ${bf.stats.bySeverity.medium ? `<span class="sev-tag sev-medium">${bf.stats.bySeverity.medium} med</span> ` : ''}
            ${bf.stats.bySeverity.low ? `<span class="sev-tag sev-low">${bf.stats.bySeverity.low} low</span>` : ''}
            ${!bf.stats.total ? `<span style="color:var(--ok);font-size:12px;">Clean</span>` : ''}
          </td>
          <td style="text-align:end;">
            <button class="btn btn-sm" data-batch-scrub="${idx}">Download Clean</button>
          </td>
        </tr>`
      )
      .join('');

    const detailItems = scannedFiles
      .filter((f) => f.findings.length > 0)
      .map(
        (f) => `<div style="margin-top:12px;padding-top:10px;border-top:1px solid var(--border);">
          <div style="font-size:12px;font-weight:600;margin-bottom:6px;">${escBatch(f.name)} — top findings (preview masked)</div>
          <div style="display:flex;flex-wrap:wrap;gap:6px;">
            ${f.findings
              .slice(0, 12)
              .map(
                (item) => `<span class="badge-mini" title="Line ${item.line}:${item.col}">L${item.line} ${escBatch(item.label)}: ${escBatch(maskSnippetPreview(item.value))}</span>`
              )
              .join('')}
            ${f.findings.length > 12 ? `<span class="badge-mini">+${f.findings.length - 12} more</span>` : ''}
          </div>
        </div>`
      )
      .join('');

    resultsWrap.innerHTML = `<div class="data-table-wrap">
      <table class="data-table">
        <thead>
          <tr><th>File</th><th>Risk</th><th>Findings</th><th>Breakdown</th><th style="text-align:end;">Action</th></tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>
    </div>${detailItems}`;

    resultsWrap.querySelectorAll('[data-batch-scrub]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const bf = scannedFiles[Number(btn.dataset.batchScrub)];
        const opts = getOptions();
        const res = redactText(bf.content, bf.findings, opts.mode);
        downloadBlob(res.redactedText, `${bf.name.replace(/(\.[^.]+)?$/, '.clean$1')}`, 'text/plain;charset=utf-8');
        showToast(`Downloaded scrubbed ${bf.name} (${res.redactedCount} redacted)`);
      });
    });
  }

  function renderCsvStudio() {
    if (!activeCsv) {
      csvPanel.style.display = 'none';
      return;
    }
    csvPanel.style.display = 'block';
    csvColsWrap.innerHTML = activeCsv.plan
      .map(
        (col, idx) => `<div class="csv-col-card">
          <div class="csv-col-name">
            <span>${escBatch(col.header)}</span>
            ${col.autoFlagged ? `<span class="sev-tag sev-high" style="font-size:9.5px;">PII</span>` : ''}
          </div>
          <div class="csv-col-reason">${escBatch(col.reason)}</div>
          <select class="select" data-csv-col="${idx}">
            <option value="keep" ${col.action === 'keep' ? 'selected' : ''}>Keep</option>
            <option value="partial" ${col.action === 'partial' ? 'selected' : ''}>Partial Mask</option>
            <option value="pseudonym" ${col.action === 'pseudonym' ? 'selected' : ''}>Pseudonym</option>
            <option value="hash" ${col.action === 'hash' ? 'selected' : ''}>SHA-like Hash</option>
            <option value="mask" ${col.action === 'mask' ? 'selected' : ''}>Tag Mask</option>
            <option value="drop" ${col.action === 'drop' ? 'selected' : ''}>Drop Column</option>
          </select>
        </div>`
      )
      .join('');

    csvColsWrap.querySelectorAll('[data-csv-col]').forEach((sel) => {
      sel.addEventListener('change', () => {
        const idx = Number(sel.dataset.csvCol);
        activeCsv.plan[idx].action = sel.value;
        renderCsvPreview();
      });
    });
    renderCsvPreview();
  }

  function renderCsvPreview() {
    if (!activeCsv) return;
    const scrubbed = scrubTabularData(activeCsv.headers, activeCsv.rows.slice(0, 8), activeCsv.plan);
    const thead = scrubbed.headers.map((h) => `<th>${escBatch(h)}</th>`).join('');
    const tbody = scrubbed.rows
      .map((r) => `<tr>${r.map((cell) => `<td class="mono-metric" style="font-size:11.5px;">${escBatch(cell)}</td>`).join('')}</tr>`)
      .join('');
    csvPreviewWrap.innerHTML = `<div class="data-table-wrap"><table class="data-table"><thead><tr>${thead}</tr></thead><tbody>${tbody}</tbody></table></div>`;
  }

  function scanContent(name, content, size) {
    const opts = getOptions();
    const res = detectSensitiveData(content, opts);
    const entry = {
      name,
      content,
      size,
      findings: res.findings,
      stats: res.stats,
      riskScore: res.riskScore,
    };
    const existingIdx = scannedFiles.findIndex((f) => f.name === name);
    if (existingIdx >= 0) scannedFiles[existingIdx] = entry;
    else scannedFiles.unshift(entry);

    if (name.toLowerCase().endsWith('.csv')) {
      const parsed = parseCSV(content);
      if (parsed.headers.length > 0) {
        activeCsv = {
          name,
          headers: parsed.headers,
          rows: parsed.rows,
          plan: autoClassifyColumns(parsed.headers, parsed.rows),
        };
        renderCsvStudio();
      }
    }
    notifySummary();
    renderBatchTable();
  }

  function notifySummary() {
    onBatchUpdate({
      filesScanned: scannedFiles.length,
      totalFindings: scannedFiles.reduce((acc, f) => acc + f.stats.total, 0),
    });
  }

  async function handleFiles(fileList) {
    const files = Array.from(fileList || []);
    for (const file of files) {
      if (file.size > 5 * 1024 * 1024) {
        showToast(`Skipped ${file.name} (> 5 MB browser limit).`);
        continue;
      }
      const text = await file.text();
      scanContent(file.name, text, file.size);
    }
    if (files.length) showToast(`Scanned ${files.length} file(s) locally.`);
  }

  document.getElementById('batch-upload-btn').addEventListener('click', () => fileInput.click());
  fileInput.addEventListener('change', (e) => {
    handleFiles(e.target.files);
    e.target.value = '';
  });

  document.getElementById('batch-load-demo').addEventListener('click', () => {
    const csv = getSampleCsv();
    scanContent('customers-export.csv', csv, new TextEncoder().encode(csv).length);
    showToast('Loaded synthetic CSV — adjust column scrubbing rules below.');
  });

  csvDownloadBtn.addEventListener('click', () => {
    if (!activeCsv) return;
    const scrubbed = scrubTabularData(activeCsv.headers, activeCsv.rows, activeCsv.plan);
    const out = serializeCSV(scrubbed.headers, scrubbed.rows);
    downloadBlob(out, `${activeCsv.name.replace(/\.csv$/i, '')}.clean.csv`, 'text/csv;charset=utf-8');
    showToast('Downloaded scrubbed CSV file.');
  });

  exportMdBtn.addEventListener('click', () => {
    const md = formatAuditMarkdown(scannedFiles, null);
    downloadBlob(md, 'veil-batch-audit.md', 'text/markdown;charset=utf-8');
    showToast('Exported Markdown audit report.');
  });

  ['dragenter', 'dragover'].forEach((evt) => {
    dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropzone.classList.add('dragover');
    });
  });
  ['dragleave', 'drop'].forEach((evt) => {
    dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropzone.classList.remove('dragover');
    });
  });
  dropzone.addEventListener('drop', (e) => {
    handleFiles(e.dataTransfer?.files);
  });

  renderBatchTable();

  return {
    rescanAll: () => {
      const copy = scannedFiles.slice();
      scannedFiles = [];
      for (const f of copy) {
        const opts = getOptions();
        const res = detectSensitiveData(f.content, opts);
        scannedFiles.push({ ...f, findings: res.findings, stats: res.stats, riskScore: res.riskScore });
      }
      notifySummary();
      renderBatchTable();
    },
    refreshLabels: () => {
      renderBatchTable();
      if (activeCsv) renderCsvStudio();
    },
    reset: () => {
      scannedFiles = [];
      activeCsv = null;
      renderBatchTable();
      renderCsvStudio();
      notifySummary();
    },
  };
}

function scoreColor(score) {
  if (score >= 70) return 'var(--crit)';
  if (score >= 40) return 'var(--high)';
  if (score > 0) return 'var(--med)';
  return 'var(--ok)';
}

function escBatch(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}
