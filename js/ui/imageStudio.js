/**
 * Veil — Interactive HTML5 Canvas Image Redactor & Real Binary EXIF/Metadata Stripper.
 */

import { inspectImageMetadata, injectDemoExifIntoJpeg } from '../engine/exif.js';
import { sha256Hex } from '../engine/validators.js';

export function initImageStudio({ onReportUpdate, showToast, getLang, tr }) {
  const canvas = document.getElementById('redaction-canvas');
  const ctx = canvas.getContext('2d');
  const stage = document.getElementById('canvas-stage');
  const dropPrompt = document.getElementById('img-drop-prompt');
  const fileInput = document.getElementById('img-file-input');
  const metaList = document.getElementById('meta-list');
  const metaStatus = document.getElementById('meta-status');
  const boxCountEl = document.getElementById('img-box-count');
  const qualityInput = document.getElementById('img-quality');
  const formatSelect = document.getElementById('img-export-format');
  const exportBtn = document.getElementById('img-export-btn');
  const undoBtn = document.getElementById('img-undo-btn');
  const redoBtn = document.getElementById('img-redo-btn');
  const clearBtn = document.getElementById('img-clear-boxes');
  const compareBtn = document.getElementById('img-compare-btn');

  let baseImage = null;
  let originalBytes = null;
  let sourceName = 'image';
  let beforeMeta = { format: 'UNKNOWN', tags: [], gps: null };
  let afterMeta = null;
  let tool = 'pixelate';
  let boxes = [];
  let redoStack = [];
  let isDrawing = false;
  let dragStart = null;
  let draftBox = null;
  let showOriginal = false;

  function pushReport(cleanSha256 = null) {
    onReportUpdate({
      format: beforeMeta.format,
      beforeCount: beforeMeta.tags.length,
      afterCount: afterMeta ? afterMeta.tags.length : null,
      hadGps: Boolean(beforeMeta.gps),
      boxCount: boxes.length,
      cleanSha256,
    });
  }

  function setTool(next) {
    tool = next;
    document.querySelectorAll('[data-img-tool]').forEach((b) => {
      b.classList.toggle('active', b.dataset.imgTool === next);
    });
  }

  function renderMetadataPanel() {
    if (!baseImage) {
      metaStatus.innerHTML = '';
      metaList.innerHTML = `<div class="empty-state">${tr('metaNone')}</div>`;
      return;
    }

    const parts = [];
    if (afterMeta && afterMeta.tags.length === 0) {
      parts.push(`<div class="verified-banner" style="margin-bottom:8px;">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M20 6L9 17l-5-5"/></svg>
        <span>${tr('metaCleanBanner')}</span>
      </div>`);
    }
    if (beforeMeta.gps) {
      parts.push(`<div class="alert-gps" style="margin-bottom:8px;">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="flex-shrink:0;margin-top:2px;"><path d="M12 21s-6-5.3-6-10a6 6 0 1 1 12 0c0 4.7-6 10-6 10z"/><circle cx="12" cy="11" r="2.2"/></svg>
        <div><strong>GPS Location Embedded:</strong> <span class="mono-metric">${beforeMeta.gps.lat.toFixed(5)}, ${beforeMeta.gps.lon.toFixed(5)}</span> — stripped on export.</div>
      </div>`);
    }
    metaStatus.innerHTML = parts.join('');

    if (!beforeMeta.tags.length) {
      metaList.innerHTML = `<div class="empty-state">${tr('metaNone')}</div>`;
      return;
    }

    const rows = beforeMeta.tags
      .map(
        (tag) => `<tr>
          <td class="meta-key">${escapeHtml(tag.name)}<div style="font-size:10px;font-weight:500;color:var(--ink-muted);">${escapeHtml(tag.group)}</div></td>
          <td class="meta-val">${escapeHtml(tag.value)}</td>
          <td><span class="sev-tag sev-${tag.risk}">${escapeHtml(tag.risk)}</span></td>
        </tr>`
      )
      .join('');
    metaList.innerHTML = `<table class="meta-table"><tbody>${rows}</tbody></table>`;
  }

  function applyBoxEffect(targetCtx, srcCanvas, box) {
    const x = Math.max(0, Math.round(box.x));
    const y = Math.max(0, Math.round(box.y));
    const w = Math.min(targetCtx.canvas.width - x, Math.round(box.w));
    const h = Math.min(targetCtx.canvas.height - y, Math.round(box.h));
    if (w < 2 || h < 2) return;

    if (box.mode === 'blackout') {
      targetCtx.fillStyle = '#111110';
      targetCtx.fillRect(x, y, w, h);
    } else if (box.mode === 'whiteout') {
      targetCtx.fillStyle = '#ffffff';
      targetCtx.fillRect(x, y, w, h);
    } else if (box.mode === 'pixelate') {
      const blockSize = Math.max(8, Math.round(Math.min(Math.max(w, h) / 10, 22)));
      const imgData = srcCanvas.getContext('2d').getImageData(x, y, w, h);
      const d = imgData.data;
      for (let by = 0; by < h; by += blockSize) {
        for (let bx = 0; bx < w; bx += blockSize) {
          let r = 0, g = 0, b = 0, count = 0;
          const maxY = Math.min(h, by + blockSize);
          const maxX = Math.min(w, bx + blockSize);
          for (let py = by; py < maxY; py++) {
            for (let px = bx; px < maxX; px++) {
              const i = (py * w + px) * 4;
              r += d[i];
              g += d[i + 1];
              b += d[i + 2];
              count++;
            }
          }
          if (!count) continue;
          targetCtx.fillStyle = `rgb(${Math.round(r / count)},${Math.round(g / count)},${Math.round(b / count)})`;
          targetCtx.fillRect(x + bx, y + by, maxX - bx, maxY - by);
        }
      }
    } else if (box.mode === 'blur') {
      targetCtx.save();
      targetCtx.beginPath();
      targetCtx.rect(x, y, w, h);
      targetCtx.clip();
      targetCtx.filter = 'blur(14px)';
      targetCtx.drawImage(srcCanvas, 0, 0);
      // second pass prevents unblurred edge bleeding
      targetCtx.drawImage(targetCtx.canvas, x, y, w, h, x, y, w, h);
      targetCtx.restore();
    }
  }

  function renderCanvas(includeGuides = true) {
    if (!baseImage) return;
    const w = baseImage.naturalWidth || baseImage.width;
    const h = baseImage.naturalHeight || baseImage.height;
    canvas.width = w;
    canvas.height = h;

    const srcOff = document.createElement('canvas');
    srcOff.width = w;
    srcOff.height = h;
    srcOff.getContext('2d').drawImage(baseImage, 0, 0, w, h);

    ctx.clearRect(0, 0, w, h);
    ctx.drawImage(srcOff, 0, 0);

    if (!showOriginal) {
      for (const box of boxes) {
        applyBoxEffect(ctx, srcOff, box);
      }
    }

    if (includeGuides && draftBox && !showOriginal) {
      ctx.save();
      ctx.strokeStyle = '#0f5c52';
      ctx.lineWidth = Math.max(2, w / 400);
      ctx.setLineDash([6, 4]);
      ctx.fillStyle = 'rgba(15, 92, 82, 0.16)';
      ctx.fillRect(draftBox.x, draftBox.y, draftBox.w, draftBox.h);
      ctx.strokeRect(draftBox.x, draftBox.y, draftBox.w, draftBox.h);
      ctx.restore();
    }

    boxCountEl.textContent = String(boxes.length);
    undoBtn.disabled = boxes.length === 0;
    redoBtn.disabled = redoStack.length === 0;
    clearBtn.disabled = boxes.length === 0;
    exportBtn.disabled = false;
    compareBtn.disabled = boxes.length === 0;
  }

  function canvasPoint(ev) {
    const rect = canvas.getBoundingClientRect();
    const scaleX = canvas.width / rect.width;
    const scaleY = canvas.height / rect.height;
    return {
      x: Math.max(0, Math.min(canvas.width, (ev.clientX - rect.left) * scaleX)),
      y: Math.max(0, Math.min(canvas.height, (ev.clientY - rect.top) * scaleY)),
    };
  }

  canvas.addEventListener('pointerdown', (ev) => {
    if (!baseImage || showOriginal) return;
    ev.preventDefault();
    canvas.setPointerCapture(ev.pointerId);
    isDrawing = true;
    dragStart = canvasPoint(ev);
    draftBox = { x: dragStart.x, y: dragStart.y, w: 0, h: 0, mode: tool };
  });

  canvas.addEventListener('pointermove', (ev) => {
    if (!isDrawing || !dragStart) return;
    const pt = canvasPoint(ev);
    draftBox = {
      x: Math.min(dragStart.x, pt.x),
      y: Math.min(dragStart.y, pt.y),
      w: Math.abs(pt.x - dragStart.x),
      h: Math.abs(pt.y - dragStart.y),
      mode: tool,
    };
    renderCanvas(true);
  });

  function finishDraw() {
    if (!isDrawing) return;
    isDrawing = false;
    if (draftBox && draftBox.w >= 6 && draftBox.h >= 6) {
      boxes.push({ ...draftBox });
      redoStack = [];
      afterMeta = null;
      pushReport();
    }
    draftBox = null;
    dragStart = null;
    renderCanvas(false);
  }

  canvas.addEventListener('pointerup', finishDraw);
  canvas.addEventListener('pointercancel', finishDraw);

  async function loadBytesAndImage(uint8, filename) {
    originalBytes = uint8;
    sourceName = filename.replace(/\.[^.]+$/, '') || 'image';
    beforeMeta = inspectImageMetadata(uint8);
    afterMeta = null;
    boxes = [];
    redoStack = [];

    const mime =
      beforeMeta.format === 'PNG' ? 'image/png' :
      beforeMeta.format === 'WEBP' ? 'image/webp' : 'image/jpeg';
    const blob = new Blob([uint8], { type: mime });
    const url = URL.createObjectURL(blob);

    await new Promise((resolve, reject) => {
      const img = new Image();
      img.onload = () => {
        baseImage = img;
        URL.revokeObjectURL(url);
        resolve();
      };
      img.onerror = (e) => {
        URL.revokeObjectURL(url);
        reject(e);
      };
      img.src = url;
    });

    dropPrompt.style.display = 'none';
    canvas.style.display = 'block';
    renderCanvas(false);
    renderMetadataPanel();
    pushReport();
  }

  async function handleFile(file) {
    if (!file || !file.type.startsWith('image/')) {
      showToast('Please choose a PNG, JPEG, or WebP image.');
      return;
    }
    const buf = await file.arrayBuffer();
    await loadBytesAndImage(new Uint8Array(buf), file.name);
    showToast(`Loaded ${file.name} · ${beforeMeta.tags.length} metadata tags found`);
  }

  async function loadDemoReceipt() {
    // Draw a crisp synthetic receipt + ID badge directly in memory
    const off = document.createElement('canvas');
    off.width = 960;
    off.height = 600;
    const c = off.getContext('2d');

    c.fillStyle = '#ece9e1';
    c.fillRect(0, 0, 960, 600);

    // Card background
    c.fillStyle = '#ffffff';
    c.strokeStyle = '#d3cfc4';
    c.lineWidth = 2;
    roundRect(c, 70, 56, 820, 488, 18);
    c.fill();
    c.stroke();

    // Header band
    c.fillStyle = '#0f5c52';
    roundRect(c, 70, 56, 820, 76, 18, true);
    c.fill();
    c.fillStyle = '#ffffff';
    c.font = 'bold 23px system-ui, sans-serif';
    c.textAlign = 'left';
    c.fillText('DEMO RECEIPT & VISITOR PASS', 102, 102);
    c.font = '13px ui-monospace, monospace';
    c.fillStyle = '#cce7e2';
    c.textAlign = 'right';
    c.fillText('SYNTHETIC TEST IMAGE · SAFE TO REDACT', 856, 100);
    c.textAlign = 'left';

    // Left details
    c.fillStyle = '#6f6c64';
    c.font = 'bold 13px system-ui, sans-serif';
    c.fillText('CARDHOLDER NAME', 108, 182);
    c.fillText('NATIONAL ID / QID (SYNTHETIC)', 108, 266);
    c.fillText('CONTACT EMAIL & PHONE', 108, 350);
    c.fillText('CARD & AUTHORIZATION', 108, 434);

    c.fillStyle = '#1a1917';
    c.font = 'bold 28px system-ui, sans-serif';
    c.fillText('Layla Haddad', 108, 218);

    c.font = 'bold 25px ui-monospace, monospace';
    c.fillText('29163400821', 108, 302);

    c.font = '21px ui-monospace, monospace';
    c.fillText('layla.h@example.org  ·  +974 5512 8840', 108, 386);

    c.fillText('4242 4242 4242 4242   AUTH 084912', 108, 470);

    // Right mock portrait silhouette + barcode
    c.fillStyle = '#f2f0ea';
    c.strokeStyle = '#d8d4c8';
    roundRect(c, 678, 168, 174, 210, 12);
    c.fill();
    c.stroke();

    c.fillStyle = '#9aa19d';
    c.beginPath();
    c.arc(765, 240, 38, 0, Math.PI * 2);
    c.fill();
    c.beginPath();
    c.arc(765, 344, 62, Math.PI, 0);
    c.fill();

    // Fake barcode block
    c.fillStyle = '#1a1917';
    let bx = 678;
    const bars = [4, 2, 6, 3, 2, 5, 3, 4, 2, 2, 6, 3, 4, 2, 5, 2, 3, 4, 2, 6, 3, 2];
    for (let i = 0; i < bars.length; i++) {
      if (i % 2 === 0) c.fillRect(bx, 412, bars[i] * 2.3, 62);
      bx += bars[i] * 2.6;
    }

    c.fillStyle = '#706d64';
    c.font = '13px system-ui, sans-serif';
    c.fillText('Draw Pixelate / Blur / Blackout boxes over the name, ID, photo, or card — then Export Clean Image.', 108, 518);

    const blob = await new Promise((resolve) => off.toBlob(resolve, 'image/jpeg', 0.92));
    const rawJpeg = new Uint8Array(await blob.arrayBuffer());
    const withExif = injectDemoExifIntoJpeg(rawJpeg);
    await loadBytesAndImage(withExif, 'demo-receipt-with-gps.jpg');
    showToast(getLang() === 'ar' ? 'تم تحميل الإيصال مع بيانات GPS وهمية للفحص' : 'Loaded demo JPEG with real embedded GPS & EXIF tags');
  }

  function roundRect(c, x, y, w, h, r, topOnly = false) {
    c.beginPath();
    c.moveTo(x + r, y);
    c.lineTo(x + w - r, y);
    c.quadraticCurveTo(x + w, y, x + w, y + r);
    if (topOnly) {
      c.lineTo(x + w, y + h);
      c.lineTo(x, y + h);
    } else {
      c.lineTo(x + w, y + h - r);
      c.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
      c.lineTo(x + r, y + h);
      c.quadraticCurveTo(x, y + h, x, y + h - r);
    }
    c.lineTo(x, y + r);
    c.quadraticCurveTo(x, y, x + r, y);
    c.closePath();
  }

  async function exportClean() {
    if (!baseImage) return;
    const prevShow = showOriginal;
    showOriginal = false;
    renderCanvas(false);

    const mime = formatSelect.value || 'image/png';
    const quality = Number(qualityInput.value || 92) / 100;
    const ext = mime === 'image/jpeg' ? 'jpg' : mime === 'image/webp' ? 'webp' : 'png';

    const blob = await new Promise((resolve) => canvas.toBlob(resolve, mime, quality));
    showOriginal = prevShow;
    if (!blob) return;

    const cleanBytes = new Uint8Array(await blob.arrayBuffer());
    // Re-parse exported binary bytes to prove 0 metadata tags remain!
    afterMeta = inspectImageMetadata(cleanBytes);
    const hash = await sha256Hex(cleanBytes);
    renderMetadataPanel();
    pushReport(hash);

    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${sourceName}.clean.${ext}`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast(`Exported clean ${ext.toUpperCase()} · ${afterMeta.tags.length} metadata tags verified`);
  }

  // Wire controls
  document.querySelectorAll('[data-img-tool]').forEach((btn) => {
    btn.addEventListener('click', () => setTool(btn.dataset.imgTool));
  });
  document.getElementById('img-load-demo').addEventListener('click', loadDemoReceipt);
  document.getElementById('img-upload-btn').addEventListener('click', () => fileInput.click());
  document.getElementById('img-upload-inline').addEventListener('click', () => fileInput.click());
  fileInput.addEventListener('change', (e) => {
    if (e.target.files?.[0]) handleFile(e.target.files[0]);
    e.target.value = '';
  });

  undoBtn.addEventListener('click', () => {
    if (!boxes.length) return;
    redoStack.push(boxes.pop());
    renderCanvas(false);
    pushReport();
  });

  redoBtn.addEventListener('click', () => {
    if (!redoStack.length) return;
    boxes.push(redoStack.pop());
    renderCanvas(false);
    pushReport();
  });

  clearBtn.addEventListener('click', () => {
    if (!boxes.length) return;
    redoStack = [];
    boxes = [];
    renderCanvas(false);
    pushReport();
  });

  const setCompare = (val) => {
    if (!baseImage) return;
    showOriginal = val;
    renderCanvas(false);
  };
  compareBtn.addEventListener('pointerdown', () => setCompare(true));
  compareBtn.addEventListener('pointerup', () => setCompare(false));
  compareBtn.addEventListener('pointerleave', () => setCompare(false));

  exportBtn.addEventListener('click', exportClean);

  ['dragenter', 'dragover'].forEach((evt) => {
    stage.addEventListener(evt, (e) => {
      e.preventDefault();
      stage.classList.add('dragover');
    });
  });
  ['dragleave', 'drop'].forEach((evt) => {
    stage.addEventListener(evt, (e) => {
      e.preventDefault();
      stage.classList.remove('dragover');
    });
  });
  stage.addEventListener('drop', (e) => {
    const file = e.dataTransfer?.files?.[0];
    if (file) handleFile(file);
  });

  canvas.style.display = 'none';
  renderMetadataPanel();

  return {
    refreshLabels: renderMetadataPanel,
    reset: () => {
      baseImage = null;
      originalBytes = null;
      boxes = [];
      redoStack = [];
      beforeMeta = { format: 'UNKNOWN', tags: [], gps: null };
      afterMeta = null;
      canvas.style.display = 'none';
      dropPrompt.style.display = 'block';
      exportBtn.disabled = true;
      compareBtn.disabled = true;
      undoBtn.disabled = true;
      redoBtn.disabled = true;
      clearBtn.disabled = true;
      boxCountEl.textContent = '0';
      renderMetadataPanel();
      pushReport();
    },
  };
}

function escapeHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}
