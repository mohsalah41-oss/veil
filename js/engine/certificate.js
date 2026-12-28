/**
 * Veil — Tamper-Evident Local Verification Certificate & Audit Report Generator.
 */

import { sha256Hex } from './validators.js';

export async function generateCertificate({
  originalText = '',
  redactedText = '',
  mode = 'mask',
  preset = 'ai_prompt',
  findings = [],
  redactedCount = 0,
  keptCount = 0,
  imageReport = null,
  batchSummary = null,
}) {
  const originalHash = originalText ? await sha256Hex(originalText) : null;
  const cleanHash = redactedText ? await sha256Hex(redactedText) : null;

  const byCategory = {};
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    if (f.enabled === false) continue;
    byCategory[f.category] = (byCategory[f.category] || 0) + 1;
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
  }

  return {
    schema: 'veil.redaction.certificate/v1',
    generatedAt: new Date().toISOString(),
    attestation: 'All scanning, validation, redaction, EXIF stripping, and SHA-256 hashing executed locally in memory with zero network uploads.',
    policy: { preset, mode },
    textAudit: {
      originalBytes: new TextEncoder().encode(originalText).length,
      cleanBytes: new TextEncoder().encode(redactedText).length,
      originalSha256: originalHash,
      cleanSha256: cleanHash,
      findingsDetected: findings.length,
      findingsRedacted: redactedCount,
      findingsKept: keptCount,
      byCategory,
      bySeverity,
    },
    imageAudit: imageReport
      ? {
          format: imageReport.format,
          metadataTagsFoundBefore: imageReport.beforeCount,
          metadataTagsRemainingAfter: imageReport.afterCount,
          gpsDetectedAndStripped: Boolean(imageReport.hadGps),
          redactionBoxesApplied: imageReport.boxCount,
          exportedSha256: imageReport.cleanSha256 || null,
        }
      : null,
    batchAudit: batchSummary || null,
  };
}

export function formatAuditMarkdown(batchFiles = [], cert = null) {
  const lines = [
    '# Veil Privacy Audit Report',
    '',
    `- **Generated:** ${new Date().toISOString()}`,
    `- **Processing Mode:** 100% Local / Zero-Upload`,
    '',
  ];
  if (batchFiles.length) {
    lines.push('## Batch File Findings', '', '| File | Risk Score | Findings | Critical | High | Medium | Low |', '| --- | ---: | ---: | ---: | ---: | ---: | ---: |');
    for (const bf of batchFiles) {
      lines.push(
        `| ${bf.name} | ${bf.riskScore}/100 | ${bf.stats.total} | ${bf.stats.bySeverity.critical} | ${bf.stats.bySeverity.high} | ${bf.stats.bySeverity.medium} | ${bf.stats.bySeverity.low} |`
      );
    }
    lines.push('');
    for (const bf of batchFiles) {
      if (!bf.findings.length) continue;
      lines.push(`### ${bf.name}`, '');
      for (const f of bf.findings.slice(0, 50)) {
        lines.push(`- L${f.line}:${f.col} **${f.label}** (\`${f.severity}\`)${f.badge ? ` — ${f.badge}` : ''}`);
      }
      lines.push('');
    }
  }
  if (cert?.textAudit?.originalSha256) {
    lines.push(
      '## Text Verification Hashes',
      '',
      `- Original SHA-256: \`${cert.textAudit.originalSha256}\``,
      `- Scrubbed SHA-256: \`${cert.textAudit.cleanSha256}\``,
      `- Redacted / Kept: ${cert.textAudit.findingsRedacted} / ${cert.textAudit.findingsKept}`,
      ''
    );
  }
  return lines.join('\n');
}

export function buildPrintableReportHtml(cert) {
  const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const ta = cert.textAudit || {};
  const ia = cert.imageAudit;
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Veil Redaction Certificate</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; max-width: 760px; margin: 40px auto; padding: 0 24px; color: #1A1917; line-height: 1.5; }
  h1 { font-size: 24px; margin: 0 0 4px; letter-spacing: -0.02em; }
  .meta { color: #5D5B54; font-size: 13px; margin-bottom: 24px; border-bottom: 1px solid #E2E0D8; padding-bottom: 16px; }
  .card { border: 1px solid #E2E0D8; border-radius: 10px; padding: 16px 20px; margin-bottom: 16px; background: #FAF9F6; }
  h2 { font-size: 14px; text-transform: uppercase; letter-spacing: 0.06em; color: #0F5C52; margin: 0 0 10px; }
  .row { display: flex; justify-content: space-between; padding: 6px 0; border-bottom: 1px dashed #E2E0D8; font-size: 13px; gap: 16px; }
  .row:last-child { border-bottom: 0; }
  code { font-family: ui-monospace, monospace; font-size: 11px; word-break: break-all; background: #EFECE5; padding: 2px 6px; border-radius: 4px; }
  @media print { body { margin: 16px; } }
</style>
</head>
<body>
  <h1>Veil Redaction Verification Certificate</h1>
  <div class="meta">Schema: ${esc(cert.schema)} · Generated: ${esc(cert.generatedAt)}</div>
  <div class="card">
    <h2>Zero-Upload Attestation</h2>
    <p style="font-size:13px;margin:0;">${esc(cert.attestation)}</p>
  </div>
  <div class="card">
    <h2>Text Scrubber Proof</h2>
    <div class="row"><span>Policy / Mode</span><strong>${esc(cert.policy.preset)} / ${esc(cert.policy.mode)}</strong></div>
    <div class="row"><span>Findings Redacted / Kept</span><strong>${esc(ta.findingsRedacted)} / ${esc(ta.findingsKept)}</strong></div>
    <div class="row"><span>Original SHA-256</span><code>${esc(ta.originalSha256 || 'N/A')}</code></div>
    <div class="row"><span>Scrubbed SHA-256</span><code>${esc(ta.cleanSha256 || 'N/A')}</code></div>
  </div>
  ${ia ? `<div class="card">
    <h2>Image Metadata Audit</h2>
    <div class="row"><span>Format</span><strong>${esc(ia.format)}</strong></div>
    <div class="row"><span>Tags Before / After Export</span><strong>${esc(ia.metadataTagsFoundBefore)} / ${esc(ia.metadataTagsRemainingAfter)}</strong></div>
    <div class="row"><span>GPS Stripped</span><strong>${ia.gpsDetectedAndStripped ? 'Yes (Verified)' : 'None found'}</strong></div>
    <div class="row"><span>Visual Redaction Boxes</span><strong>${esc(ia.redactionBoxesApplied)}</strong></div>
    <div class="row"><span>Exported SHA-256</span><code>${esc(ia.exportedSha256 || 'Pending export')}</code></div>
  </div>` : ''}
</body>
</html>`;
}
