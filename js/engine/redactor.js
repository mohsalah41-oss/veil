/**
 * Veil — Redaction, Pseudonymization, Re-hydration, and Structured CSV/JSON Scrubbing Engine.
 */

import { computeSyncFingerprint } from './validators.js';

const PSEUDO_FIRST = [
  'Nadia', 'Tariq', 'Elena', 'Marcus', 'Layla', 'Devon', 'Hana', 'Victor', 'Sami', 'Claire',
  'Rami', 'Iris', 'Karim', 'Naomi', 'Omar', 'Sofia',
];
const PSEUDO_LAST = [
  'Mercer', 'Haddad', 'Sato', 'Keller', 'Mansour', 'Rowan', 'Farouk', 'Lind', 'Nasser', 'Cole',
  'Youssef', 'Grant', 'Darwish', 'Hayes', 'Qasim', 'Bennett',
];

function deterministicIndex(seed, mod) {
  let h = 2166136261;
  for (let i = 0; i < seed.length; i++) {
    h ^= seed.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0) % mod;
}

export function partialMaskValue(value, token) {
  if (token === 'EMAIL') {
    const at = value.indexOf('@');
    if (at > 0) {
      const local = value.slice(0, at);
      const domain = value.slice(at + 1);
      const dot = domain.lastIndexOf('.');
      const dName = dot > 0 ? domain.slice(0, dot) : domain;
      const tld = dot > 0 ? domain.slice(dot) : '';
      return `${local[0]}${'*'.repeat(Math.min(4, Math.max(2, local.length - 1)))}@${dName[0]}${'*'.repeat(Math.min(4, Math.max(2, dName.length - 1)))}${tld}`;
    }
  }
  if (token === 'CARD') {
    const digits = value.replace(/\D/g, '');
    const last4 = digits.slice(-4);
    return `•••• •••• •••• ${last4}`;
  }
  if (token === 'IBAN') {
    const clean = value.replace(/\s+/g, '');
    return `${clean.slice(0, 4)} •••• •••• ${clean.slice(-4)}`;
  }
  if (token === 'PHONE') {
    const digits = value.replace(/\D/g, '');
    const prefix = value.trim().startsWith('+') ? `+${digits.slice(0, 3)} ` : '';
    return `${prefix}•••• ${digits.slice(-4)}`;
  }
  if (token === 'PRIVATE_KEY') {
    return '-----BEGIN PRIVATE KEY----- [REDACTED] -----END PRIVATE KEY-----';
  }
  if (value.length <= 6) return '•'.repeat(value.length);
  if (value.length <= 12) return `${value.slice(0, 2)}${'•'.repeat(value.length - 4)}${value.slice(-2)}`;
  return `${value.slice(0, 4)}••••${value.slice(-4)}`;
}

function pseudonymizeValue(value, token, counter) {
  const idx = deterministicIndex(value, 16);
  const idx2 = deterministicIndex(value + 'salt', 16);
  switch (token) {
    case 'EMAIL':
      return `${PSEUDO_FIRST[idx].toLowerCase()}.${PSEUDO_LAST[idx2].toLowerCase()}${counter}@example.invalid`;
    case 'PHONE':
      return `+1-555-01${String(10 + ((counter * 7) % 89)).padStart(2, '0')}`;
    case 'CARD':
      return `4000-0000-0000-${String(1000 + ((idx * 17 + counter) % 8999))}`;
    case 'IBAN':
      return `XX00DEMO0000000000${String(1000 + counter).padStart(4, '0')}`;
    case 'IP':
      return `192.0.2.${1 + ((counter * 13 + idx) % 250)}`;
    case 'IPV6':
      return `2001:db8::${counter.toString(16)}`;
    case 'QID':
      return `290000${String(10000 + counter).padStart(5, '0')}`;
    case 'EID':
      return `784-1990-${String(1000000 + counter).padStart(7, '0')}-0`;
    case 'SSN':
      return `900-00-${String(1000 + counter).padStart(4, '0')}`;
    case 'DOB':
      return `1990-01-${String(1 + (counter % 28)).padStart(2, '0')}`;
    default:
      return `${token.toLowerCase()}_ref_${counter}`;
  }
}

/**
 * Redacts text using the provided findings array.
 * Returns redacted text, reversible placeholder map, and counts.
 */
export function redactText(text, findings, mode = 'mask') {
  const active = findings
    .filter((f) => f.enabled !== false)
    .slice()
    .sort((a, b) => a.start - b.start);

  if (!active.length) {
    return {
      redactedText: text,
      mapping: {},
      reverseEntries: [],
      redactedCount: 0,
      keptCount: findings.length,
    };
  }

  const valueToReplacement = new Map();
  const tokenCounters = new Map();
  const mapping = {};
  const reverseEntries = [];

  function getReplacement(f) {
    const key = `${f.token}::${f.value}`;
    if (valueToReplacement.has(key)) return valueToReplacement.get(key);

    const count = (tokenCounters.get(f.token) || 0) + 1;
    tokenCounters.set(f.token, count);

    let rep;
    if (mode === 'mask') {
      rep = `[${f.token}_${count}]`;
    } else if (mode === 'partial') {
      rep = partialMaskValue(f.value, f.token);
    } else if (mode === 'block') {
      if (f.value.includes('\n')) {
        rep = '[REDACTED BLOCK]';
      } else {
        rep = '█'.repeat(Math.min(24, Math.max(4, f.value.length)));
      }
    } else if (mode === 'pseudonym') {
      rep = pseudonymizeValue(f.value, f.token, count);
    } else if (mode === 'hash') {
      rep = `[H:${computeSyncFingerprint(f.value).slice(0, 10)}]`;
    } else {
      rep = `[${f.token}_${count}]`;
    }

    valueToReplacement.set(key, rep);
    // Only mask/pseudonym modes are safely 1-to-1 reversible
    if (mode === 'mask' || mode === 'pseudonym') {
      mapping[rep] = f.value;
      reverseEntries.push({ replacement: rep, original: f.value, token: f.token, label: f.label });
    }
    return rep;
  }

  let out = '';
  let cursor = 0;
  for (const f of active) {
    if (f.start < cursor) continue; // defensive overlap guard
    out += text.slice(cursor, f.start);
    out += getReplacement(f);
    cursor = f.end;
  }
  out += text.slice(cursor);

  return {
    redactedText: out,
    mapping,
    reverseEntries,
    redactedCount: active.length,
    keptCount: findings.length - active.length,
  };
}

/**
 * Re-hydrates text (e.g. an AI reply containing [EMAIL_1] or pseudonyms) back to original values locally.
 */
export function rehydrateText(input, mapping) {
  if (!input || !mapping || typeof mapping !== 'object') {
    return { restoredText: input || '', restoredCount: 0, tokensUsed: [] };
  }
  const keys = Object.keys(mapping).sort((a, b) => b.length - a.length);
  let out = input;
  let restoredCount = 0;
  const tokensUsed = [];
  for (const k of keys) {
    if (!k) continue;
    const orig = mapping[k];
    if (typeof orig !== 'string') continue;
    const parts = out.split(k);
    if (parts.length > 1) {
      const hits = parts.length - 1;
      restoredCount += hits;
      tokensUsed.push({ token: k, count: hits });
      out = parts.join(orig);
    }
  }
  return { restoredText: out, restoredCount, tokensUsed };
}

/**
 * RFC 4180 CSV parser (handles quoted cells, embedded commas, escaped quotes, CRLF/LF).
 */
export function parseCSV(csvText) {
  const rows = [];
  let row = [];
  let cell = '';
  let inQuotes = false;

  for (let i = 0; i < csvText.length; i++) {
    const ch = csvText[i];
    const next = csvText[i + 1];

    if (inQuotes) {
      if (ch === '"' && next === '"') {
        cell += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        cell += ch;
      }
    } else {
      if (ch === '"') {
        inQuotes = true;
      } else if (ch === ',') {
        row.push(cell);
        cell = '';
      } else if (ch === '\r' && next === '\n') {
        row.push(cell);
        rows.push(row);
        row = [];
        cell = '';
        i++;
      } else if (ch === '\n' || ch === '\r') {
        row.push(cell);
        rows.push(row);
        row = [];
        cell = '';
      } else {
        cell += ch;
      }
    }
  }
  if (cell.length > 0 || row.length > 0) {
    row.push(cell);
    rows.push(row);
  }
  if (!rows.length) return { headers: [], rows: [] };
  const headers = rows[0].map((h, i) => h.trim() || `Column_${i + 1}`);
  const dataRows = rows.slice(1).filter((r) => r.some((v) => v.trim() !== ''));
  return { headers, rows: dataRows };
}

export function serializeCSV(headers, rows) {
  const esc = (v) => {
    const s = String(v ?? '');
    if (s.includes(',') || s.includes('"') || s.includes('\n') || s.includes('\r')) {
      return `"${s.replace(/"/g, '""')}"`;
    }
    return s;
  };
  return [headers.map(esc).join(','), ...rows.map((r) => r.map(esc).join(','))].join('\n');
}

const COLUMN_HINTS = [
  { re: /(password|passwd|secret|token|api[_-]?key|private[_-]?key)/i, action: 'drop', reason: 'Secret credential column' },
  { re: /(ssn|social[_-]?sec|qid|qatar[_-]?id|emirates|eid|passport|national[_-]?id|nino|tax[_-]?id)/i, action: 'hash', reason: 'Government ID' },
  { re: /(card|cc[_-]?num|pan|iban|account[_-]?num|routing|swift|bic|cvv)/i, action: 'partial', reason: 'Financial identifier' },
  { re: /(email|e-mail|mail)/i, action: 'partial', reason: 'Email contact' },
  { re: /(phone|mobile|tel|whatsapp|cell)/i, action: 'partial', reason: 'Phone contact' },
  { re: /(full[_-]?name|first[_-]?name|last[_-]?name|^name$|customer|patient|employee)/i, action: 'pseudonym', reason: 'Personal name' },
  { re: /(address|street|zip|postal|dob|birth|ip[_-]?addr)/i, action: 'mask', reason: 'Personal attribute' },
];

export function autoClassifyColumns(headers, sampleRows = []) {
  return headers.map((header, colIdx) => {
    for (const hint of COLUMN_HINTS) {
      if (hint.re.test(header)) {
        return { index: colIdx, header, action: hint.action, reason: hint.reason, autoFlagged: true };
      }
    }
    // Peek sample cells for email/phone/card patterns
    const sample = sampleRows.slice(0, 10).map((r) => r[colIdx] || '').join(' ');
    if (/@/.test(sample) && /\.[a-z]{2,}/i.test(sample)) {
      return { index: colIdx, header, action: 'partial', reason: 'Contains email pattern', autoFlagged: true };
    }
    return { index: colIdx, header, action: 'keep', reason: 'Non-sensitive column', autoFlagged: false };
  });
}

export function scrubTabularData(headers, rows, columnPlan) {
  const keptCols = columnPlan.filter((c) => c.action !== 'drop');
  const outHeaders = keptCols.map((c) => c.header);
  const outRows = rows.map((row, rIdx) =>
    keptCols.map((c) => {
      const val = String(row[c.index] ?? '');
      if (!val) return '';
      switch (c.action) {
        case 'keep':
          return val;
        case 'mask':
          return `[${c.header.toUpperCase().replace(/[^A-Z0-9]+/g, '_').slice(0, 10)}_${rIdx + 1}]`;
        case 'partial': {
          const upper = c.header.toLowerCase();
          if (upper.includes('email')) return partialMaskValue(val, 'EMAIL');
          if (upper.includes('card') || upper.includes('iban')) return partialMaskValue(val, upper.includes('iban') ? 'IBAN' : 'CARD');
          if (upper.includes('phone') || upper.includes('tel') || upper.includes('mobile')) return partialMaskValue(val, 'PHONE');
          return partialMaskValue(val, 'TEXT');
        }
        case 'hash':
          return `h_${computeSyncFingerprint(val).toLowerCase()}`;
        case 'pseudonym': {
          const fn = PSEUDO_FIRST[deterministicIndex(val, PSEUDO_FIRST.length)];
          const ln = PSEUDO_LAST[deterministicIndex(val + 'l', PSEUDO_LAST.length)];
          return `${fn} ${ln}`;
        }
        default:
          return val;
      }
    })
  );
  return { headers: outHeaders, rows: outRows };
}
