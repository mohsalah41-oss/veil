/**
 * Veil — Privacy & Secret Leak Detection Engine.
 * Runs 100% locally with checksum verification, entropy scoring, and overlap resolution.
 */

import {
  luhnCheck,
  detectCardBrand,
  ibanMod97Check,
  isValidSSN,
  isValidQatarID,
  isValidEmiratesID,
  isValidIPv4,
  isPrivateIPv4,
  isValidPhoneCandidate,
  shannonEntropy,
  decodeJWT,
} from './validators.js';

export const CATEGORIES = [
  { id: 'secrets', label: 'Secrets & Keys', labelAr: 'المفاتيح والأسرار', color: 'critical' },
  { id: 'financial', label: 'Financial', labelAr: 'بيانات مالية', color: 'financial' },
  { id: 'identity', label: 'Identity & IDs', labelAr: 'الهويات والوثائق', color: 'high' },
  { id: 'contact', label: 'Contact', labelAr: 'بيانات التواصل', color: 'medium' },
  { id: 'network', label: 'Network & Host', labelAr: 'الشبكة والأجهزة', color: 'low' },
  { id: 'custom', label: 'Custom Rules', labelAr: 'قواعد مخصصة', color: 'custom' },
];

const SEVERITY_WEIGHT = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

const BUILTIN_RULES = [
  // ---- SECRETS & CREDENTIALS ----
  {
    id: 'pem_private_key',
    label: 'Private Key',
    token: 'PRIVATE_KEY',
    category: 'secrets',
    severity: 'critical',
    priority: 100,
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----[\s\S]{16,8000}?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/g,
    explain: 'Asymmetric cryptographic private key block — grants full identity or decryption access.',
  },
  {
    id: 'aws_access_key',
    label: 'AWS Access Key',
    token: 'AWS_KEY',
    category: 'secrets',
    severity: 'critical',
    priority: 95,
    pattern: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g,
    explain: 'Amazon Web Services access key identifier.',
  },
  {
    id: 'github_token',
    label: 'GitHub Token',
    token: 'GH_TOKEN',
    category: 'secrets',
    severity: 'critical',
    priority: 95,
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9_]{30,255}|github_pat_[A-Za-z0-9_]{30,255})\b/g,
    explain: 'GitHub personal access, OAuth, or fine-grained API token.',
  },
  {
    id: 'openai_anthropic_key',
    label: 'AI API Key',
    token: 'AI_KEY',
    category: 'secrets',
    severity: 'critical',
    priority: 95,
    pattern: /\b(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,200})\b/g,
    explain: 'Secret API key matching OpenAI, Anthropic, or Stripe secret format.',
    validate: (m) => {
      if (m.startsWith('sk-ant-')) return { label: 'Anthropic API Key', badge: 'Prefix ✓' };
      if (m.startsWith('sk_live_') || m.startsWith('sk_test_')) return { label: 'Stripe Key', badge: 'Prefix ✓' };
      return { label: 'AI API Key', badge: `Entropy ${shannonEntropy(m)}` };
    },
  },
  {
    id: 'stripe_key',
    label: 'Stripe API Key',
    token: 'STRIPE_KEY',
    category: 'secrets',
    severity: 'critical',
    priority: 96,
    pattern: /\b(?:sk|rk|pk)_(?:live|test)_[0-9a-zA-Z]{16,120}\b/g,
    explain: 'Stripe payment gateway API key.',
    validate: (m) => ({
      severity: m.startsWith('pk_') ? 'medium' : 'critical',
      badge: m.startsWith('pk_') ? 'Publishable' : 'Secret Key',
    }),
  },
  {
    id: 'google_api_key',
    label: 'Google API Key',
    token: 'GOOGLE_KEY',
    category: 'secrets',
    severity: 'critical',
    priority: 95,
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    explain: 'Google Cloud / Maps / Gemini API key.',
  },
  {
    id: 'slack_token',
    label: 'Slack Token',
    token: 'SLACK_TOKEN',
    category: 'secrets',
    severity: 'critical',
    priority: 95,
    pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,120}\b/g,
    explain: 'Slack workspace bot, user, or app token.',
  },
  {
    id: 'sendgrid_key',
    label: 'SendGrid Key',
    token: 'SENDGRID_KEY',
    category: 'secrets',
    severity: 'critical',
    priority: 95,
    pattern: /\bSG\.[A-Za-z0-9_-]{16,40}\.[A-Za-z0-9_-]{30,80}\b/g,
    explain: 'SendGrid transactional email API key.',
  },
  {
    id: 'jwt_token',
    label: 'JWT Token',
    token: 'JWT',
    category: 'secrets',
    severity: 'high',
    priority: 92,
    pattern: /\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{8,}\b/g,
    explain: 'JSON Web Token — may contain claims, user IDs, roles, and active session access.',
    validate: (m) => {
      const decoded = decodeJWT(m);
      if (!decoded) return false;
      const claims = [];
      if (decoded.header?.alg) claims.push(decoded.header.alg);
      if (decoded.payload?.sub) claims.push(`sub:${String(decoded.payload.sub).slice(0, 14)}`);
      return {
        badge: `JWT ${decoded.header?.alg || ''}`.trim(),
        detail: decoded.payload,
        explain: `Valid JWT (${claims.join(', ')}). Payload is base64-readable to anyone with the token.`,
      };
    },
  },
  {
    id: 'db_conn_string',
    label: 'Database URI',
    token: 'DB_URI',
    category: 'secrets',
    severity: 'critical',
    priority: 94,
    pattern: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql):\/\/[^\s:"'@]+:[^\s"'@]+@[^\s"'/]+(?:\/[^\s"']*)?/gi,
    explain: 'Database or broker connection string containing an embedded password.',
  },
  {
    id: 'auth_header',
    label: 'Auth Header Secret',
    token: 'AUTH_TOKEN',
    category: 'secrets',
    severity: 'critical',
    priority: 90,
    pattern: /(?:Authorization\s*[:=]\s*|\b)(?:Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{16,})/gi,
    captureGroup: 1,
    explain: 'HTTP Authorization credential header value.',
  },
  {
    id: 'env_secret',
    label: 'Config Secret',
    token: 'SECRET',
    category: 'secrets',
    severity: 'high',
    priority: 72,
    pattern: /(?:^|[\s,{])["']?(?:[A-Z0-9_]*(?:PASSWORD|PASSWD|PWD|SECRET|API_KEY|APIKEY|ACCESS_TOKEN|AUTH_TOKEN|CLIENT_SECRET|PRIVATE_KEY|WEBHOOK_SECRET|SIGNING_KEY|ENCRYPTION_KEY|DB_PASS))["']?\s*[:=]\s*["']?([^\s"',;}\n]{6,160})["']?/gim,
    captureGroup: 1,
    explain: 'Key-value configuration assignment containing a secret or password.',
    validate: (val) => {
      if (/^(?:true|false|null|none|undefined|\$\{.*\}|<.*>|\*{3,}|redacted|changeme|example)$/i.test(val)) return false;
      const ent = shannonEntropy(val);
      return {
        severity: ent >= 3.2 || val.length >= 16 ? 'critical' : 'high',
        badge: `Entropy ${ent}`,
      };
    },
  },
  {
    id: 'url_secret_param',
    label: 'URL Secret Param',
    token: 'URL_SECRET',
    category: 'secrets',
    severity: 'high',
    priority: 87,
    pattern: /[?&](?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|sig|signature|token|secret)=([^&\s#"']{6,200})/gi,
    captureGroup: 1,
    explain: 'Sensitive token or API key embedded in a URL query string.',
    validate: (val) => !/^(?:true|false|null|redacted|example|\*{3,})$/i.test(val),
  },

  // ---- FINANCIAL ----
  {
    id: 'iban',
    label: 'IBAN',
    token: 'IBAN',
    category: 'financial',
    severity: 'high',
    priority: 88,
    pattern: /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b/g,
    explain: 'International Bank Account Number validated via ISO 7064 Mod-97 checksum.',
    validate: (m) => {
      if (!ibanMod97Check(m)) return false;
      const cc = m.slice(0, 2);
      return { badge: `Mod-97 ✓ (${cc})` };
    },
  },
  {
    id: 'credit_card',
    label: 'Payment Card',
    token: 'CARD',
    category: 'financial',
    severity: 'critical',
    priority: 89,
    pattern: /\b(?:\d[ -]?){13,18}\d\b/g,
    explain: 'Payment card number verified with the Luhn checksum algorithm.',
    validate: (m) => {
      const digits = m.replace(/\D/g, '');
      if (digits.length < 13 || digits.length > 19) return false;
      // Avoid matching Emirates IDs (784...)
      if (digits.length === 15 && digits.startsWith('784')) return false;
      if (!luhnCheck(digits)) return false;
      const brand = detectCardBrand(digits);
      return { label: `${brand} Card`, badge: 'Luhn ✓' };
    },
  },
  {
    id: 'swift_bic',
    label: 'SWIFT / BIC',
    token: 'SWIFT',
    category: 'financial',
    severity: 'medium',
    priority: 65,
    pattern: /(?:SWIFT|BIC)\s*[:=#-]?\s*\b([A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)\b/gi,
    captureGroup: 1,
    explain: 'Bank identifier code paired with a SWIFT/BIC label.',
  },
  {
    id: 'eth_wallet',
    label: 'Ethereum Address',
    token: 'WALLET',
    category: 'financial',
    severity: 'medium',
    priority: 74,
    pattern: /\b0x[a-fA-F0-9]{40}\b/g,
    explain: 'Public Ethereum / EVM wallet address that can expose financial history.',
  },
  {
    id: 'btc_wallet',
    label: 'Bitcoin Address',
    token: 'WALLET',
    category: 'financial',
    severity: 'medium',
    priority: 74,
    pattern: /\b(?:bc1[ac-hj-np-z02-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/g,
    explain: 'Bitcoin wallet address that can link transactions to identity.',
  },

  // ---- IDENTITY & NATIONAL IDs ----
  {
    id: 'emirates_id',
    label: 'Emirates ID',
    token: 'EID',
    category: 'identity',
    severity: 'critical',
    priority: 91,
    pattern: /\b784[-\s]?\d{4}[-\s]?\d{7}[-\s]?\d\b/g,
    explain: 'UAE Emirates ID number (Luhn check-digit verified).',
    validate: (m) => {
      if (!isValidEmiratesID(m)) return false;
      return { badge: 'Luhn ✓ (AE)' };
    },
  },
  {
    id: 'qatar_id',
    label: 'Qatar ID (QID)',
    token: 'QID',
    category: 'identity',
    severity: 'high',
    priority: 82,
    pattern: /(?:(?:QID|Qatar\s*ID|National\s*ID|رقم\s*البطاقة|الرقم\s*الشخصي)\s*[:=#-]?\s*)?\b([23]\d{10})\b/gi,
    captureGroup: 1,
    explain: '11-digit Qatar ID pattern (century digit 2/3 + birth year + ISO nationality code).',
    validate: (val, fullMatch) => {
      if (!isValidQatarID(val)) return false;
      const hasContext = fullMatch.length > val.length;
      return {
        severity: hasContext ? 'critical' : 'high',
        badge: hasContext ? 'Context + Format ✓' : 'Format (QA)',
      };
    },
  },
  {
    id: 'us_ssn',
    label: 'US SSN',
    token: 'SSN',
    category: 'identity',
    severity: 'critical',
    priority: 86,
    pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
    explain: 'United States Social Security Number (validated non-reserved range).',
    validate: (m) => (isValidSSN(m) ? { badge: 'Valid Range' } : false),
  },
  {
    id: 'uk_nino',
    label: 'UK National Insurance',
    token: 'NINO',
    category: 'identity',
    severity: 'high',
    priority: 84,
    pattern: /\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]\b/g,
    explain: 'United Kingdom National Insurance Number.',
  },
  {
    id: 'passport',
    label: 'Passport No.',
    token: 'PASSPORT',
    category: 'identity',
    severity: 'high',
    priority: 80,
    pattern: /(?:passport(?:\s*(?:no|num|number|#))?|جواز(?:\s*السفر)?)\s*[:=#-]?\s*([A-Z0-9]{6,10})\b/gi,
    captureGroup: 1,
    explain: 'Passport identifier detected near an explicit passport label.',
    validate: (v) => /\d{4,}/.test(v),
  },
  {
    id: 'dob',
    label: 'Date of Birth',
    token: 'DOB',
    category: 'identity',
    severity: 'medium',
    priority: 76,
    pattern: /(?:DOB|date\s+of\s+birth|birth\s*date|born|تاريخ\s+الميلاد)\s*[:=#-]?\s*(\d{4}[-/.]\d{1,2}[-/.]\d{1,2}|\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}|\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{4})/gi,
    captureGroup: 1,
    explain: 'Date of birth tied to an explicit birth-date label.',
  },

  // ---- CONTACT ----
  {
    id: 'email',
    label: 'Email Address',
    token: 'EMAIL',
    category: 'contact',
    severity: 'high',
    priority: 85,
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b/g,
    explain: 'Email address that directly identifies an individual or private inbox.',
    validate: (m) => {
      if (/\.(?:png|jpg|jpeg|svg|webp|gif)$/i.test(m)) return false;
      return true;
    },
  },
  {
    id: 'phone_intl',
    label: 'Phone Number',
    token: 'PHONE',
    category: 'contact',
    severity: 'high',
    priority: 70,
    pattern: /(?:\+|00)\d{1,3}[\s.-]?(?:\(\d{1,4}\)[\s.-]?)?(?:\d[\s.-]?){6,12}\d\b|\(\d{3}\)[\s.-]?\d{3}[\s.-]?\d{4}\b|\b\d{3}[-.]\d{3}[-.]\d{4}\b/g,
    explain: 'International or local telephone number.',
    validate: (m) => {
      const cleaned = m.trim();
      if (!isValidPhoneCandidate(cleaned)) return false;
      const digits = cleaned.replace(/\D/g, '');
      // Avoid matching Emirates IDs
      if (digits.startsWith('784') && digits.length === 15) return false;
      // Avoid matching plain decimal version numbers or currency amounts
      if (/^\d+\.\d+\.\d+$/.test(cleaned)) return false;
      return { badge: `${digits.length} digits` };
    },
  },

  // ---- NETWORK ----
  {
    id: 'ipv4',
    label: 'IPv4 Address',
    token: 'IP',
    category: 'network',
    severity: 'low',
    priority: 60,
    pattern: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
    explain: 'Network IPv4 address.',
    validate: (m) => {
      if (!isValidIPv4(m)) return false;
      const priv = isPrivateIPv4(m);
      return {
        label: priv ? 'Private IP' : 'Public IP',
        severity: priv ? 'low' : 'medium',
        badge: priv ? 'RFC1918' : 'Public',
      };
    },
  },
  {
    id: 'ipv6',
    label: 'IPv6 Address',
    token: 'IPV6',
    category: 'network',
    severity: 'medium',
    priority: 62,
    pattern: /\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){1,7}:(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}\b/g,
    explain: 'IPv6 host or device network identifier.',
    validate: (m) => m.includes(':') && m.length >= 6,
  },
  {
    id: 'mac_addr',
    label: 'MAC Address',
    token: 'MAC',
    category: 'network',
    severity: 'low',
    priority: 61,
    pattern: /\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g,
    explain: 'Hardware network interface identifier (MAC address).',
  },
];

function computeLineCol(text, index) {
  let line = 1;
  let lastNl = -1;
  for (let i = 0; i < index; i++) {
    if (text.charCodeAt(i) === 10) {
      line++;
      lastNl = i;
    }
  }
  return { line, col: index - lastNl };
}

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Main detection entry point.
 * @param {string} text
 * @param {object} options
 * @param {object} options.categories - map of categoryId -> boolean (default all true)
 * @param {Array<{term:string, isRegex?:boolean, caseSensitive?:boolean, label?:string}>} options.customRules
 * @param {boolean} options.includePrivateIps
 * @param {boolean} options.includeEntropyFallback
 */
export function detectSensitiveData(text, options = {}) {
  if (!text || typeof text !== 'string') {
    return { findings: [], stats: emptyStats(), riskScore: 0 };
  }

  const enabledCats = {
    secrets: true,
    financial: true,
    identity: true,
    contact: true,
    network: true,
    custom: true,
    ...(options.categories || {}),
  };

  const includePrivateIps = options.includePrivateIps !== false;
  const includeEntropyFallback = options.includeEntropyFallback === true;
  const candidates = [];

  for (const rule of BUILTIN_RULES) {
    if (!enabledCats[rule.category]) continue;
    const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
    let match;
    let guard = 0;
    while ((match = regex.exec(text)) !== null && guard < 2000) {
      guard++;
      const fullMatch = match[0];
      let value = fullMatch;
      let start = match.index;

      if (rule.captureGroup && match[rule.captureGroup]) {
        value = match[rule.captureGroup];
        const offsetInFull = fullMatch.lastIndexOf(value);
        start = match.index + (offsetInFull >= 0 ? offsetInFull : 0);
      }

      if (!value || value.length === 0) {
        if (match[0].length === 0) regex.lastIndex++;
        continue;
      }

      let label = rule.label;
      let severity = rule.severity;
      let badge = '';
      let explain = rule.explain;
      let detail = null;

      if (rule.validate) {
        const res = rule.validate(value, fullMatch);
        if (!res) continue;
        if (typeof res === 'object') {
          if (res.label) label = res.label;
          if (res.severity) severity = res.severity;
          if (res.badge) badge = res.badge;
          if (res.explain) explain = res.explain;
          if (res.detail) detail = res.detail;
        }
      }

      if (rule.id === 'ipv4' && badge === 'RFC1918' && !includePrivateIps) continue;

      candidates.push({
        ruleId: rule.id,
        label,
        token: rule.token,
        category: rule.category,
        severity,
        badge,
        explain,
        detail,
        value,
        start,
        end: start + value.length,
        priority: rule.priority + (SEVERITY_WEIGHT[severity] || 1) * 2,
      });

      if (match[0].length === 0) regex.lastIndex++;
    }
  }

  // Optional standalone high-entropy secret scanner for unlabeled tokens
  if (includeEntropyFallback && enabledCats.secrets) {
    const entRe = /\b(?=[A-Za-z0-9+/=_-]{24,120}\b)(?=.*[A-Z])(?=.*[a-z])(?=.*\d)[A-Za-z0-9+/=_-]{24,120}\b/g;
    let m;
    let g = 0;
    while ((m = entRe.exec(text)) !== null && g < 300) {
      g++;
      const val = m[0];
      const ent = shannonEntropy(val);
      if (ent >= 4.2 && !/^[a-f0-9]+$/i.test(val)) {
        candidates.push({
          ruleId: 'high_entropy',
          label: 'High-Entropy Secret',
          token: 'HIGH_ENT',
          category: 'secrets',
          severity: 'medium',
          badge: `Entropy ${ent}`,
          explain: 'Unlabeled token with high character randomness typical of secrets or session keys.',
          detail: null,
          value: val,
          start: m.index,
          end: m.index + val.length,
          priority: 52,
        });
      }
    }
  }

  // Custom user terms & regexes
  if (enabledCats.custom && Array.isArray(options.customRules)) {
    for (const cr of options.customRules) {
      const term = (cr.term || '').trim();
      if (!term) continue;
      let regex;
      try {
        const flags = cr.caseSensitive ? 'g' : 'gi';
        regex = cr.isRegex
          ? new RegExp(term, flags)
          : new RegExp(`(?:^|(?<=[^\\p{L}\\p{N}_]))${escapeRegex(term)}(?=$|[^\\p{L}\\p{N}_])`, flags + 'u');
      } catch {
        continue; // ignore invalid user regex gracefully
      }
      let m;
      let g = 0;
      while ((m = regex.exec(text)) !== null && g < 500) {
        g++;
        const val = m[0];
        if (!val) {
          regex.lastIndex++;
          continue;
        }
        candidates.push({
          ruleId: `custom_${term.slice(0, 12)}`,
          label: cr.label || 'Custom Term',
          token: (cr.label || 'CUSTOM').toUpperCase().replace(/[^A-Z0-9]+/g, '_').slice(0, 12) || 'CUSTOM',
          category: 'custom',
          severity: cr.severity || 'high',
          badge: cr.isRegex ? 'Regex' : 'Custom',
          explain: `Matched your custom ${cr.isRegex ? 'regex' : 'term'} rule.`,
          detail: null,
          value: val,
          start: m.index,
          end: m.index + val.length,
          priority: 110, // user rules always win overlap
        });
      }
    }
  }

  // Overlap resolution: highest priority first, then longer span first, then earlier start
  candidates.sort((a, b) => {
    if (b.priority !== a.priority) return b.priority - a.priority;
    const lenDiff = b.end - b.start - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return a.start - b.start;
  });

  const accepted = [];
  for (const c of candidates) {
    const overlaps = accepted.some((a) => c.start < a.end && c.end > a.start);
    if (!overlaps) accepted.push(c);
  }

  // Sort strictly by document position
  accepted.sort((a, b) => a.start - b.start);

  const findings = accepted.map((item, idx) => {
    const loc = computeLineCol(text, item.start);
    return {
      ...item,
      id: `f_${idx}_${item.start}_${item.end}`,
      spanKey: `${item.start}:${item.end}:${item.value}`,
      line: loc.line,
      col: loc.col,
      enabled: true,
    };
  });

  const stats = computeStats(findings);
  const riskScore = computeRiskScore(findings);

  return { findings, stats, riskScore };
}

export function emptyStats() {
  return {
    total: 0,
    uniqueValues: 0,
    byCategory: { secrets: 0, financial: 0, identity: 0, contact: 0, network: 0, custom: 0 },
    bySeverity: { critical: 0, high: 0, medium: 0, low: 0 },
  };
}

export function computeStats(findings) {
  const stats = emptyStats();
  const uniq = new Set();
  for (const f of findings) {
    stats.total++;
    uniq.add(`${f.token}::${f.value}`);
    stats.byCategory[f.category] = (stats.byCategory[f.category] || 0) + 1;
    stats.bySeverity[f.severity] = (stats.bySeverity[f.severity] || 0) + 1;
  }
  stats.uniqueValues = uniq.size;
  return stats;
}

export function computeRiskScore(findings) {
  if (!findings.length) return 0;
  let points = 0;
  for (const f of findings) {
    if (f.severity === 'critical') points += 28;
    else if (f.severity === 'high') points += 14;
    else if (f.severity === 'medium') points += 7;
    else points += 3;
  }
  // Smooth diminishing curve 0..100 so even 1 critical leak clearly reads high risk
  return Math.min(100, Math.round(100 * (1 - Math.exp(-points / 55))));
}

export function maskSnippetPreview(val) {
  if (!val) return '';
  if (val.length <= 4) return '•'.repeat(val.length);
  if (val.length <= 8) return `${val[0]}${'•'.repeat(val.length - 2)}${val[val.length - 1]}`;
  return `${val.slice(0, 2)}${'•'.repeat(Math.min(10, val.length - 4))}${val.slice(-2)}`;
}
