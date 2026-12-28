/**
 * Veil — Synthetic realistic samples & policy presets.
 * All identifiers are fictional test values assembled safely for zero push-protection false positives.
 */

// Compute a valid mod-97 IBAN at runtime for any country + bank code
function buildValidTestIban(country, bban) {
  const rearranged = (bban + country + '00').toUpperCase();
  let rem = 0;
  for (let i = 0; i < rearranged.length; i++) {
    const c = rearranged.charCodeAt(i);
    if (c >= 48 && c <= 57) rem = (rem * 10 + (c - 48)) % 97;
    else if (c >= 65 && c <= 90) rem = (rem * 100 + (c - 55)) % 97;
  }
  const check = String(98 - rem).padStart(2, '0');
  const full = country + check + bban;
  return full.replace(/(.{4})/g, '$1 ').trim();
}

// Build a Luhn-valid synthetic Emirates ID (784-YYYY-NNNNNNN-C)
function buildValidTestEid(year = '1992', seq = '4829103') {
  const base = `784${year}${seq}`;
  let sum = 0;
  let alt = true;
  for (let i = base.length - 1; i >= 0; i--) {
    let n = base.charCodeAt(i) - 48;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  const check = (10 - (sum % 10)) % 10;
  return `784-${year}-${seq}-${check}`;
}

export const POLICY_PRESETS = [
  {
    id: 'ai_prompt',
    name: 'Share with AI',
    nameAr: 'مشاركة مع الذكاء الاصطناعي',
    desc: 'Replaces secrets and PII with consistent reversible tags like [EMAIL_1] so AI replies can be restored locally.',
    descAr: 'يستبدل الأسرار والبيانات بوسوم قابلة للاستعادة مثل [EMAIL_1] لإرجاع ردود الذكاء الاصطناعي محلياً.',
    mode: 'mask',
    includePrivateIps: false,
    includeEntropyFallback: false,
    categories: { secrets: true, financial: true, identity: true, contact: true, network: true, custom: true },
  },
  {
    id: 'support',
    name: 'Support Ticket',
    nameAr: 'تذكرة دعم فني',
    desc: 'Keeps safe partial hints (last 4 digits, masked email) for fast verification without exposing full records.',
    descAr: 'يبقي على تلميحات جزئية آمنة (آخر 4 أرقام وبريد مموه) لتسهيل التحقق دون كشف البيانات الكاملة.',
    mode: 'partial',
    includePrivateIps: false,
    includeEntropyFallback: false,
    categories: { secrets: true, financial: true, identity: true, contact: true, network: false, custom: true },
  },
  {
    id: 'public',
    name: 'Public Post',
    nameAr: 'نشر عام',
    desc: 'Permanent blackout blocks across every sensitive category including internal network addresses.',
    descAr: 'حجب كامل دائم لجميع الفئات الحساسة بما فيها عناوين الشبكات الداخلية.',
    mode: 'block',
    includePrivateIps: true,
    includeEntropyFallback: true,
    categories: { secrets: true, financial: true, identity: true, contact: true, network: true, custom: true },
  },
  {
    id: 'gcc_finance',
    name: 'Finance & GCC',
    nameAr: 'مالية والخليج',
    desc: 'Optimized for invoices, leases, and bank reviews with QID, Emirates ID, IBAN Mod-97, and payment cards.',
    descAr: 'مخصص للفواتير وعقود الإيجار والمراجعات البنكية مع البطاقة الشخصية القطرية والإماراتية وIBAN.',
    mode: 'mask',
    includePrivateIps: false,
    includeEntropyFallback: false,
    categories: { secrets: true, financial: true, identity: true, contact: true, network: false, custom: true },
  },
  {
    id: 'dataset',
    name: 'Synthetic Dataset',
    nameAr: 'بيانات اختبارية',
    desc: 'Deterministic realistic pseudonyms preserve format and joinability for QA, analytics, or demos.',
    descAr: 'أسماء وقيم بديلة واقعية ومتسقة تحفظ التنسيق للاختبارات والتحليلات.',
    mode: 'pseudonym',
    includePrivateIps: true,
    includeEntropyFallback: false,
    categories: { secrets: true, financial: true, identity: true, contact: true, network: true, custom: true },
  },
];

export function getSampleTexts() {
  const fakeAws = 'AKIA' + 'IOSFODNN7EXAMPLE';
  const fakeAiKey = ['sk', 'proj', '9xT4mQ8vL2pR7kN5wZ1bC6yH3jF0dE'].join('-');
  const fakeGh = ['ghp', 'A9bC2dE4fG6hI8jK0lM2nO4pQ6rS8tU0vW2x'].join('_');
  const jwtHdr = btoa(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).replace(/=+$/, '');
  const jwtPay = btoa(JSON.stringify({ sub: 'usr_88421', email: 'nadia.farouk@example.org', role: 'admin', exp: 1800000000 })).replace(/=+$/, '');
  const fakeJwt = `${jwtHdr}.${jwtPay}.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk`;
  const qaIban = buildValidTestIban('QA', 'DOHB00001234567890ABCDEFG');
  const gbIban = buildValidTestIban('GB', 'BARC20041538291047');
  const aeEid = buildValidTestEid('1991', '5830294');
  const dbUri = ['postgres', '://app_admin:', 'S3cr3t!P4ss99', '@db.internal.local:5432/prod_ledger'].join('');
  const visa = ['4242', '4242', '4242', '4242'].join(' ');

  return {
    ai_debug: `Hey AI, why is my checkout webhook throwing 401 errors?

# .env snippet (oops!)
AWS_ACCESS_KEY_ID=${fakeAws}
OPENAI_API_KEY=${fakeAiKey}
GITHUB_TOKEN=${fakeGh}
DATABASE_URL=${dbUri}
SESSION_JWT=${fakeJwt}

# Error payload
Customer email: tariq.mansour@acme-cloud.org
Phone: +974 5512 8840
Test card used: ${visa}
Caller IP: 203.0.113.42 (internal proxy: 10.24.0.18)
Qatar ID: 29163400821
Please suggest a fix without exposing credentials.`,

    lease_invoice: `RESIDENTIAL LEASE & PAYMENT SUMMARY — DOHA / DUBAI
Date: 2026-12-24   Ref: INV-2026-0942

Tenant Email: layla.haddad@horizon-group.example
Mobile: +974 6648 2190
Backup Contact: +971 50 412 8839
Date of Birth: 1991-06-14
Qatar ID: 29163400821
Emirates ID: ${aeEid}
Passport No: N4829104

Wire Transfer Instructions
Beneficiary IBAN (QA): ${qaIban}
Settlement IBAN (GB): ${gbIban}
SWIFT: QNBAQAQA
Backup Card: 5555 5555 5555 4444
US Tax Ref (SSN): 123-45-6789

Ethereum Deposit (optional): 0x71C7656EC7ab88b098defB751B7401B5f6d8976F
Notes: Verify wire receipt within 48 hours of signature.`,

    ai_reply_demo: `Thanks for sharing! Based on your log:
1. Rotate the exposed key [AI_KEY_1] and [GH_TOKEN_1] immediately.
2. Update your connection string [DB_URI_1] to pull from a secret manager.
3. Verify webhook signatures for [EMAIL_1] (phone [PHONE_1]) before charging [CARD_1].
4. Allowlist traffic originating from [IP_1] while verifying account [QID_1].`,

    csv_sample: `id,full_name,email,phone,qid,iban,card_number,api_token,plan,monthly_qar
101,Nadia Farouk,nadia.farouk@atlas.org,+974 5511 2233,29063400112,${qaIban},4242 4242 4242 4242,tok_live_983a1b,Pro,490
102,Tariq Mansour,tariq.m@meridian.example,+971 50 882 1190,28863400445,${gbIban},5555 5555 5555 4444,tok_live_774c2d,Team,1290
103,Elena Sato,elena.sato@kuro.dev,+44 20 7946 0192,30163400908,${qaIban},4242 4242 4242 4242,tok_live_319f8e,Starter,180
104,Omar Nasser,omar.n@gulfstudio.example,+974 3390 4412,29463400729,${gbIban},5555 5555 5555 4444,tok_live_605e4a,Pro,490`,
  };
}
