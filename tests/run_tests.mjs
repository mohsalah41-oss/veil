import assert from 'node:assert/strict';
import {
  luhnCheck,
  detectCardBrand,
  ibanMod97Check,
  isValidSSN,
  isValidQatarID,
  isValidEmiratesID,
  isValidIPv4,
  isPrivateIPv4,
  shannonEntropy,
  decodeJWT,
  sha256Hex,
} from '../js/engine/validators.js';
import { detectSensitiveData } from '../js/engine/detector.js';
import {
  redactText,
  rehydrateText,
  parseCSV,
  serializeCSV,
  autoClassifyColumns,
  scrubTabularData,
} from '../js/engine/redactor.js';
import { inspectImageMetadata, injectDemoExifIntoJpeg } from '../js/engine/exif.js';
import { getSampleTexts } from '../js/engine/samples.js';
import { generateCertificate } from '../js/engine/certificate.js';

let passed = 0;
async function test(name, fn) {
  await fn();
  passed++;
  console.log(`  PASS  ${name}`);
}

console.log('Veil Engine Verification Suite\n');

await test('Luhn card validator and brand detection', () => {
  assert.equal(luhnCheck('4242 4242 4242 4242'), true);
  assert.equal(luhnCheck('5555 5555 5555 4444'), true);
  assert.equal(luhnCheck('4242 4242 4242 4241'), false);
  assert.equal(luhnCheck('4444 4444 4444 4444'), false);
  assert.equal(luhnCheck('1111 1111 1111 1111'), false);
  assert.equal(detectCardBrand('4242424242424242'), 'Visa');
  assert.equal(detectCardBrand('5555555555554444'), 'Mastercard');
  assert.equal(detectCardBrand('378282246310005'), 'Amex');
});

await test('IBAN ISO 7064 Mod-97 validator (including Qatar QA & UK GB)', () => {
  assert.equal(ibanMod97Check('GB82 WEST 1234 5698 7654 32'), true);
  assert.equal(ibanMod97Check('DE89 3704 0044 0532 0130 00'), true);
  assert.equal(ibanMod97Check('GB82 WEST 1234 5698 7654 33'), false);
  assert.equal(ibanMod97Check('QA00 DOHB 0000 1234 5678 90AB CDEF G'), false);
});

await test('US SSN, Qatar QID, Emirates ID validators', () => {
  assert.equal(isValidSSN('123-45-6789'), true);
  assert.equal(isValidSSN('000-45-6789'), false);
  assert.equal(isValidSSN('666-45-6789'), false);
  assert.equal(isValidSSN('900-45-6789'), false);
  assert.equal(isValidQatarID('29163400821'), true);
  assert.equal(isValidQatarID('30163400908'), true);
  assert.equal(isValidQatarID('19163400821'), false);
  assert.equal(isValidQatarID('2916340082'), false);
  const { lease_invoice } = getSampleTexts();
  const eidMatch = lease_invoice.match(/784-\d{4}-\d{7}-\d/);
  assert.ok(eidMatch && isValidEmiratesID(eidMatch[0]), 'Generated Emirates ID must pass Luhn');
  const badDigit = (Number(eidMatch[0].slice(-1)) + 1) % 10;
  assert.equal(isValidEmiratesID(eidMatch[0].slice(0, -1) + badDigit), false, 'Mutated check digit must fail');
  assert.equal(isValidEmiratesID('123-1991-5830294-0'), false);
});

await test('IPv4 public vs private classification & Shannon entropy', () => {
  assert.equal(isValidIPv4('203.0.113.42'), true);
  assert.equal(isValidIPv4('999.0.1.1'), false);
  assert.equal(isValidIPv4('01.02.03.04'), false);
  assert.equal(isPrivateIPv4('10.24.0.18'), true);
  assert.equal(isPrivateIPv4('192.168.1.5'), true);
  assert.equal(isPrivateIPv4('203.0.113.42'), false);
  assert.ok(shannonEntropy('aB3$xY9!pQ2#mZ7&') > 3.8);
  assert.equal(shannonEntropy('aaaaaa'), 0);
});

await test('Detection engine catches all secrets/PII in AI Debug sample without overlapping spans', () => {
  const { ai_debug } = getSampleTexts();
  const res = detectSensitiveData(ai_debug, { includePrivateIps: true });
  assert.ok(res.riskScore >= 85, `Expected high risk score, got ${res.riskScore}`);
  const ruleIds = new Set(res.findings.map((f) => f.ruleId));
  for (const expected of ['aws_access_key', 'openai_anthropic_key', 'github_token', 'db_conn_string', 'jwt_token', 'email', 'phone_intl', 'credit_card', 'ipv4', 'qatar_id']) {
    assert.ok(ruleIds.has(expected), `Missing rule: ${expected} (found: ${[...ruleIds].join(', ')})`);
  }
  // Ensure strictly non-overlapping spans
  for (let i = 1; i < res.findings.length; i++) {
    assert.ok(res.findings[i].start >= res.findings[i - 1].end, 'Found overlapping spans!');
  }
});

await test('Detection engine catches GCC Lease / Invoice IDs, IBANs, Crypto, SSN, Passport, DOB', () => {
  const { lease_invoice } = getSampleTexts();
  const res = detectSensitiveData(lease_invoice);
  const ruleIds = new Set(res.findings.map((f) => f.ruleId));
  for (const expected of ['email', 'phone_intl', 'dob', 'qatar_id', 'emirates_id', 'passport', 'iban', 'swift_bic', 'credit_card', 'us_ssn', 'eth_wallet']) {
    assert.ok(ruleIds.has(expected), `Missing rule: ${expected} (found: ${[...ruleIds].join(', ')})`);
  }
  // Check two valid IBANs detected
  const ibans = res.findings.filter((f) => f.ruleId === 'iban');
  assert.equal(ibans.length, 2, `Expected 2 valid IBANs, got ${ibans.length}`);
});

await test('JWT payload decoder works accurately', () => {
  const { ai_debug } = getSampleTexts();
  const res = detectSensitiveData(ai_debug);
  const jwt = res.findings.find((f) => f.ruleId === 'jwt_token');
  assert.ok(jwt && jwt.detail);
  assert.equal(jwt.detail.sub, 'usr_88421');
  assert.equal(jwt.detail.role, 'admin');
  assert.equal(decodeJWT('not.a.jwt'), null);
});

await test('Redaction modes (mask, partial, block, pseudonym, hash) & full re-hydration round-trip', () => {
  const { ai_debug, ai_reply_demo } = getSampleTexts();
  const det = detectSensitiveData(ai_debug, { includePrivateIps: false });

  const masked = redactText(ai_debug, det.findings, 'mask');
  assert.ok(!masked.redactedText.includes('tariq.mansour@acme-cloud.org'));
  assert.ok(masked.redactedText.includes('[EMAIL_1]'));
  assert.ok(masked.redactedText.includes('[CARD_1]'));

  const rehydrated = rehydrateText(ai_reply_demo, masked.mapping);
  assert.ok(rehydrated.restoredCount >= 6, `Expected >=6 restored tags, got ${rehydrated.restoredCount}`);
  assert.ok(rehydrated.restoredText.includes('tariq.mansour@acme-cloud.org'));
  assert.ok(rehydrated.restoredText.includes('4242 4242 4242 4242'));
  assert.ok(!rehydrated.restoredText.includes('[EMAIL_1]'));

  const partial = redactText(ai_debug, det.findings, 'partial');
  assert.ok(partial.redactedText.includes('•••• •••• •••• 4242'));
  assert.ok(!partial.redactedText.includes('4242 4242 4242 4242'));

  const block = redactText(ai_debug, det.findings, 'block');
  assert.ok(block.redactedText.includes('████'));

  const pseudo = redactText(ai_debug, det.findings, 'pseudonym');
  assert.ok(pseudo.redactedText.includes('@example.invalid'));

  const hashed = redactText(ai_debug, det.findings, 'hash');
  assert.ok(hashed.redactedText.includes('[H:'));
});

await test('Custom terms & regex rules override overlaps cleanly', () => {
  const text = 'Internal review for Project Falcon on 2026-12-24 with ticket REF-99812.';
  const res = detectSensitiveData(text, {
    customRules: [
      { term: 'Project Falcon', label: 'Codename' },
      { term: 'REF-\\d{5}', isRegex: true, label: 'Ticket' },
    ],
  });
  assert.equal(res.findings.length, 2);
  assert.equal(res.findings[0].value, 'Project Falcon');
  assert.equal(res.findings[1].value, 'REF-99812');
});

await test('RFC-4180 CSV parser, serializer, column auto-classifier & scrubber', () => {
  const csv = `id,full_name,email,api_token,note\n1,"Haddad, Layla",layla@example.org,tok_secret_1,"Says ""hello"""\n2,Omar,omar@example.com,tok_secret_2,ok`;
  const parsed = parseCSV(csv);
  assert.equal(parsed.headers.length, 5);
  assert.equal(parsed.rows.length, 2);
  assert.equal(parsed.rows[0][1], 'Haddad, Layla');
  assert.equal(parsed.rows[0][4], 'Says "hello"');

  const plan = autoClassifyColumns(parsed.headers, parsed.rows);
  assert.equal(plan.find((c) => c.header === 'api_token').action, 'drop');
  assert.equal(plan.find((c) => c.header === 'email').action, 'partial');
  assert.equal(plan.find((c) => c.header === 'full_name').action, 'pseudonym');

  const scrubbed = scrubTabularData(parsed.headers, parsed.rows, plan);
  assert.ok(!scrubbed.headers.includes('api_token'));
  const reserialized = serializeCSV(scrubbed.headers, scrubbed.rows);
  assert.ok(!reserialized.includes('tok_secret_1'));
  assert.ok(!reserialized.includes('layla@example.org'));
  assert.ok(reserialized.includes('""hello""'));
});

await test('Binary JPEG EXIF injector & parser extracts exact GPS, Make, Model, Software & DateTimeOriginal', () => {
  // Minimal valid JPEG SOI + SOS + EOI bytes
  const minimalJpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00, 0xff, 0xd9]);
  const cleanBefore = inspectImageMetadata(minimalJpeg);
  assert.equal(cleanBefore.format, 'JPEG');
  assert.equal(cleanBefore.tags.length, 0);

  const injected = injectDemoExifIntoJpeg(minimalJpeg);
  const parsed = inspectImageMetadata(injected);
  assert.equal(parsed.format, 'JPEG');
  assert.ok(parsed.gps, 'GPS should be extracted');
  assert.ok(Math.abs(parsed.gps.lat - 25.286111) < 0.001, `Unexpected lat ${parsed.gps.lat}`);
  assert.ok(Math.abs(parsed.gps.lon - 51.531111) < 0.001, `Unexpected lon ${parsed.gps.lon}`);
  const names = new Set(parsed.tags.map((t) => t.name));
  assert.ok(names.has('Make'));
  assert.ok(names.has('Model'));
  assert.ok(names.has('Software'));
  assert.ok(names.has('DateTimeOriginal'));
  assert.ok(names.has('GPSCoordinates'));
});

await test('SHA-256 verification certificate generation', async () => {
  const original = 'Contact alice@example.org';
  const det = detectSensitiveData(original);
  const red = redactText(original, det.findings, 'mask');
  const cert = await generateCertificate({
    originalText: original,
    redactedText: red.redactedText,
    mode: 'mask',
    preset: 'ai_prompt',
    findings: det.findings,
    redactedCount: red.redactedCount,
    keptCount: red.keptCount,
  });
  const expectedOrigHash = await sha256Hex(original);
  assert.equal(cert.textAudit.originalSha256, expectedOrigHash);
  assert.notEqual(cert.textAudit.originalSha256, cert.textAudit.cleanSha256);
  assert.equal(cert.textAudit.findingsRedacted, 1);
  assert.equal(cert.schema, 'veil.redaction.certificate/v1');
});

await test('URL query secret parameter detection', () => {
  const url = 'GET https://api.example.com/export?format=csv&access_token=tok_live_abc123def456&page=2';
  const res = detectSensitiveData(url);
  assert.ok(res.findings.some((f) => f.ruleId === 'url_secret_param' && f.value === 'tok_live_abc123def456'));
  assert.ok(!res.findings.some((f) => f.value === 'csv'));
});

await test('Low false-positive check on ordinary clean prose & dates', () => {
  const clean = 'Meeting scheduled on 2026-12-24 at 14:30 to discuss v2.14.3 release notes and budget of $1,250.00.';
  const res = detectSensitiveData(clean);
  assert.equal(res.findings.length, 0, `Unexpected findings: ${JSON.stringify(res.findings)}`);
});

console.log(`\nAll ${passed} tests passed!`);
