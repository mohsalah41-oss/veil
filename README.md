# Veil — Zero-Upload Privacy Redactor & Safe-Share Studio

**100% local, zero-server privacy studio** for scrubbing sensitive text, code, logs, CSV datasets, and embedded image GPS/EXIF metadata before sharing with AI tools, support teams, landlords, banks, or the public.

> **Enforced zero-network security:** `Content-Security-Policy` locks `connect-src 'none'` — your browser physically blocks outbound uploads.

---

## Features

### 1. Text & AI Scrubber
- **29 built-in detection rules** with overlap resolution, line/column locations, risk scoring (0–100), and masked previews:
  - **Secrets & Dev Credentials:** PEM private keys, AWS access keys, GitHub tokens, OpenAI/Anthropic/Stripe/Google/Slack/SendGrid API keys, JWTs (with local Base64 payload inspector), database URIs with passwords, Bearer/Basic auth headers, URL secret query params, config/env secret assignments, and optional Shannon entropy scanning.
  - **Financial Data:** Payment cards (**Luhn checksum** + brand detection), IBANs (**ISO 7064 Mod-97**, including `QA`, `AE`, `SA`, `GB`, `DE`, `FR`, etc.), SWIFT/BIC codes, Ethereum & Bitcoin wallet addresses.
  - **Identity & National IDs:** Qatar ID (`QID`), UAE Emirates ID (**Luhn check-digit verified**), US SSN (non-reserved ranges), UK NINO, Passport numbers, Dates of Birth.
  - **Contact & Network:** Emails, E.164/local phone numbers, IPv4 (RFC1918 private vs. public), IPv6, MAC addresses.
  - **Custom Rules:** Plain words/phrases and user-defined regular expressions persisted locally.
- **5 Redaction Modes:** Tag Mask (`[EMAIL_1]`), Partial (`•••• •••• •••• 4242`), Blackout (`████`), Deterministic Pseudonym (`@example.invalid`), and Hash (`[H:...]`).
- **Local Re-hydration:** Paste an AI reply containing `[EMAIL_1]` tags or pseudonyms and restore original values strictly on your device.

### 2. Image Redactor & Binary EXIF/GPS Stripper
- Pure-JS binary metadata parser for **JPEG** (`EXIF` IFD0, ExifSubIFD, **GPS IFD**, `XMP`, `IPTC`, `ICC`, `COM`), **PNG** (`tEXt`, `iTXt`, `zTXt`, `eXIf`, `tIME`, `iCCP`), and **WebP** RIFF chunks.
- Interactive HTML5 Canvas redaction with **Pixelate** (block averaging), **Blur**, **Blackout**, and **Whiteout** tools, undo/redo history, and hold-to-compare preview.
- **Verified Clean Export:** Re-encodes raw pixels to PNG, JPEG, or WebP and immediately re-parses the exported binary blob to prove `0 metadata tags remaining`.
- Includes a **built-in synthetic receipt demo** with real injected EXIF & GPS bytes so you can test detection and stripping safely without uploading a personal photo.

### 3. Batch File Auditor & RFC-4180 CSV Scrubber
- Drop multiple `.txt`, `.md`, `.csv`, `.json`, `.log`, `.env`, or source files (up to 5 MB each) for local risk audits and Markdown report export.
- RFC-4180 CSV parser/serializer with automatic PII column detection and per-column actions (`Keep`, `Partial Mask`, `Pseudonym`, `Hash`, `Tag Mask`, `Drop Column`).

### 4. Cryptographic Verification Proof & Bilingual UI
- Generates **Web Crypto `SHA-256` verification certificates** (`veil.redaction.certificate/v1`) as JSON or printable HTML reports.
- Full **English (LTR) / العربية (RTL)** interface and **Light / Dark** themes.
- One-click **Wipe All Local Data** reset.

---

## Project Structure

```text
veil/
├── landing.html                # Bilingual AR/EN landing page with live hero demo
├── index.html                  # CSP-locked modular entry point
├── css/styles.css              # Swiss-editorial Vanilla CSS design system
├── js/
│   ├── engine/
│   │   ├── validators.js       # Luhn, Mod-97 IBAN, QID, EID, SSN, Entropy, JWT, SHA-256
│   │   ├── detector.js         # 29-rule detection engine + overlap resolution + risk scoring
│   │   ├── redactor.js         # 5 redaction modes, re-hydration, RFC-4180 CSV scrubber
│   │   ├── exif.js             # Pure-binary JPEG/PNG/WebP metadata parser & demo injector
│   │   ├── samples.js          # Safe runtime-valid synthetic samples & policy presets
│   │   ├── i18n.js             # English (LTR) / Arabic (RTL) dictionary
│   │   └── certificate.js      # SHA-256 certificate, Markdown audit, printable HTML report
│   └── ui/
│       ├── app.js              # Main studio controller
│       ├── imageStudio.js      # Canvas redaction & verified EXIF-stripping studio
│       └── batchStudio.js      # Multi-file auditor & CSV column scrubber
├── scripts/bundle.mjs          # Zero-dependency single-file offline HTML bundler
├── tests/run_tests.mjs         # 14 automated Node.js verification tests
└── dist/veil.html              # Self-contained offline build (~170 KB)
```

---

## Quick Start

**Option 1 — Offline single file (no server needed):**
Open `landing.html` (marketing/overview page) or `dist/veil.html` (full studio app) directly in any modern browser.

**Option 2 — Run from source:**
```bash
python3 -m http.server 4173 --bind 127.0.0.1
# Open http://127.0.0.1:4173/
```

**Run tests & rebuild single-file bundle:**
```bash
npm test
npm run build
```

## License

MIT — See [LICENSE](LICENSE).
