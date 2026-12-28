/**
 * Veil — Pure Binary Image Metadata Parser (JPEG EXIF/GPS/XMP/IPTC/COM, PNG chunks, WebP RIFF).
 * Zero external libraries — parses actual file bytes directly in memory.
 */

const TIFF_TAGS = {
  0x010e: { name: 'ImageDescription', risk: 'medium' },
  0x010f: { name: 'Make', risk: 'medium' },
  0x0110: { name: 'Model', risk: 'medium' },
  0x0112: { name: 'Orientation', risk: 'low' },
  0x0131: { name: 'Software', risk: 'medium' },
  0x0132: { name: 'DateTime', risk: 'high' },
  0x013b: { name: 'Artist', risk: 'high' },
  0x8298: { name: 'Copyright', risk: 'medium' },
  0x8769: { name: 'ExifIFD', risk: 'low' },
  0x8825: { name: 'GPSIFD', risk: 'critical' },
};

const EXIF_SUB_TAGS = {
  0x9003: { name: 'DateTimeOriginal', risk: 'high' },
  0x9004: { name: 'DateTimeDigitized', risk: 'high' },
  0x9286: { name: 'UserComment', risk: 'high' },
  0xa420: { name: 'ImageUniqueID', risk: 'high' },
  0xa430: { name: 'CameraOwnerName', risk: 'high' },
  0xa431: { name: 'BodySerialNumber', risk: 'high' },
  0xa434: { name: 'LensModel', risk: 'medium' },
  0xa435: { name: 'LensSerialNumber', risk: 'high' },
};

const GPS_TAGS = {
  0x0001: 'GPSLatitudeRef',
  0x0002: 'GPSLatitude',
  0x0003: 'GPSLongitudeRef',
  0x0004: 'GPSLongitude',
  0x0005: 'GPSAltitudeRef',
  0x0006: 'GPSAltitude',
  0x0007: 'GPSTimeStamp',
  0x001d: 'GPSDateStamp',
};

function readString(view, offset, length) {
  let out = '';
  const end = Math.min(view.byteLength, offset + length);
  for (let i = offset; i < end; i++) {
    const b = view.getUint8(i);
    if (b === 0) break;
    if (b >= 32 && b < 127) out += String.fromCharCode(b);
  }
  return out.trim();
}

function readRational(view, offset, littleEndian) {
  if (offset + 8 > view.byteLength) return 0;
  const num = view.getUint32(offset, littleEndian);
  const den = view.getUint32(offset + 4, littleEndian);
  return den === 0 ? 0 : num / den;
}

function parseIFDEntries(view, tiffStart, ifdOffset, littleEndian, tagTable) {
  const entries = [];
  const base = tiffStart + ifdOffset;
  if (base + 2 > view.byteLength) return entries;
  const count = view.getUint16(base, littleEndian);
  if (count > 200) return entries;

  for (let i = 0; i < count; i++) {
    const entryOffset = base + 2 + i * 12;
    if (entryOffset + 12 > view.byteLength) break;
    const tag = view.getUint16(entryOffset, littleEndian);
    const type = view.getUint16(entryOffset + 2, littleEndian);
    const numValues = view.getUint32(entryOffset + 4, littleEndian);
    const valueFieldOffset = entryOffset + 8;

    let value = null;
    if (type === 2 && numValues > 0) {
      // ASCII
      const strOffset = numValues > 4 ? tiffStart + view.getUint32(valueFieldOffset, littleEndian) : valueFieldOffset;
      value = readString(view, strOffset, numValues);
    } else if (type === 3 && numValues === 1) {
      value = view.getUint16(valueFieldOffset, littleEndian);
    } else if (type === 4 && numValues === 1) {
      value = view.getUint32(valueFieldOffset, littleEndian);
    } else if (type === 5 && numValues >= 1) {
      const ratOffset = tiffStart + view.getUint32(valueFieldOffset, littleEndian);
      if (numValues === 1) {
        value = readRational(view, ratOffset, littleEndian);
      } else {
        const arr = [];
        for (let r = 0; r < Math.min(numValues, 4); r++) {
          arr.push(readRational(view, ratOffset + r * 8, littleEndian));
        }
        value = arr;
      }
    } else if (type === 1 && numValues >= 1 && numValues <= 4) {
      value = view.getUint8(valueFieldOffset);
    } else if (type === 7 && tag === 0x9286 && numValues > 8) {
      // UserComment (skip 8-byte encoding prefix)
      const cOffset = tiffStart + view.getUint32(valueFieldOffset, littleEndian) + 8;
      value = readString(view, cOffset, numValues - 8);
    }

    if (tagTable && !tagTable[tag]) continue;
    entries.push({ tag, type, numValues, value });
  }
  return entries;
}

function dmsToDecimal(dms, ref) {
  if (!Array.isArray(dms) || dms.length < 3) return null;
  let dec = dms[0] + dms[1] / 60 + dms[2] / 3600;
  if (ref === 'S' || ref === 'W') dec = -dec;
  return Math.round(dec * 1e6) / 1e6;
}

function parseExifPayload(bytes) {
  const tags = [];
  let gps = null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (view.byteLength < 14) return { tags, gps };

  // Verify "Exif\0\0"
  if (
    view.getUint8(0) !== 0x45 ||
    view.getUint8(1) !== 0x78 ||
    view.getUint8(2) !== 0x69 ||
    view.getUint8(3) !== 0x66
  ) {
    return { tags, gps };
  }

  const tiffStart = 6;
  const order = view.getUint16(tiffStart, false);
  const littleEndian = order === 0x4949;
  if (!littleEndian && order !== 0x4d4d) return { tags, gps };
  if (view.getUint16(tiffStart + 2, littleEndian) !== 0x002a) return { tags, gps };

  const ifd0Offset = view.getUint32(tiffStart + 4, littleEndian);
  const ifd0 = parseIFDEntries(view, tiffStart, ifd0Offset, littleEndian, TIFF_TAGS);

  for (const e of ifd0) {
    const meta = TIFF_TAGS[e.tag];
    if (e.tag === 0x8769 && typeof e.value === 'number') {
      const sub = parseIFDEntries(view, tiffStart, e.value, littleEndian, EXIF_SUB_TAGS);
      for (const s of sub) {
        const sm = EXIF_SUB_TAGS[s.tag];
        if (sm && s.value !== null && s.value !== '') {
          tags.push({ group: 'EXIF', name: sm.name, value: String(s.value), risk: sm.risk });
        }
      }
    } else if (e.tag === 0x8825 && typeof e.value === 'number') {
      const gpsEntries = parseIFDEntries(view, tiffStart, e.value, littleEndian, GPS_TAGS);
      const map = {};
      for (const g of gpsEntries) {
        map[GPS_TAGS[g.tag]] = g.value;
      }
      const lat = dmsToDecimal(map.GPSLatitude, map.GPSLatitudeRef);
      const lon = dmsToDecimal(map.GPSLongitude, map.GPSLongitudeRef);
      if (lat !== null && lon !== null) {
        gps = { lat, lon, alt: typeof map.GPSAltitude === 'number' ? Math.round(map.GPSAltitude * 10) / 10 : null };
        tags.push({
          group: 'GPS',
          name: 'GPSCoordinates',
          value: `${lat.toFixed(6)}, ${lon.toFixed(6)}`,
          risk: 'critical',
        });
      }
      if (map.GPSAltitude !== undefined) {
        tags.push({
          group: 'GPS',
          name: 'GPSAltitude',
          value: `${Math.round(Number(map.GPSAltitude) * 10) / 10} m`,
          risk: 'high',
        });
      }
      if (map.GPSDateStamp) {
        tags.push({ group: 'GPS', name: 'GPSDateStamp', value: String(map.GPSDateStamp), risk: 'high' });
      }
    } else if (meta && e.value !== null && e.value !== '') {
      tags.push({ group: 'TIFF', name: meta.name, value: String(e.value), risk: meta.risk });
    }
  }

  return { tags, gps };
}

function parseJPEG(bytes) {
  const tags = [];
  let gps = null;
  let offset = 2;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  while (offset + 4 < bytes.length) {
    if (bytes[offset] !== 0xff) break;
    const marker = bytes[offset + 1];
    if (marker === 0xda || marker === 0xd9) break; // SOS or EOI
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      offset += 2;
      continue;
    }
    const len = view.getUint16(offset + 2, false);
    if (len < 2 || offset + 2 + len > bytes.length) break;
    const segStart = offset + 4;
    const segData = bytes.subarray(segStart, offset + 2 + len);

    if (marker === 0xe1) {
      const headerStr = readString(view, segStart, Math.min(28, segData.length));
      if (headerStr.startsWith('Exif')) {
        const res = parseExifPayload(segData);
        tags.push(...res.tags);
        if (res.gps) gps = res.gps;
      } else if (headerStr.includes('adobe.com/xap')) {
        tags.push({ group: 'XMP', name: 'XMPPacket', value: `${segData.length} bytes of XMP XML`, risk: 'medium' });
      }
    } else if (marker === 0xed) {
      tags.push({ group: 'IPTC', name: 'PhotoshopIPTC', value: `${segData.length} bytes embedded`, risk: 'medium' });
    } else if (marker === 0xe2) {
      tags.push({ group: 'ICC', name: 'ColorProfile', value: `${segData.length} bytes`, risk: 'low' });
    } else if (marker === 0xfe) {
      const text = readString(view, segStart, Math.min(120, segData.length));
      if (text) tags.push({ group: 'COMMENT', name: 'JPEGComment', value: text, risk: 'high' });
    }

    offset += 2 + len;
  }

  return { format: 'JPEG', tags, gps };
}

function parsePNG(bytes) {
  const tags = [];
  let gps = null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = 8;

  while (offset + 8 <= bytes.length) {
    const length = view.getUint32(offset, false);
    const type =
      String.fromCharCode(bytes[offset + 4], bytes[offset + 5], bytes[offset + 6], bytes[offset + 7]);
    const dataStart = offset + 8;
    if (dataStart + length > bytes.length) break;

    if (type === 'tEXt' || type === 'iTXt' || type === 'zTXt') {
      const text = readString(view, dataStart, Math.min(120, length));
      const parts = text.split('\0');
      tags.push({
        group: `PNG:${type}`,
        name: parts[0] || 'TextChunk',
        value: text.slice(0, 80) || `${length} bytes`,
        risk: /(author|software|gps|location|prompt|comment|serial|copyright|date)/i.test(text) ? 'high' : 'medium',
      });
    } else if (type === 'eXIf') {
      const fakeExif = new Uint8Array(length + 6);
      fakeExif.set([0x45, 0x78, 0x69, 0x66, 0x00, 0x00], 0);
      fakeExif.set(bytes.subarray(dataStart, dataStart + length), 6);
      const res = parseExifPayload(fakeExif);
      tags.push(...res.tags);
      if (res.gps) gps = res.gps;
    } else if (type === 'tIME') {
      if (length === 7) {
        const yr = view.getUint16(dataStart, false);
        const mo = view.getUint8(dataStart + 2);
        const dy = view.getUint8(dataStart + 3);
        tags.push({ group: 'PNG', name: 'LastModified', value: `${yr}-${String(mo).padStart(2, '0')}-${String(dy).padStart(2, '0')}`, risk: 'medium' });
      }
    } else if (type === 'iCCP') {
      tags.push({ group: 'ICC', name: 'ColorProfile', value: `${length} bytes`, risk: 'low' });
    } else if (type === 'IEND') {
      break;
    }

    offset += 12 + length;
  }

  return { format: 'PNG', tags, gps };
}

function parseWebP(bytes) {
  const tags = [];
  let gps = null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = 12;

  while (offset + 8 <= bytes.length) {
    const fourcc = String.fromCharCode(bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]);
    const size = view.getUint32(offset + 4, true);
    const dataStart = offset + 8;
    if (dataStart + size > bytes.length) break;

    if (fourcc === 'EXIF') {
      const seg = bytes.subarray(dataStart, dataStart + size);
      const hasHeader = seg[0] === 0x45 && seg[1] === 0x78 && seg[2] === 0x69 && seg[3] === 0x66;
      const buf = hasHeader ? seg : (() => {
        const w = new Uint8Array(seg.length + 6);
        w.set([0x45, 0x78, 0x69, 0x66, 0x00, 0x00], 0);
        w.set(seg, 6);
        return w;
      })();
      const res = parseExifPayload(buf);
      tags.push(...res.tags);
      if (res.gps) gps = res.gps;
    } else if (fourcc === 'XMP ') {
      tags.push({ group: 'XMP', name: 'XMPPacket', value: `${size} bytes embedded`, risk: 'medium' });
    } else if (fourcc === 'ICCP') {
      tags.push({ group: 'ICC', name: 'ColorProfile', value: `${size} bytes`, risk: 'low' });
    }

    offset += 8 + size + (size % 2);
  }

  return { format: 'WEBP', tags, gps };
}

/**
 * Inspects image bytes and returns format, detected metadata tags, and GPS coordinates if present.
 */
export function inspectImageMetadata(arrayBufferOrUint8) {
  const bytes = arrayBufferOrUint8 instanceof Uint8Array ? arrayBufferOrUint8 : new Uint8Array(arrayBufferOrUint8);
  if (bytes.length < 12) return { format: 'UNKNOWN', tags: [], gps: null };

  // JPEG magic: FF D8 FF
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return parseJPEG(bytes);
  }
  // PNG magic: 89 50 4E 47 0D 0A 1A 0A
  if (bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) {
    return parsePNG(bytes);
  }
  // WebP magic: RIFF....WEBP
  if (
    bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46 &&
    bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50
  ) {
    return parseWebP(bytes);
  }
  return { format: 'UNKNOWN', tags: [], gps: null };
}

/**
 * Injects a minimal valid APP1 EXIF segment (Make, Model, DateTimeOriginal, Software, GPS) into a JPEG
 * purely for the built-in interactive demo so users can verify real EXIF detection and stripping!
 */
export function injectDemoExifIntoJpeg(jpegBytes) {
  if (!(jpegBytes[0] === 0xff && jpegBytes[1] === 0xd8)) return jpegBytes;

  // Build little-endian TIFF structure with IFD0 + ExifSubIFD + GPSIFD
  const make = 'DemoPhone\0';
  const model = 'Camera X26\0';
  const dt = '2026:12:24 14:32:08\0';
  const soft = 'PhotoOS 19.2\0';

  const buf = new ArrayBuffer(512);
  const v = new DataView(buf);
  const u8 = new Uint8Array(buf);

  // APP1 marker + length placeholder
  v.setUint16(0, 0xffe1, false);
  // "Exif\0\0"
  u8.set([0x45, 0x78, 0x69, 0x66, 0x00, 0x00], 4);
  const tiff = 10;
  // Little-endian header "II" 0x002A, IFD0 at 8
  u8[tiff] = 0x49; u8[tiff + 1] = 0x49;
  v.setUint16(tiff + 2, 0x002a, true);
  v.setUint32(tiff + 4, 8, true);

  // IFD0 at tiff+8: 6 entries (Make, Model, Software, DateTime, ExifIFD, GPSIFD)
  const ifd0 = tiff + 8;
  v.setUint16(ifd0, 6, true);
  let ptr = ifd0 + 2;
  let dataPtr = ifd0 + 2 + 6 * 12 + 4; // after next-IFD pointer

  const writeStrEntry = (tag, str) => {
    v.setUint16(ptr, tag, true);
    v.setUint16(ptr + 2, 2, true);
    v.setUint32(ptr + 4, str.length, true);
    v.setUint32(ptr + 8, dataPtr - tiff, true);
    for (let i = 0; i < str.length; i++) u8[dataPtr + i] = str.charCodeAt(i);
    dataPtr += str.length;
    ptr += 12;
  };

  writeStrEntry(0x010f, make);
  writeStrEntry(0x0110, model);
  writeStrEntry(0x0131, soft);
  writeStrEntry(0x0132, dt);

  // Pointer to ExifIFD (patch later)
  const exifPtrSlot = ptr;
  v.setUint16(ptr, 0x8769, true);
  v.setUint16(ptr + 2, 4, true);
  v.setUint32(ptr + 4, 1, true);
  ptr += 12;

  // Pointer to GPSIFD (patch later)
  const gpsPtrSlot = ptr;
  v.setUint16(ptr, 0x8825, true);
  v.setUint16(ptr + 2, 4, true);
  v.setUint32(ptr + 4, 1, true);
  ptr += 12;
  v.setUint32(ptr, 0, true); // next IFD = 0

  // Align dataPtr to even
  if (dataPtr % 2) dataPtr++;

  // ExifSubIFD: 1 entry (DateTimeOriginal)
  const exifStart = dataPtr;
  v.setUint32(exifPtrSlot + 8, exifStart - tiff, true);
  v.setUint16(exifStart, 1, true);
  const dtOrigOffset = exifStart + 2 + 12 + 4;
  v.setUint16(exifStart + 2, 0x9003, true);
  v.setUint16(exifStart + 4, 2, true);
  v.setUint32(exifStart + 6, dt.length, true);
  v.setUint32(exifStart + 10, dtOrigOffset - tiff, true);
  v.setUint32(exifStart + 14, 0, true);
  for (let i = 0; i < dt.length; i++) u8[dtOrigOffset + i] = dt.charCodeAt(i);
  dataPtr = dtOrigOffset + dt.length;
  if (dataPtr % 2) dataPtr++;

  // GPSIFD: 4 entries (LatRef N, Lat 25°17'10", LonRef E, Lon 51°31'52")
  const gpsStart = dataPtr;
  v.setUint32(gpsPtrSlot + 8, gpsStart - tiff, true);
  v.setUint16(gpsStart, 4, true);
  let gp = gpsStart + 2;
  let gd = gpsStart + 2 + 4 * 12 + 4;

  v.setUint16(gp, 0x0001, true); v.setUint16(gp + 2, 2, true); v.setUint32(gp + 4, 2, true);
  u8[gp + 8] = 78; u8[gp + 9] = 0; gp += 12; // 'N'

  v.setUint16(gp, 0x0002, true); v.setUint16(gp + 2, 5, true); v.setUint32(gp + 4, 3, true);
  v.setUint32(gp + 8, gd - tiff, true);
  v.setUint32(gd, 25, true); v.setUint32(gd + 4, 1, true);
  v.setUint32(gd + 8, 17, true); v.setUint32(gd + 12, 1, true);
  v.setUint32(gd + 16, 10, true); v.setUint32(gd + 20, 1, true);
  gd += 24; gp += 12;

  v.setUint16(gp, 0x0003, true); v.setUint16(gp + 2, 2, true); v.setUint32(gp + 4, 2, true);
  u8[gp + 8] = 69; u8[gp + 9] = 0; gp += 12; // 'E'

  v.setUint16(gp, 0x0004, true); v.setUint16(gp + 2, 5, true); v.setUint32(gp + 4, 3, true);
  v.setUint32(gp + 8, gd - tiff, true);
  v.setUint32(gd, 51, true); v.setUint32(gd + 4, 1, true);
  v.setUint32(gd + 8, 31, true); v.setUint32(gd + 12, 1, true);
  v.setUint32(gd + 16, 52, true); v.setUint32(gd + 20, 1, true);
  gd += 24; gp += 12;
  v.setUint32(gp, 0, true);

  const totalApp1 = gd;
  v.setUint16(2, totalApp1 - 2, false);

  const result = new Uint8Array(2 + totalApp1 + (jpegBytes.length - 2));
  result[0] = 0xff;
  result[1] = 0xd8;
  result.set(u8.subarray(0, totalApp1), 2);
  result.set(jpegBytes.subarray(2), 2 + totalApp1);
  return result;
}
