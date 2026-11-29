// Checks an evidence-kit bundle in the browser (or Node 22+). Nothing leaves the machine.
// Mirrors evidence_kit/bundle.py verify() and evidence_kit/geo.py check_location().

export const FORMAT = "evidence-bundle/1";
const MANIFEST = "manifest.json";
const SIGNATURE = "manifest.sig";
const SIGNER = "signer.pem";
const RESERVED = new Set([MANIFEST, SIGNATURE, SIGNER]);

const EARTH_RADIUS_M = 6371008.8;
export const POLYGON_THRESHOLD_HA = 4.0;

// ---------- zip reading ----------

function u16(v, o) { return v.getUint16(o, true); }
function u32(v, o) { return v.getUint32(o, true); }

async function inflateRaw(bytes) {
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

/** Returns [{name, method, compSize, size, offset}] from the central directory. */
export function listZip(buf) {
  const v = new DataView(buf);
  let eocd = -1;
  for (let i = buf.byteLength - 22; i >= Math.max(0, buf.byteLength - 22 - 65535); i--) {
    if (u32(v, i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("not a zip file");
  const count = u16(v, eocd + 10);
  let p = u32(v, eocd + 16);
  const dec = new TextDecoder();
  const entries = [];
  for (let n = 0; n < count; n++) {
    if (u32(v, p) !== 0x02014b50) throw new Error("damaged zip directory");
    const method = u16(v, p + 10);
    const compSize = u32(v, p + 20);
    const size = u32(v, p + 24);
    const nameLen = u16(v, p + 28), extraLen = u16(v, p + 30), commentLen = u16(v, p + 32);
    const offset = u32(v, p + 42);
    if (compSize === 0xffffffff || size === 0xffffffff || offset === 0xffffffff) {
      throw new Error("zip64 bundles are not supported here");
    }
    const name = dec.decode(new Uint8Array(buf, p + 46, nameLen));
    entries.push({ name, method, compSize, size, offset });
    p += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}

export async function readEntry(buf, e) {
  const v = new DataView(buf);
  if (u32(v, e.offset) !== 0x04034b50) throw new Error(`damaged zip entry: ${e.name}`);
  const start = e.offset + 30 + u16(v, e.offset + 26) + u16(v, e.offset + 28);
  const raw = new Uint8Array(buf, start, e.compSize);
  if (e.method === 0) return raw.slice();
  if (e.method === 8) return inflateRaw(raw);
  throw new Error(`unsupported compression in ${e.name}`);
}

// ---------- helpers ----------

function safeName(name) {
  const parts = name.split("/");
  if (!name || name.startsWith("/") || parts.includes("..") || name.includes("\\") || name.includes(":")) {
    throw new Error(`unsafe file name in bundle: '${name}'`);
  }
}

async function sha256Hex(bytes) {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return Array.from(d, (b) => b.toString(16).padStart(2, "0")).join("");
}

function b64decode(text) {
  const clean = text.trim();
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean) || clean.length % 4 !== 0) throw new Error("bad base64");
  const bin = atob(clean);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function pemToDer(pem) {
  const m = pem.match(/-----BEGIN PUBLIC KEY-----([\s\S]+?)-----END PUBLIC KEY-----/);
  if (!m) throw new Error("not a PEM public key");
  return b64decode(m[1].replace(/\s+/g, ""));
}

export async function fingerprintFromRaw(raw) {
  const hex = (await sha256Hex(raw)).slice(0, 32);
  return hex.match(/.{4}/g).join(":");
}

// ---------- location ----------

function checkPosition(pos, where) {
  if (!Array.isArray(pos) || pos.length < 2) return [`${where}: a position needs [longitude, latitude]`];
  const [lon, lat] = pos;
  if (typeof lon !== "number" || typeof lat !== "number") return [`${where}: longitude and latitude must be numbers`];
  const errors = [];
  if (lon < -180 || lon > 180) errors.push(`${where}: longitude ${lon} is out of range`);
  if (lat < -90 || lat > 90) errors.push(`${where}: latitude ${lat} is out of range`);
  return errors;
}

export function polygonAreaHa(ring) {
  const rad = (d) => (d * Math.PI) / 180;
  let total = 0;
  for (let i = 0; i < ring.length - 1; i++) {
    const [lon1, lat1] = ring[i], [lon2, lat2] = ring[i + 1];
    total += rad(lon2 - lon1) * (2 + Math.sin(rad(lat1)) + Math.sin(rad(lat2)));
  }
  return Math.abs((total * EARTH_RADIUS_M ** 2) / 2) / 10000;
}

const g = (n) => String(Number(n.toPrecision(6)));

export function checkLocation(geometry, declaredAreaHa) {
  const errors = [], warnings = [];
  if (geometry == null) return { errors, warnings: ["no location attached"] };
  const { type, coordinates: coords } = geometry;
  if (type === "Point") {
    errors.push(...checkPosition(coords, "location"));
    if (declaredAreaHa != null && declaredAreaHa > POLYGON_THRESHOLD_HA) {
      warnings.push(`plot is declared as ${g(declaredAreaHa)} ha but only a point is given; ` +
        `a plot over ${g(POLYGON_THRESHOLD_HA)} ha needs a polygon outline`);
    }
    return { errors, warnings };
  }
  if (type === "Polygon") {
    if (!Array.isArray(coords) || coords.length === 0) return { errors: ["location: a Polygon needs at least one ring"], warnings };
    const outer = coords[0];
    if (!Array.isArray(outer) || outer.length < 4) {
      return { errors: ["location: the outer ring needs at least 4 positions (first and last the same)"], warnings };
    }
    outer.forEach((pos, i) => errors.push(...checkPosition(pos, `location ring position ${i}`)));
    if (errors.length) return { errors, warnings };
    const [f, l] = [outer[0], outer[outer.length - 1]];
    if (f[0] !== l[0] || f[1] !== l[1]) {
      errors.push("location: the outer ring is not closed (first and last positions differ)");
      return { errors, warnings };
    }
    const area = polygonAreaHa(outer.map((p) => p.slice(0, 2)));
    if (area === 0) errors.push("location: the polygon has no area");
    else if (declaredAreaHa != null && Math.abs(area - declaredAreaHa) > Math.max(0.5, 0.1 * declaredAreaHa)) {
      warnings.push(`declared area ${g(declaredAreaHa)} ha differs from the polygon's ${area.toFixed(2)} ha`);
    }
    return { errors, warnings };
  }
  return { errors: [`location: type '${type}' is not supported (use Point or Polygon)`], warnings };
}

// ---------- verify ----------

/**
 * @param {ArrayBuffer} buf  the bundle file
 * @param {string|null} expectedFingerprint
 * @returns {Promise<{ok:boolean, errors:string[], warnings:string[], manifest:object|null, fingerprint:string|null}>}
 */
export async function verifyBundle(buf, expectedFingerprint = null) {
  const r = { ok: true, errors: [], warnings: [], manifest: null, fingerprint: null };
  const fail = (m) => { r.ok = false; r.errors.push(m); };

  let entries;
  try { entries = listZip(buf); } catch (e) { fail(`cannot open bundle: ${e.message}`); return r; }

  const names = entries.map((e) => e.name);
  if (new Set(names).size !== names.length) { fail("bundle contains duplicate entries"); return r; }
  for (const n of names) {
    try { safeName(n); } catch (e) { fail(e.message); return r; }
  }
  for (const req of [MANIFEST, SIGNATURE, SIGNER]) if (!names.includes(req)) fail(`bundle is missing ${req}`);
  if (!r.ok) return r;

  const byName = Object.fromEntries(entries.map((e) => [e.name, e]));
  const body = await readEntry(buf, byName[MANIFEST]);
  let signature, key, raw;
  try {
    signature = b64decode(new TextDecoder().decode(await readEntry(buf, byName[SIGNATURE])));
    const der = pemToDer(new TextDecoder().decode(await readEntry(buf, byName[SIGNER])));
    key = await crypto.subtle.importKey("spki", der, { name: "Ed25519" }, true, ["verify"]);
    raw = new Uint8Array(await crypto.subtle.exportKey("raw", key));
  } catch (e) {
    fail(`signature or key is malformed: ${e.message}`);
    return r;
  }

  r.fingerprint = await fingerprintFromRaw(raw);
  const good = await crypto.subtle.verify({ name: "Ed25519" }, key, signature, body);
  if (!good) { fail("signature does not match the manifest: the manifest was changed after signing"); return r; }

  let manifest;
  try { manifest = JSON.parse(new TextDecoder().decode(body)); } catch { fail("manifest is not valid JSON"); return r; }
  r.manifest = manifest;

  if (manifest.format !== FORMAT) { fail(`unknown bundle format '${manifest.format}'`); return r; }
  if ((manifest.signer || {}).key_fingerprint !== r.fingerprint) fail("manifest names a different key from the one that signed it");

  const listed = new Map((manifest.files || []).map((e) => [e.path, e]));
  const present = new Set(names.filter((n) => !RESERVED.has(n) && !n.endsWith("/")));
  for (const m of [...listed.keys()].filter((n) => !present.has(n)).sort()) fail(`file listed in manifest is missing: ${m}`);
  for (const x of [...present].filter((n) => !listed.has(n)).sort()) fail(`file in bundle is not in the manifest (added after signing?): ${x}`);
  for (const n of [...listed.keys()].filter((k) => present.has(k)).sort()) {
    const data = await readEntry(buf, byName[n]);
    const e = listed.get(n);
    if ((await sha256Hex(data)) !== e.sha256 || data.length !== e.bytes) fail(`file was changed after signing: ${n}`);
  }

  const loc = checkLocation(manifest.location ?? null, manifest.declared_area_ha ?? null);
  loc.errors.forEach(fail);
  r.warnings.push(...loc.warnings);

  if (expectedFingerprint) {
    if (expectedFingerprint.replaceAll(":", "").toLowerCase() !== r.fingerprint.replaceAll(":", "")) {
      fail(`signed by key ${r.fingerprint}, not the expected ${expectedFingerprint}`);
    }
  } else {
    r.warnings.push("signer not confirmed: compare the key fingerprint with one you got from the signer directly");
  }
  return r;
}

export async function ed25519Supported() {
  try {
    await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
    return true;
  } catch {
    return false;
  }
}
