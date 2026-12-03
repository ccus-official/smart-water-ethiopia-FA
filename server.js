"use strict";
/* Smart Water Ethiopia — server (Node >= 18, no npm dependencies).
   Run:  ADMIN_PIN=yourpin SECRET=longrandom node server.js
   Serves ./public (index.html, admin.html) and the /api on the SAME origin. */
const http = require("http"), fs = require("fs"), path = require("path"), crypto = require("crypto");

const PORT = +process.env.PORT || 8080;
const DATA = process.env.DATA_DIR || path.join(__dirname, "data");
const PUB = path.join(__dirname, "public");
const SECRET = process.env.SECRET || crypto.randomBytes(32).toString("hex"); // set SECRET in production
const ADMIN_USER = process.env.ADMIN_USER || "admin", ADMIN_PIN = process.env.ADMIN_PIN || "1234";
const DEV_ECHO_OTP = process.env.DEV_ECHO_OTP === "1"; // NEVER in production
const RATE = 25, PENALTY = 50, MAX_DAY = 26, GEO_M = 100, GPS_ACC_M = 100, SPIKE = 3, DIGITS = 5;
const CHALLENGE_TTL = 6 * 3600e3, OTP_TTL = 5 * 60e3, TOKEN_TTL = 12 * 3600e3;
if (ADMIN_PIN === "1234") console.warn("WARNING: default ADMIN_PIN in use. Set ADMIN_PIN.");

/* ---------- storage (JSON file; swap for PostgreSQL/SQLite later) ---------- */
fs.mkdirSync(path.join(DATA, "photos"), { recursive: true });
const DBF = path.join(DATA, "db.json");
const SEED = {
  "WM-10001": { meterNumber: "WM-10001", customerCode: "C-001", fullName: "Abdi Tolera", gandaa: "Adaamaa", specificArea: "Kebele 03", phone: "0911000001", sizeInch: "1/2", customerType: "Private", meterStatus: "F", previousReading: 120, avgUsage: 12, lat: 8.54, lng: 39.27, billing: { totalDueBirr: 0, unpaidMonths: 0 } },
  "WM-10002": { meterNumber: "WM-10002", customerCode: "C-002", fullName: "Meseret Kebede", gandaa: "Adaamaa", specificArea: "Kebele 05", phone: "0911000002", sizeInch: "3/4", customerType: "Commercial", meterStatus: "F", previousReading: 99990, avgUsage: 30, lat: 8.55, lng: 39.28, billing: { totalDueBirr: 100, unpaidMonths: 1 } }
};
let db; try { db = JSON.parse(fs.readFileSync(DBF, "utf8")); } catch { db = { customers: SEED, readings: {}, history: [], hashes: {}, audit: [] }; }
function persist() { const tmp = DBF + ".tmp"; fs.writeFileSync(tmp, JSON.stringify(db)); fs.renameSync(tmp, DBF); }
persist();
const audit = (who, action, detail) => { db.audit.push({ at: new Date().toISOString(), who, action, detail }); if (db.audit.length > 5000) db.audit.shift(); };

/* ---------- crypto helpers ---------- */
const sha256 = b => crypto.createHash("sha256").update(b).digest("hex");
const hmac = s => crypto.createHmac("sha256", SECRET).update(s).digest("base64url");
const sign = o => { const p = Buffer.from(JSON.stringify({ ...o, exp: Date.now() + TOKEN_TTL })).toString("base64url"); return p + "." + hmac(p); };
function verify(tok) {
  if (!tok || typeof tok !== "string") return null;
  const [p, sig] = tok.split("."); if (!p || !sig) return null;
  const a = Buffer.from(hmac(p)), b = Buffer.from(sig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try { const o = JSON.parse(Buffer.from(p, "base64url").toString()); return o.exp > Date.now() ? o : null; } catch { return null; }
}
const safeEq = (x, y) => { const a = crypto.createHash("sha256").update(String(x)).digest(), b = crypto.createHash("sha256").update(String(y)).digest(); return crypto.timingSafeEqual(a, b); };

/* ---------- Ethiopian calendar (same logic as the client) ---------- */
function ethInfo(d) {
  const p = Object.fromEntries(new Intl.DateTimeFormat("en-US-u-ca-ethiopic", { day: "numeric", month: "numeric", year: "numeric", timeZone: "Africa/Addis_Ababa" }).formatToParts(d).filter(x => x.type !== "literal").map(x => [x.type, x.value]));
  const etYear = parseInt(p.year, 10), etMonth = parseInt(p.month, 10), etDay = parseInt(p.day, 10);
  return { etYear, etMonth, etDay, cycleKey: etYear + "-" + etMonth };
}
function distM(a, b, c, d) { const R = 6371000, r = x => x * Math.PI / 180, h = Math.sin(r(c - a) / 2) ** 2 + Math.cos(r(a)) * Math.cos(r(c)) * Math.sin(r(d - b) / 2) ** 2; return 2 * R * Math.asin(Math.sqrt(h)); }
function usageOf(curr, prev) {
  const max = 10 ** DIGITS;
  if (!Number.isInteger(curr) || curr < 0 || curr >= max) return null;
  if (curr >= prev) return { usage: curr - prev, rollover: false };
  if (prev >= max * 0.9 && curr <= max * 0.1) return { usage: max - prev + curr, rollover: true };
  return null;
}

/* ---------- small infra: rate limit, OTP, challenges ---------- */
const hits = new Map();
function limited(key, max, ms) { const n = Date.now(), h = hits.get(key); if (!h || h.reset < n) { hits.set(key, { n: 1, reset: n + ms }); return false; } return ++h.n > max; }
const otps = new Map(), challenges = new Map();
async function sendSms(phone, msg) {
  if (process.env.SMS_WEBHOOK) { try { await fetch(process.env.SMS_WEBHOOK, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ to: phone, text: msg }) }); } catch (e) { console.error("SMS failed", e.message); } }
  else console.log(`[SMS-DEV] to ${phone.slice(0, 4)}***: ${DEV_ECHO_OTP ? msg : "(set SMS_WEBHOOK to send real SMS)"}`);
}

/* ---------- http helpers ---------- */
const send = (res, code, obj) => { res.writeHead(code, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }); res.end(JSON.stringify(obj)); };
const fail = (res, code, error, message) => send(res, code, { error, message: message || error });
function readBody(req, max = 2.5e6) {
  return new Promise((resolve, reject) => {
    let n = 0; const chunks = [];
    req.on("data", c => { n += c.length; if (n > max) { reject(new Error("TOO_BIG")); req.destroy(); } else chunks.push(c); });
    req.on("end", () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString() || "{}")); } catch { reject(new Error("BAD_JSON")); } });
    req.on("error", reject);
  });
}
const authOf = (req, url, allowQuery) => verify((req.headers.authorization || "").replace(/^Bearer /, "") || (allowQuery ? url.searchParams.get("t") : ""));
const pubCustomer = c => ({ meterNumber: c.meterNumber, customerCode: c.customerCode, fullName: c.fullName, gandaa: c.gandaa, specificArea: c.specificArea, sizeInch: c.sizeInch, customerType: c.customerType, meterStatus: c.meterStatus, previousReading: c.previousReading, billing: c.billing }); // no phone, no GPS

function effectivePrev(c, eth) {
  const last = db.readings[c.meterNumber];
  return last && last.cycleKey !== eth.cycleKey && last.status !== "Rejected" ? last.currentReading : c.previousReading;
}

/* ---------- customer: submit reading ---------- */
async function submitReading(req, res, auth, ip) {
  if (limited("sub:" + auth.m, 20, 3600e3)) return fail(res, 429, "RATE_LIMIT");
  let b; try { b = await readBody(req); } catch (e) { return fail(res, 400, e.message); }
  const c = db.customers[auth.m]; if (!c) return fail(res, 404, "NO_CUSTOMER");
  const now = new Date(), eth = ethInfo(now); // SERVER clock only; client time is ignored
  if (eth.etDay > MAX_DAY) return fail(res, 403, "PAST_DAY", `Submission closed after day ${MAX_DAY} (today is day ${eth.etDay}).`);
  const cur = db.readings[c.meterNumber];
  if (cur && cur.cycleKey === eth.cycleKey && cur.status !== "Rejected") return fail(res, 409, "ALREADY_SUBMITTED");

  const ch = challenges.get(c.meterNumber);
  if (!ch || ch.used || ch.exp < Date.now() || ch.code !== String(b.challenge)) return fail(res, 403, "BAD_CHALLENGE", "Challenge code is wrong, used or expired. Reopen the meter and retry.");

  const m = /^data:image\/jpeg;base64,([A-Za-z0-9+/=]+)$/.exec(b.photoUrl || "");
  if (!m) return fail(res, 400, "NO_PHOTO");
  const buf = Buffer.from(m[1], "base64");
  if (buf.length < 5000 || buf.length > 1.8e6 || buf[0] !== 0xff || buf[1] !== 0xd8) return fail(res, 400, "BAD_PHOTO");
  const hash = sha256(buf); // authoritative hash of the actual bytes
  if (db.hashes[hash]) return fail(res, 409, "DUP_PHOTO", "This photo was already used.");

  const prev = effectivePrev(c, eth), curr = Number(b.currentReading), u = usageOf(curr, prev);
  if (!u) return fail(res, 400, "BAD_READING", `Reading must be a whole number >= ${prev} (or a valid rollover).`);

  const g = b.gps, flags = [];
  if (!g || !Number.isFinite(g.lat) || !Number.isFinite(g.lng)) return fail(res, 403, "NO_GPS", "GPS is required.");
  if (c.lat != null && c.lng != null) {
    const d = Math.round(distM(g.lat, g.lng, c.lat, c.lng));
    if (d > GEO_M) return fail(res, 403, "GPS_FAR", `You are ${d} m from the meter (limit ${GEO_M} m).`);
  } else flags.push("NO_METER_LOCATION");
  if (!(g.acc <= GPS_ACC_M)) flags.push("LOW_GPS_ACCURACY");
  if (u.rollover) flags.push("ROLLOVER");
  if (c.avgUsage > 0 && u.usage > c.avgUsage * SPIKE) flags.push("USAGE_SPIKE");
  if (b.source === "file") flags.push("FILE_PHOTO");
  const ocr = b.ocrReading != null ? String(b.ocrReading).replace(/\D/g, "").slice(0, 8) : null;
  const ocrMismatch = ocr != null && ocr !== "" && Number(ocr) !== curr;
  if (ocrMismatch) flags.push("OCR_MISMATCH");

  const unpaid = Math.max(0, Number(c.billing?.unpaidMonths) || 0), penalty = unpaid * PENALTY;
  const monthBirr = Math.max(0, Number(c.billing?.totalDueBirr) || 0) + u.usage * RATE + penalty;
  const photoFile = hash + ".jpg";
  fs.writeFileSync(path.join(DATA, "photos", photoFile), buf);

  if (cur) { db.history.push(cur); }
  const rec = { meterNumber: c.meterNumber, cycleKey: eth.cycleKey, etDay: eth.etDay, previousReading: prev, currentReading: curr, usageM3: u.usage, rollover: u.rollover,
    monthBirr, unpaidMonths: unpaid, penaltyBirr: penalty, challenge: ch.code, challengeIssuedAt: new Date(ch.issued).toISOString(), source: b.source === "file" ? "file" : "camera",
    ocrReading: ocr, ocrMismatch, gps: { lat: g.lat, lng: g.lng, acc: g.acc }, photoSha256: hash, photoFile,
    capturedAtServerClock: now.toISOString(), submittedAt: now.toISOString(), needsReview: flags.length > 0 && flags.some(f => f !== "NO_METER_LOCATION" || true), flags, status: "Pending", ip };
  rec.needsReview = flags.length > 0;
  db.readings[c.meterNumber] = rec; db.hashes[hash] = c.meterNumber; ch.used = true;
  audit("customer:" + c.meterNumber, "SUBMIT", { curr, flags });
  persist();
  const { photoFile: _pf, ip: _ip, ...pub } = rec;
  send(res, 200, { ok: true, reading: pub });
}

/* ---------- router ---------- */
const MIME = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".png": "image/png", ".ico": "image/x-icon", ".json": "application/json" };
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://x"), ip = req.socket.remoteAddress || "?";
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "camera=(self), geolocation=(self)");
  try {
    if (url.pathname === "/api/ping") return send(res, 200, { ok: true });

    if (url.pathname === "/api/customers" && req.method === "GET") return send(res, 200, Object.values(db.customers).map(pubCustomer));

    if (url.pathname === "/api/otp/request" && req.method === "POST") {
      if (limited("otpq:" + ip, 10, 900e3)) return fail(res, 429, "RATE_LIMIT");
      const { meter } = await readBody(req), c = db.customers[String(meter || "").toUpperCase()];
      if (c && !limited("otpm:" + c.meterNumber, 5, 900e3)) {
        const code = String(crypto.randomInt(100000, 1000000));
        otps.set(c.meterNumber, { h: sha256(code + SECRET), exp: Date.now() + OTP_TTL, tries: 0 });
        await sendSms(c.phone, `Smart Water code: ${code}`);
        return send(res, 200, DEV_ECHO_OTP ? { ok: true, devOtp: code } : { ok: true });
      }
      return send(res, 200, { ok: true }); // same answer either way (no customer enumeration)
    }
    if (url.pathname === "/api/otp/verify" && req.method === "POST") {
      if (limited("otpv:" + ip, 20, 900e3)) return fail(res, 429, "RATE_LIMIT");
      const { meter, otp } = await readBody(req), key = String(meter || "").toUpperCase(), o = otps.get(key);
      if (!o || o.exp < Date.now() || ++o.tries > 5 || !safeEq(sha256(String(otp) + SECRET), o.h)) return fail(res, 401, "BAD_OTP");
      otps.delete(key);
      audit("customer:" + key, "LOGIN", {}); persist();
      return send(res, 200, { token: sign({ role: "customer", m: key }) });
    }

    if (url.pathname === "/api/time" && req.method === "GET") {
      const a = authOf(req, url); if (!a || a.role !== "customer") return fail(res, 401, "UNAUTHORIZED");
      let ch = challenges.get(a.m);
      if (!ch || ch.used || ch.exp < Date.now()) { ch = { code: String(crypto.randomInt(1000, 10000)), issued: Date.now(), exp: Date.now() + CHALLENGE_TTL, used: false }; challenges.set(a.m, ch); }
      return send(res, 200, { now: new Date().toISOString(), challenge: ch.code });
    }
    if (url.pathname === "/api/readings" && req.method === "POST") {
      const a = authOf(req, url); if (!a || a.role !== "customer") return fail(res, 401, "UNAUTHORIZED");
      return submitReading(req, res, a, ip);
    }

    /* ----- admin ----- */
    if (url.pathname === "/api/admin/login" && req.method === "POST") {
      if (limited("adm:" + ip, 8, 900e3)) return fail(res, 429, "RATE_LIMIT");
      const { user, pin } = await readBody(req);
      if (!safeEq(user, ADMIN_USER) || !safeEq(pin, ADMIN_PIN)) { audit("?", "ADMIN_LOGIN_FAIL", { ip }); persist(); return fail(res, 401, "BAD_LOGIN"); }
      audit(ADMIN_USER, "ADMIN_LOGIN", { ip }); persist();
      return send(res, 200, { token: sign({ role: "admin", u: ADMIN_USER }) });
    }
    if (url.pathname.startsWith("/api/admin/")) {
      const a = authOf(req, url, url.pathname.startsWith("/api/admin/photo/"));
      if (!a || a.role !== "admin") return fail(res, 401, "UNAUTHORIZED");
      if (url.pathname === "/api/admin/data" && req.method === "GET") {
        const readings = {};
        for (const [k, r] of Object.entries(db.readings)) { const { photoFile, ip: _ip, ...rest } = r; readings[k] = { ...rest, photoUrl: "/api/admin/photo/" + r.photoSha256 }; }
        return send(res, 200, { customers: db.customers, readings });
      }
      const ph = /^\/api\/admin\/photo\/([a-f0-9]{64})$/.exec(url.pathname);
      if (ph && req.method === "GET") {
        const f = path.join(DATA, "photos", ph[1] + ".jpg");
        if (!fs.existsSync(f)) return fail(res, 404, "NOT_FOUND");
        res.writeHead(200, { "Content-Type": "image/jpeg", "Cache-Control": "private, max-age=3600" }); return fs.createReadStream(f).pipe(res);
      }
      if (url.pathname === "/api/admin/decision" && req.method === "POST") {
        const { meter, status } = await readBody(req), r = db.readings[meter], c = db.customers[meter];
        if (!r || !c || r.status !== "Pending" || !["Approved", "Rejected"].includes(status)) return fail(res, 400, "BAD_REQUEST");
        r.status = status; r[status === "Approved" ? "approvedAt" : "rejectedAt"] = new Date().toISOString();
        if (status === "Approved") c.previousReading = r.currentReading;
        audit(a.u, status.toUpperCase(), { meter, reading: r.currentReading }); persist();
        return send(res, 200, { ok: true });
      }
      if (url.pathname === "/api/admin/customers" && req.method === "POST") {
        const b = await readBody(req), id = String(b.meterNumber || "").trim().toUpperCase();
        if (!id || !b.fullName || !b.phone || !b.customerCode) return fail(res, 400, "MISSING_FIELDS");
        const old = db.customers[id] || { billing: { totalDueBirr: 0, unpaidMonths: 0 } };
        const num = v => (v === "" || v == null ? null : Number(v));
        db.customers[id] = { ...old, meterNumber: id, customerCode: String(b.customerCode), fullName: String(b.fullName), gandaa: String(b.gandaa || ""), specificArea: String(b.specificArea || ""), phone: String(b.phone), sizeInch: String(b.sizeInch || "1/2"), customerType: String(b.customerType || "Private"), meterStatus: String(b.meterStatus || "F"), previousReading: Math.max(0, Math.trunc(Number(b.previousReading) || 0)), lat: num(b.lat), lng: num(b.lng), avgUsage: num(b.avgUsage) };
        audit(a.u, "CUSTOMER_UPSERT", { id }); persist();
        return send(res, 200, { ok: true });
      }
      if (url.pathname === "/api/admin/audit" && req.method === "GET") return send(res, 200, db.audit.slice(-500));
      return fail(res, 404, "NOT_FOUND");
    }

    /* ----- static files ----- */
    if (req.method === "GET") {
      const rel = url.pathname === "/" ? "/index.html" : url.pathname, f = path.normalize(path.join(PUB, rel));
      if (!f.startsWith(PUB + path.sep) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { res.writeHead(404); return res.end("Not found"); }
      res.writeHead(200, { "Content-Type": MIME[path.extname(f)] || "application/octet-stream" }); return fs.createReadStream(f).pipe(res);
    }
    res.writeHead(405); res.end();
  } catch (e) { console.error(e); if (!res.headersSent) fail(res, 500, "SERVER_ERROR"); }
});
server.listen(PORT, () => console.log(`Smart Water Ethiopia on http://localhost:${PORT}  (use HTTPS in production: reverse proxy / hosting)`));
