// API للتحقق من كيات التفعيل — Node.js بدون أي مكتبات خارجية (built-in modules only)
// تشغيل: node server.js
// يسمع على PORT (افتراضي 3000)

const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = process.env.PORT || 3000;
const DB_FILE = path.join(__dirname, "keys.json");
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "admin123"; // غيّره قبل النشر!
const SECRET = process.env.SECRET || crypto.randomBytes(32).toString("hex"); // لتوقيع توكن الأدمن

// ---------- تخزين بسيط بملف JSON ----------
function loadDB() {
  if (!fs.existsSync(DB_FILE)) return { keys: [] };
  try { return JSON.parse(fs.readFileSync(DB_FILE, "utf8")); }
  catch (e) { return { keys: [] }; }
}
function saveDB(db) {
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
}

// ---------- أدوات مساعدة ----------
function genKey() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = crypto.randomBytes(16);
  let out = "";
  for (let i = 0; i < 16; i++) {
    out += chars[bytes[i] % chars.length];
    if (i % 4 === 3 && i < 15) out += "-";
  }
  return out;
}

function signToken(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = crypto.createHmac("sha256", SECRET).update(body).digest("base64url");
  return body + "." + sig;
}
function verifyToken(token) {
  if (!token || typeof token !== "string" || !token.includes(".")) return null;
  const [body, sig] = token.split(".");
  const expected = crypto.createHmac("sha256", SECRET).update(body).digest("base64url");
  if (sig !== expected) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    if (payload.exp && Date.now() > payload.exp) return null;
    return payload;
  } catch (e) { return null; }
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = "";
    req.on("data", chunk => {
      data += chunk;
      if (data.length > 1e6) req.destroy(); // حماية بسيطة من طلبات ضخمة
    });
    req.on("end", () => {
      if (!data) return resolve({});
      try { resolve(JSON.parse(data)); }
      catch (e) { reject(new Error("invalid_json")); }
    });
    req.on("error", reject);
  });
}

function send(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS"
  });
  res.end(body);
}

function requireAdmin(req) {
  const auth = req.headers["authorization"] || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : null;
  const payload = verifyToken(token);
  return payload && payload.role === "admin";
}

// بسيط: يحد عدد محاولات التحقق لكل IP عشان يصعب التخمين العشوائي للكيات
const attempts = new Map(); // ip -> {count, resetAt}
function rateLimited(ip) {
  const now = Date.now();
  const a = attempts.get(ip);
  if (!a || now > a.resetAt) {
    attempts.set(ip, { count: 1, resetAt: now + 60000 });
    return false;
  }
  a.count++;
  return a.count > 20; // 20 محاولة كل دقيقة لكل IP
}

// ---------- الراوتس ----------
const routes = {
  "POST /admin/login": async (req, res, body) => {
    if (body.password !== ADMIN_PASSWORD) return send(res, 401, { ok: false, error: "wrong_password" });
    const token = signToken({ role: "admin", exp: Date.now() + 1000 * 60 * 60 * 12 }); // صالح 12 ساعة
    send(res, 200, { ok: true, token });
  },

  "POST /admin/generate": async (req, res, body) => {
    if (!requireAdmin(req)) return send(res, 401, { ok: false, error: "unauthorized" });
    const durationMs = Number(body.durationMs);
    const count = Math.min(Math.max(Number(body.count) || 1, 1), 50);
    if (!durationMs || durationMs <= 0) return send(res, 400, { ok: false, error: "invalid_duration" });
    const db = loadDB();
    const created = [];
    for (let i = 0; i < count; i++) {
      const k = { key: genKey(), durationMs, createdAt: Date.now(), activatedAt: null, hwid: null };
      db.keys.unshift(k);
      created.push(k);
    }
    saveDB(db);
    send(res, 200, { ok: true, created });
  },

  "GET /admin/keys": async (req, res) => {
    if (!requireAdmin(req)) return send(res, 401, { ok: false, error: "unauthorized" });
    const db = loadDB();
    send(res, 200, { ok: true, keys: db.keys });
  },

  "DELETE /admin/keys": async (req, res, body) => {
    if (!requireAdmin(req)) return send(res, 401, { ok: false, error: "unauthorized" });
    const db = loadDB();
    const before = db.keys.length;
    db.keys = db.keys.filter(k => k.key !== body.key);
    saveDB(db);
    send(res, 200, { ok: true, removed: before - db.keys.length });
  },

  // هذا المسار يناديه اللودر نفسه عند تسجيل الدخول بالكي
  "POST /check": async (req, res, body, ip) => {
    if (rateLimited(ip)) return send(res, 429, { ok: false, error: "too_many_requests" });
    const key = String(body.key || "").trim().toUpperCase();
    const hwid = body.hwid ? String(body.hwid) : null;
    if (!key) return send(res, 400, { ok: false, error: "missing_key" });

    const db = loadDB();
    const k = db.keys.find(x => x.key === key);
    if (!k) return send(res, 200, { ok: false, status: "invalid" });

    if (!k.activatedAt) {
      k.activatedAt = Date.now();
      if (hwid) k.hwid = hwid; // أول جهاز يسجل فيه الكي يرتبط فيه (اختياري)
      saveDB(db);
    } else if (k.hwid && hwid && k.hwid !== hwid) {
      // الكي مفعّل على جهاز ثاني
      return send(res, 200, { ok: false, status: "wrong_device" });
    }

    const remaining = k.activatedAt + k.durationMs - Date.now();
    if (remaining <= 0) return send(res, 200, { ok: false, status: "expired", message: "لقد انتهاء الوقت" });

    send(res, 200, { ok: true, status: "active", remainingMs: remaining });
  }
};

const server = http.createServer(async (req, res) => {
  if (req.method === "OPTIONS") return send(res, 204, {});
  const ip = req.socket.remoteAddress || "unknown";
  const url = new URL(req.url, "http://x");
  let routeKey = req.method + " " + url.pathname;

  // DELETE /admin/keys يتعامل بدون باراميتر إضافي بالمسار (الكي يجي بالـ body)
  const handler = routes[routeKey];
  if (!handler) return send(res, 404, { ok: false, error: "not_found" });

  try {
    const body = (req.method === "POST" || req.method === "DELETE") ? await readBody(req) : {};
    await handler(req, res, body, ip);
  } catch (e) {
    send(res, 400, { ok: false, error: "bad_request" });
  }
});

server.listen(PORT, () => {
  console.log("Keys API listening on port " + PORT);
  console.log("Admin password: " + (process.env.ADMIN_PASSWORD ? "(من متغير البيئة)" : ADMIN_PASSWORD + " -- غيّره بمتغير البيئة ADMIN_PASSWORD"));
});
app.get('/', (req, res) => {
  res.json({ ok: true, message: 'Server is running' });
});
