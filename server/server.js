// Бэкенд дискотеки: принимает песни кусками, хранит заявки в SQLite, файлы на диске.
// Запуск: DATA_DIR=/srv/disco/data ADMIN_PASSWORD=... SECRET=... PUBLIC_URL=https://bratoyd.fun node server.js
// Caddy на том же домене раздаёт страницы сайта и файлы из DATA_DIR/files (server/Caddyfile)
const http = require("node:http");
const fs = require("node:fs");
const net = require("node:net");
const path = require("node:path");
const crypto = require("node:crypto");
const {DatabaseSync} = require("node:sqlite");

const MB = 1024 * 1024;
const AUDIO = /\.(mp3|wav|ogg|oga|opus|m4a|aac|flac|wma|webm)$/i;
const STATUSES = [null, "ok", "no", "maybe"];

class HttpError extends Error {
  constructor(status, message, extra) { super(message); this.status = status; this.extra = extra; }
}
const fail = (status, message, extra) => { throw new HttpError(status, message, extra); };
const str = (v, max = 300) => String(v ?? "").trim().slice(0, max);

// IP клиента за прокси (nginx → Caddy → бэкенд): X-Forwarded-For содержит цепочку,
// где слева может быть подделанное значение, а справа — адреса прокси. Берём
// последний публичный адрес в цепочке; если публичных нет (локальные тесты) — крайний правый.
function normalizeIp(s) {
  s = String(s || "").trim();
  if (s.startsWith("::ffff:")) s = s.slice(7);
  if (s.startsWith("[") && s.includes("]")) s = s.slice(1, s.indexOf("]"));
  return s;
}
function isPrivateIp(ip) {
  if (net.isIPv4(ip)) return /^(0\.|10\.|127\.|169\.254\.|192\.168\.|100\.(6[4-9]|[7-9]\d|1[0-1]\d|12[0-7])\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);
  const low = ip.toLowerCase();
  return ip === "::1" || ip === "::" || /^f[cd]/.test(low) || /^fe[89ab]/.test(low);
}
function pickClientIp(req) {
  const hops = String(req.headers["x-forwarded-for"] || "").split(",").map(s => normalizeIp(s)).filter(Boolean);
  for (let i = hops.length - 1; i >= 0; i--) if (net.isIP(hops[i]) && !isPrivateIp(hops[i])) return hops[i];
  const real = normalizeIp(req.headers["x-real-ip"]);
  if (net.isIP(real) && !isPrivateIp(real)) return real;
  if (hops.length) return hops[hops.length - 1];
  return normalizeIp(req.socket.remoteAddress || "");
}

function send(res, status, data) {
  res.writeHead(status, {"Content-Type": "application/json; charset=utf-8"});
  res.end(JSON.stringify(data));
}

// Читает тело целиком, но не больше limit байт
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const parts = [];
    let size = 0;
    req.on("data", c => {
      size += c.length;
      if (size > limit) { req.removeAllListeners("data"); req.resume(); reject(new HttpError(400, "Слишком большой кусок данных")); }
      else parts.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(parts)));
    req.on("error", reject);
    req.on("aborted", () => reject(new HttpError(400, "Загрузка прервана")));
  });
}

async function readJson(req) {
  let v;
  try { v = JSON.parse((await readBody(req, MB)).toString("utf8")); }
  catch (e) { throw e instanceof HttpError ? e : new HttpError(400, "Неверные данные"); }
  if (!v || typeof v !== "object" || Array.isArray(v)) throw new HttpError(400, "Неверные данные");
  return v;
}

// В songs лежит JSON [{title, author, when, file, filename}], file — имя в DATA_DIR/files
function openDb(dataDir) {
  fs.mkdirSync(path.join(dataDir, "tmp"), {recursive: true});
  fs.mkdirSync(path.join(dataDir, "files"), {recursive: true});
  const db = new DatabaseSync(path.join(dataDir, "disco.db"));
  db.exec(`
    create table if not exists requests (id text primary key, created_at text not null, grade text, note text,
      songs text not null, banned text not null, status text);
    create table if not exists uploads (id text primary key, name text not null, size integer not null, created_at integer not null);
    create table if not exists admins (id text primary key, name text not null, pass text not null, created_at text not null,
      primary_admin integer not null default 0);
    create table if not exists request_history (id text primary key, request_id text not null, admin_id text not null,
      admin_name text not null, action text not null, old_value text, new_value text, created_at text not null);
    create table if not exists messages (id text primary key, request_id text, admin_id text not null,
      admin_name text not null, text text not null, created_at text not null);
    create table if not exists settings (key text primary key, value text not null);
    create table if not exists dividers (id text primary key, label text not null, anchor_id text,
      anchor_created_at text not null, created_at text not null);
    create table if not exists ip_bans (ip text primary key, until integer not null default 0,
      strikes integer not null default 0, first_strike integer not null, updated_at integer not null);
    create index if not exists idx_history_request on request_history (request_id, created_at);
    create index if not exists idx_messages_request on messages (request_id, created_at);`);
  return db;
}

// Пароли админов храним только в виде scrypt-хеша с солью
function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(String(password), salt, 32);
  return "scrypt$" + salt.toString("hex") + "$" + hash.toString("hex");
}
function verifyPassword(password, stored) {
  const [alg, saltHex, hashHex] = String(stored || "").split("$");
  if (alg !== "scrypt" || !saltHex || !hashHex) return false;
  const expected = Buffer.from(hashHex, "hex");
  if (!expected.length) return false;
  const actual = crypto.scryptSync(String(password), Buffer.from(saltHex, "hex"), expected.length);
  return crypto.timingSafeEqual(expected, actual);
}

function createApp(opts) {
  const cfg = {
    maxFile: 200 * MB, chunkMax: 16 * MB, minFree: 1024 * MB, uploadTtl: 2 * 3600e3, tokenTtl: 30 * 24 * 3600e3,
    maxPendingBytes: 1500 * MB, maxPendingCount: 300, maxUploadsPerIp: 60, uploadWindow: 10 * 60e3,
    submitCooldown: 10e3, submitBanAfter: 5, submitStrikeWindow: 10 * 60e3, submitBanMs: 60 * 60e3, ...opts
  };
  const tmpDir = path.join(cfg.dataDir, "tmp"), filesDir = path.join(cfg.dataDir, "files");
  const db = openDb(cfg.dataDir);
  const q = {
    addUpload: db.prepare("insert into uploads (id, name, size, created_at) values (?, ?, ?, ?)"),
    getUpload: db.prepare("select * from uploads where id = ?"),
    dropUpload: db.prepare("delete from uploads where id = ?"),
    oldUploads: db.prepare("select id from uploads where created_at < ?"),
    sumUploads: db.prepare("select coalesce(sum(size), 0) as total, count(*) as count from uploads"),
    addRequest: db.prepare("insert into requests (id, created_at, grade, note, songs, banned) values (?, ?, ?, ?, ?, ?)"),
    listRequests: db.prepare("select * from requests order by created_at desc, rowid desc"),
    getRequest: db.prepare("select * from requests where id = ?"),
    setStatus: db.prepare("update requests set status = ? where id = ?"),
    setSongs: db.prepare("update requests set songs = ? where id = ?"),
    dropRequest: db.prepare("delete from requests where id = ?"),
    listDividers: db.prepare("select * from dividers order by created_at, rowid"),
    addDivider: db.prepare("insert into dividers (id, label, anchor_id, anchor_created_at, created_at) values (?, ?, ?, ?, ?)"),
    dropDivider: db.prepare("delete from dividers where id = ?"),
    listAdmins: db.prepare("select id, name, pass, primary_admin from admins order by primary_admin desc, created_at"),
    getAdmin: db.prepare("select * from admins where id = ?"),
    addAdmin: db.prepare("insert into admins (id, name, pass, created_at, primary_admin) values (?, ?, ?, ?, 0)"),
    dropAdmin: db.prepare("delete from admins where id = ? and primary_admin = 0"),
    setAdminName: db.prepare("update admins set name = ? where id = ?"),
    setAdminPass: db.prepare("update admins set pass = ? where id = ?"),
    upsertPrimary: db.prepare(`insert into admins (id, name, pass, created_at, primary_admin)
      values ('primary', ?, ?, ?, 1)
      on conflict(id) do update set name = excluded.name, pass = excluded.pass, primary_admin = 1`),
    addHistory: db.prepare("insert into request_history (id, request_id, admin_id, admin_name, action, old_value, new_value, created_at) values (?, ?, ?, ?, ?, ?, ?, ?)"),
    listHistory: db.prepare("select * from request_history where request_id = ? order by created_at, rowid"),
    dropHistory: db.prepare("delete from request_history where request_id = ?"),
    addMessage: db.prepare("insert into messages (id, request_id, admin_id, admin_name, text, created_at) values (?, ?, ?, ?, ?, ?)"),
    listGeneralMessages: db.prepare("select * from messages where request_id is null order by created_at, rowid"),
    listRequestMessages: db.prepare("select * from messages where request_id = ? order by created_at, rowid"),
    dropMessages: db.prepare("delete from messages where request_id = ?"),
    getSetting: db.prepare("select value from settings where key = ?"),
    setSetting: db.prepare("insert into settings (key, value) values (?, ?) on conflict(key) do update set value = excluded.value"),
    getBan: db.prepare("select * from ip_bans where ip = ?"),
    setBan: db.prepare(`insert into ip_bans (ip, until, strikes, first_strike, updated_at) values (?, ?, ?, ?, ?)
      on conflict(ip) do update set until = excluded.until, strikes = excluded.strikes, first_strike = excluded.first_strike, updated_at = excluded.updated_at`),
    dropBan: db.prepare("delete from ip_bans where ip = ?"),
    listBans: db.prepare("select * from ip_bans where until > ? order by until desc"),
    pruneBans: db.prepare("delete from ip_bans where (until > 0 and until <= ?) or (until = 0 and updated_at < ?)"),
  };

  // Основной пароль всегда берём из ADMIN_PASSWORD, поэтому его можно сменить
  // на сервере и он не потеряется при перезапуске или деплое.
  q.upsertPrimary.run(str(cfg.primaryName, 50) || "Основной", hashPassword(cfg.adminPassword), new Date().toISOString());

  // В токене зашит id админа, чтобы знать, кто именно поставил отметку или написал в чат.
  const sign = (adminId, exp) => crypto.createHmac("sha256", cfg.secret).update(adminId + "." + exp).digest("base64url");
  function makeToken(adminId, exp) { return adminId + "." + exp + "." + sign(adminId, exp); }
  function requireAdmin(req) {
    const parts = (req.headers.authorization || "").replace(/^Bearer /, "").split(".");
    const [id, exp, sig] = parts;
    if (parts.length !== 3 || !id || !exp || !sig || !/^\d+$/.test(exp)) fail(401, "Нужно войти заново");
    const good = Buffer.byteLength(sig) === Buffer.byteLength(sign(id, exp)) && crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(sign(id, exp)));
    if (!good || !(Number(exp) > Date.now())) fail(401, "Нужно войти заново");
    const admin = q.getAdmin.get(id);
    if (!admin) fail(401, "Нужно войти заново");
    return {id: admin.id, name: admin.name, primary: !!admin.primary_admin};
  }
  // Управлять админами и включать тех.работы может только основной (главный) админ.
  function requirePrimary(req) {
    const admin = requireAdmin(req);
    if (!admin.primary) fail(403, "Это может делать только основной админ");
    return admin;
  }

  const failedLogins = new Map();
  const submitTimes = new Map();
  const uploadTimes = new Map();
  const lastSubmit = new Map();
  const clientIp = pickClientIp;
  // Чистим старые записи лимитов, чтобы подделанные IP не раздували память
  function pruneLimits(now) {
    if (submitTimes.size > 5000) for (const [k, times] of submitTimes) if (!times.length || now - times[times.length - 1] > 60e3) submitTimes.delete(k);
    if (uploadTimes.size > 5000) for (const [k, times] of uploadTimes) if (!times.length || now - times[times.length - 1] > cfg.uploadWindow) uploadTimes.delete(k);
    if (failedLogins.size > 5000) for (const [k, f] of failedLogins) if (!f || f.until < now) failedLogins.delete(k);
    if (lastSubmit.size > 5000) for (const [k, t] of lastSubmit) if (now - t > cfg.submitCooldown) lastSubmit.delete(k);
  }
  // Бан по IP за слишком частые заявки (храним в БД, чтобы не сбрасывался при перезапуске)
  function activeBan(ip, now = Date.now()) {
    const b = q.getBan.get(ip);
    return b && b.until > now ? b : null;
  }
  function assertNotBanned(req, now = Date.now()) {
    const b = activeBan(clientIp(req), now);
    if (!b) return;
    const sec = Math.max(1, Math.ceil((b.until - now) / 1000));
    fail(403, "Слишком частые заявки: доступ заблокирован ещё на " + Math.max(1, Math.ceil(sec / 60)) + " мин", {banned: true, retryAfter: sec});
  }
  function strikeIp(ip, now = Date.now()) {
    let b = q.getBan.get(ip);
    if (b && b.until > 0 && b.until <= now) { q.dropBan.run(ip); b = null; }
    if (b && b.until === 0 && now - b.updated_at > cfg.submitStrikeWindow) { q.dropBan.run(ip); b = null; }
    const strikes = (b ? b.strikes : 0) + 1;
    const first = b ? b.first_strike : now;
    if (strikes >= cfg.submitBanAfter) {
      const until = now + cfg.submitBanMs;
      q.setBan.run(ip, until, strikes, first, now);
      return {banned: true, until, strikes};
    }
    q.setBan.run(ip, 0, strikes, first, now);
    return {banned: false, until: 0, strikes};
  }
  function violation(req, now, leftSec) {
    const ip = clientIp(req);
    const s = strikeIp(ip, now);
    if (s.banned) {
      const sec = Math.ceil((s.until - now) / 1000);
      fail(403, "Слишком частые заявки: доступ заблокирован на " + Math.max(1, Math.ceil(sec / 60)) + " мин", {banned: true, retryAfter: sec});
    }
    fail(429, "Слишком часто: следующую заявку можно отправить через " + Math.max(1, leftSec) + " с" +
      (s.strikes >= cfg.submitBanAfter - 1 ? " (ещё одно нарушение — и доступ заблокируется)" : ""), {retryAfter: Math.max(1, leftSec), strikes: s.strikes});
  }

  const tmpPath = id => path.join(tmpDir, id);
  const fileUrl = file => file ? cfg.publicUrl + "/files/" + file : null;
  function uploadOf(id, status = 404) {
    const u = typeof id === "string" && q.getUpload.get(id);
    if (!u) fail(status, "Файл не найден, прикрепи его ещё раз");
    return u;
  }

  // Ручной режим тех.работ: админ включает его из панели, форма заказа при этом закрыта,
  // а публичный сайт показывает заглушку (см. /api/health).
  const isMaint = () => (q.getSetting.get("maintenance") || {}).value === "1";
  const notMaint = () => { if (isMaint()) fail(503, "Сайт на технических работах — заявки сейчас не принимаются, зайди позже"); };

  const routes = {
    "GET /api/health": async () => [200, {ok: true, maintenance: isMaint()}],
    "GET /api/admin/maintenance": async req => {
      requireAdmin(req);
      return [200, {enabled: isMaint()}];
    },
    "GET /api/bans": async req => {
      requireAdmin(req);
      const now = Date.now();
      q.pruneBans.run(now, now - cfg.submitStrikeWindow);
      return [200, q.listBans.all(now).map(b => ({ip: b.ip, until: b.until, strikes: b.strikes,
        retryAfter: Math.max(1, Math.ceil((b.until - now) / 1000))}))];
    },
    "DELETE /api/bans/:ip": async (req, ip) => {
      requirePrimary(req);
      if (!q.dropBan.run(ip).changes) fail(404, "Этого IP нет в списке блокировок");
      return [200, {ok: true}];
    },
    "POST /api/admin/maintenance": async req => {
      requirePrimary(req);
      const {enabled} = await readJson(req);
      if (typeof enabled !== "boolean") fail(400, "Неверное значение");
      q.setSetting.run("maintenance", enabled ? "1" : "0");
      return [200, {enabled}];
    },
    "POST /api/uploads": async req => {
      notMaint();
      assertNotBanned(req);
      const {name, size} = await readJson(req);
      if (typeof name !== "string" || !AUDIO.test(name)) fail(400, "Можно загружать только аудиофайлы");
      if (!Number.isSafeInteger(size) || size <= 0) fail(400, "Пустой файл");
      if (size > cfg.maxFile) fail(413, "Файл «" + name + "» больше " + Math.round(cfg.maxFile / MB) + " МБ");
      const ip = clientIp(req), now = Date.now();
      pruneLimits(now);
      const times = (uploadTimes.get(ip) || []).filter(t => now - t < cfg.uploadWindow);
      if (times.length >= cfg.maxUploadsPerIp) fail(429, "Слишком много загрузок подряд, попробуй чуть позже");
      // Общий лимит незавершённых загрузок: один человек не сможет забить диск сервера
      const pending = q.sumUploads.get();
      if (pending.total + size > cfg.maxPendingBytes || pending.count >= cfg.maxPendingCount)
        fail(507, "Сейчас слишком много загрузок на сервере, попробуй чуть позже");
      const st = fs.statfsSync(cfg.dataDir);
      if (st.bavail * st.bsize - size < cfg.minFree) fail(507, "На сервере закончилось место, напиши организатору");
      const id = crypto.randomUUID();
      fs.writeFileSync(tmpPath(id), "");
      q.addUpload.run(id, str(name, 200), size, now);
      times.push(now); uploadTimes.set(ip, times);
      return [201, {id}];
    },
    "GET /api/uploads/:id": async (req, id) => {
      const u = uploadOf(id);
      return [200, {offset: fs.statSync(tmpPath(u.id)).size, size: u.size}];
    },
    "PATCH /api/uploads/:id": async (req, id) => {
      notMaint();
      assertNotBanned(req);
      const u = uploadOf(id);
      const offset = Number(req.headers["upload-offset"]);
      if (!Number.isSafeInteger(offset) || offset < 0 || offset > u.size) { req.resume(); fail(400, "Неверный сдвиг"); }
      const chunk = await readBody(req, Math.min(cfg.chunkMax, u.size - offset));
      const file = tmpPath(u.id);
      const fd = fs.openSync(file, "r+");
      try { fs.writeSync(fd, chunk, 0, chunk.length, offset); }
      finally { fs.closeSync(fd); }
      return [200, {offset: offset + chunk.length}];
    },
    "POST /api/submit": async req => {
      notMaint();
      assertNotBanned(req);
      const body = await readJson(req);
      const grade = body.grade === "5-7" || body.grade === "8-11" ? body.grade : null;
      if (!Array.isArray(body.songs) || !Array.isArray(body.banned) || body.songs.length > 100 || body.banned.length > 100) fail(400, "Неверные данные");
      const seenUploads = new Set();
      const ready = body.songs.map(s => {
        if (!s || typeof s !== "object" || Array.isArray(s)) fail(400, "Неверные данные");
        if (!s.upload) return null;
        const u = uploadOf(s.upload, 400);
        if (seenUploads.has(u.id)) fail(400, "Один файл нельзя прикрепить дважды");
        seenUploads.add(u.id);
        if (fs.statSync(tmpPath(u.id)).size !== u.size) fail(400, "Файл «" + u.name + "» ещё не загрузился");
        return u;
      });
      for (const b of body.banned) if (!b || typeof b !== "object" || Array.isArray(b)) fail(400, "Неверные данные");
      const songs = body.songs.map((s, i) => {
        const u = ready[i];
        return {title: str(s.title), author: str(s.author), when: str(s.when, 50), file: u ? u.id + path.extname(u.name).toLowerCase() : null, filename: u ? u.name : null};
      });
      const banned = body.banned.map(b => ({title: str(b.title), author: str(b.author)}));
      const hasContent = songs.some(s => s.title || s.author || s.file) || str(body.note) || banned.some(b => b.title || b.author);
      if (!hasContent) fail(400, "Заявка пустая: добавь хотя бы одну песню или напиши пожелание.");
      const ip = clientIp(req), now = Date.now();
      pruneLimits(now);
      // Не чаще одной заявки в 10 секунд с одного адреса; злостные повторы банятся по IP
      const last = lastSubmit.get(ip) || 0;
      if (now - last < cfg.submitCooldown) {
        violation(req, now, Math.ceil((cfg.submitCooldown - (now - last)) / 1000));
      }
      const times = (submitTimes.get(ip) || []).filter(t => now - t < 60e3);
      if (times.length >= 30) violation(req, now, 60);
      // Все проверки пройдены — только теперь переносим файлы и сохраняем заявку
      body.songs.forEach((s, i) => {
        const u = ready[i];
        if (!u) return;
        fs.renameSync(tmpPath(u.id), path.join(filesDir, songs[i].file));
        q.dropUpload.run(u.id);
      });
      times.push(now); submitTimes.set(ip, times);
      lastSubmit.set(ip, now);
      q.addRequest.run(crypto.randomUUID(), new Date().toISOString(), grade, str(body.note, 5000), JSON.stringify(songs), JSON.stringify(banned));
      return [200, {ok: true}];
    },
    "POST /api/login": async req => {
      const ip = clientIp(req), now = Date.now();
      pruneLimits(now);
      const f = failedLogins.get(ip);
      if (f && f.until > now && f.count >= 10) fail(429, "Слишком много попыток, подожди 15 минут");
      const {password} = await readJson(req);
      const admin = q.listAdmins.all().find(a => verifyPassword(password, a.pass));
      if (!admin) {
        failedLogins.set(ip, f && f.until > now ? {...f, count: f.count + 1} : {count: 1, until: now + 15 * 60e3});
        fail(401, "Неверный пароль");
      }
      const exp = now + cfg.tokenTtl;
      return [200, {token: makeToken(admin.id, exp), admin: {id: admin.id, name: admin.name, primary: !!admin.primary_admin}}];
    },
    "GET /api/admins": async req => {
      requireAdmin(req);
      return [200, q.listAdmins.all().map(a => ({id: a.id, name: a.name, primary: !!a.primary_admin}))];
    },
    "POST /api/admins": async req => {
      requirePrimary(req);
      const b = await readJson(req);
      const name = str(b.name, 50);
      const password = String(b.password ?? "");
      if (!name) fail(400, "Укажи имя админа");
      if (password.length < 8) fail(400, "Пароль слишком короткий: минимум 8 символов");
      if (password.length > 200) fail(400, "Слишком длинный пароль");
      const id = crypto.randomUUID();
      q.addAdmin.run(id, name, hashPassword(password), new Date().toISOString());
      return [201, {id}];
    },
    "DELETE /api/admins/:id": async (req, id) => {
      requirePrimary(req);
      if (id === "primary") fail(400, "Основного админа удалить нельзя");
      if (!q.dropAdmin.run(id).changes) fail(404, "Админ не найден");
      return [200, {ok: true}];
    },
    "GET /api/requests": async req => {
      requireAdmin(req);
      return [200, q.listRequests.all().map(r => ({...r,
        songs: publicSongs(JSON.parse(r.songs)),
        banned: JSON.parse(r.banned)}))];
    },
    "GET /api/dividers": async req => {
      requireAdmin(req);
      return [200, q.listDividers.all()];
    },
    "POST /api/dividers": async req => {
      requirePrimary(req);
      const b = await readJson(req);
      const label = str(b.label, 80);
      let anchorId = null, anchorCreated;
      if (b.anchor_id != null && b.anchor_id !== "") {
        const anchor = q.getRequest.get(str(b.anchor_id, 60)) || fail(404, "Заявка не найдена");
        anchorId = anchor.id; anchorCreated = anchor.created_at;
      } else {
        // Разделитель в начале списка: всё, что придёт после, окажется выше него
        anchorCreated = new Date().toISOString();
      }
      const d = {id: crypto.randomUUID(), label, anchor_id: anchorId, anchor_created_at: anchorCreated, created_at: new Date().toISOString()};
      q.addDivider.run(d.id, d.label, d.anchor_id, d.anchor_created_at, d.created_at);
      return [201, d];
    },
    "DELETE /api/dividers/:id": async (req, id) => {
      requirePrimary(req);
      if (!q.dropDivider.run(id).changes) fail(404, "Разделитель не найден");
      return [200, {ok: true}];
    },
    "GET /api/requests/:id/history": async (req, id) => {
      requireAdmin(req);
      if (!q.getRequest.get(id)) fail(404, "Заявка не найдена");
      return [200, q.listHistory.all(id)];
    },
    "GET /api/requests/:id/chat": async (req, id) => {
      requireAdmin(req);
      if (!q.getRequest.get(id)) fail(404, "Заявка не найдена");
      return [200, q.listRequestMessages.all(id)];
    },
    "POST /api/requests/:id/chat": async (req, id) => {
      const admin = requireAdmin(req);
      if (!q.getRequest.get(id)) fail(404, "Заявка не найдена");
      const text = str((await readJson(req)).text, 2000);
      if (!text) fail(400, "Пустое сообщение");
      const m = {id: crypto.randomUUID(), request_id: id, admin_id: admin.id, admin_name: admin.name, text, created_at: new Date().toISOString()};
      q.addMessage.run(m.id, m.request_id, m.admin_id, m.admin_name, m.text, m.created_at);
      return [201, m];
    },
    "GET /api/chat": async req => {
      requireAdmin(req);
      return [200, q.listGeneralMessages.all()];
    },
    "POST /api/chat": async req => {
      const admin = requireAdmin(req);
      const text = str((await readJson(req)).text, 2000);
      if (!text) fail(400, "Пустое сообщение");
      const m = {id: crypto.randomUUID(), request_id: null, admin_id: admin.id, admin_name: admin.name, text, created_at: new Date().toISOString()};
      q.addMessage.run(m.id, null, m.admin_id, m.admin_name, m.text, m.created_at);
      return [201, m];
    },
    "PATCH /api/requests/:id": async (req, id) => {
      const admin = requireAdmin(req);
      const body = await readJson(req);
      const r = q.getRequest.get(id) || fail(404, "Заявка не найдена");
      const songs = JSON.parse(r.songs);
      const now = new Date().toISOString();
      // Отметка отдельной песни (для заявок с несколькими песнями)
      if (body.songIndex !== undefined) {
        const i = body.songIndex;
        if (!Number.isInteger(i) || i < 0 || i >= songs.length) fail(400, "Неверный номер песни");
        const status = body.status ?? null;
        if (!STATUSES.includes(status)) fail(400, "Неверный статус");
        const oldSong = songs[i].status ?? null;
        if (oldSong === status) return [200, {ok: true, status: r.status}];
        songs[i].status = status;
        q.setSongs.run(JSON.stringify(songs), id);
        q.addHistory.run(crypto.randomUUID(), id, admin.id, admin.name, "song", oldSong,
          JSON.stringify({index: i, song: songs[i].title || null, status}), now);
        // Общий статус заявки собирается из песен: одинаковые -> он, разные -> mixed (±)
        const marked = songs.map(s => s.status).filter(Boolean);
        const next = marked.length === 0 ? null : (new Set(marked).size > 1 ? "mixed" : marked[0]);
        if (next !== r.status) {
          q.setStatus.run(next, id);
          q.addHistory.run(crypto.randomUUID(), id, admin.id, admin.name, "status", r.status, next, now);
        }
        return [200, {ok: true, status: next, songs: publicSongs(songs)}];
      }
      const {status} = body;
      if (!STATUSES.includes(status)) fail(400, "Неверный статус");
      if (r.status !== status) {
        q.setStatus.run(status, id);
        q.addHistory.run(crypto.randomUUID(), id, admin.id, admin.name, "status", r.status, status, now);
      }
      // Общая отметка заявки проставляет тот же статус всем её песням
      for (const s of songs) s.status = status;
      q.setSongs.run(JSON.stringify(songs), id);
      return [200, {ok: true, status, songs: publicSongs(songs)}];
    },
    "DELETE /api/requests/:id": async (req, id) => {
      requireAdmin(req);
      const r = q.getRequest.get(id) || fail(404, "Заявка не найдена");
      removeRequest(r);
      return [200, {ok: true}];
    },
    "POST /api/requests/bulk-delete": async req => {
      requirePrimary(req);
      const b = await readJson(req);
      const ids = Array.isArray(b.ids) ? [...new Set(b.ids.map(x => str(x, 60)))] : [];
      if (!ids.length) fail(400, "Не выбраны заявки");
      if (ids.length > 500) fail(400, "Слишком много заявок за раз");
      const deleted = [];
      for (const id of ids) {
        const r = q.getRequest.get(id);
        if (!r) continue;
        removeRequest(r);
        deleted.push(id);
      }
      return [200, {ok: true, deleted: deleted.length, ids: deleted}];
    },
  };

  function publicSongs(songs) {
    return songs.map(({file, ...s}) => ({...s, status: s.status ?? null, url: fileUrl(file)}));
  }
  function removeRequest(r) {
    for (const s of JSON.parse(r.songs)) if (s.file) fs.rmSync(path.join(filesDir, s.file), {force: true});
    q.dropMessages.run(r.id);
    q.dropHistory.run(r.id);
    q.dropRequest.run(r.id);
  }

  // CORS: статика живёт на GitHub Pages (www.school5.fun), API — на api.school5.fun
  const corsOrigins = new Set(cfg.corsOrigins || ["https://www.school5.fun", "https://school5.fun"]);

  const server = http.createServer(async (req, res) => {
    try {
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader("Referrer-Policy", "no-referrer");
      res.setHeader("Cache-Control", "no-store");
      const origin = req.headers.origin;
      if (origin && corsOrigins.has(origin)) {
        res.setHeader("Access-Control-Allow-Origin", origin);
        res.setHeader("Vary", "Origin");
        res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type");
        res.setHeader("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS");
        res.setHeader("Access-Control-Max-Age", "86400");
      }
      if (req.method === "OPTIONS") { res.writeHead(204); res.end(); return; }
      const {pathname} = new URL(req.url, "http://x");
      const sub = pathname.match(/^\/api\/requests\/([0-9a-f-]{36})\/(chat|history)$/);
      const m = pathname.match(/^(\/api\/(?:uploads|requests))\/([0-9a-f-]{36})$/);
      const dv = pathname.match(/^\/api\/dividers\/([0-9a-f-]{36})$/);
      const a = pathname.match(/^\/api\/admins\/([A-Za-z0-9-]{1,40})$/);
      const bn = pathname.match(/^\/api\/bans\/([0-9a-fA-F:.]{3,45})$/);
      const route = sub ? routes[req.method + " /api/requests/:id/" + sub[2]]
        : m ? routes[req.method + " " + m[1] + "/:id"]
        : dv ? routes[req.method + " /api/dividers/:id"]
        : bn ? routes[req.method + " /api/bans/:ip"]
        : a ? routes[req.method + " /api/admins/:id"]
        : routes[req.method + " " + pathname];
      if (!route) fail(404, "Не найдено");
      const [status, data] = await route(req, sub ? sub[1] : dv ? dv[1] : m ? m[2] : bn ? bn[1] : a ? a[1] : undefined);
      send(res, status, data);
    } catch (e) {
      if (!(e instanceof HttpError)) console.error(e);
      e instanceof HttpError ? send(res, e.status, {error: e.message, ...e.extra}) : send(res, 500, {error: "Ошибка сервера"});
    }
  });

  // Удаляет недогруженные файлы, которые так и не попали в заявку
  function cleanup(now = Date.now()) {
    for (const {id} of q.oldUploads.all(now - cfg.uploadTtl)) {
      fs.rmSync(tmpPath(id), {force: true});
      q.dropUpload.run(id);
    }
    q.pruneBans.run(now, now - cfg.submitStrikeWindow);
  }

  return {server, db, cleanup};
}

module.exports = {createApp, openDb, STATUSES};

if (require.main === module) {
  const env = process.env;
  for (const k of ["DATA_DIR", "ADMIN_PASSWORD", "SECRET", "PUBLIC_URL"]) if (!env[k]) { console.error("Не задана переменная " + k); process.exit(1); }
  const app = createApp({dataDir: env.DATA_DIR, adminPassword: env.ADMIN_PASSWORD, primaryName: env.ADMIN_NAME || "Денис", secret: env.SECRET, publicUrl: env.PUBLIC_URL.replace(/\/$/, "")});
  const port = Number(env.PORT || 8080);
  // Не рвать долгие загрузки и не закрывать keep-alive соединения раньше Caddy
  app.server.requestTimeout = 0;
  app.server.keepAliveTimeout = 65_000;
  app.server.headersTimeout = 66_000;
  app.server.listen(port, "127.0.0.1", () => console.log("disco: слушаю 127.0.0.1:" + port));
  app.cleanup();
  setInterval(() => app.cleanup(), 3600e3).unref();
}
