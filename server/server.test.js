// Запуск: node --test server/*.test.js
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const {createApp} = require("./server.js");

const PUBLIC = "https://disco.example.ru";
const PASSWORD = "correct horse";

async function start(t, opts = {}) {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "disco-test-"));
  const app = createApp({dataDir, adminPassword: PASSWORD, secret: "s3cret", publicUrl: PUBLIC, submitCooldown: 0, ...opts});
  await new Promise(r => app.server.listen(0, "127.0.0.1", r));
  const base = "http://127.0.0.1:" + app.server.address().port;
  t.after(() => { app.server.close(); app.db.close(); fs.rmSync(dataDir, {recursive: true, force: true}); });
  const call = (p, init = {}) => fetch(base + p, init);
  const json = (p, method, body, headers = {}) => call(p, {method, headers: {"Content-Type": "application/json", ...headers}, body: JSON.stringify(body)});
  return {app, dataDir, call, json};
}

async function upload(s, bytes, name = "song.mp3", chunk = 3) {
  const r = await s.json("/api/uploads", "POST", {name, size: bytes.length, type: "audio/mpeg"});
  assert.equal(r.status, 201);
  const {id} = await r.json();
  for (let off = 0; off < bytes.length; off += chunk) {
    const c = await s.call("/api/uploads/" + id, {method: "PATCH", headers: {"Upload-Offset": String(off)}, body: bytes.subarray(off, off + chunk)});
    assert.equal(c.status, 200, await c.clone().text());
  }
  return id;
}

async function login(s, password = PASSWORD) {
  const r = await s.json("/api/login", "POST", {password});
  assert.equal(r.status, 200);
  return {Authorization: "Bearer " + (await r.json()).token};
}

const submit = (s, body) => s.json("/api/submit", "POST", {grade: "8-11", note: "", songs: [], banned: [], ...body});

test("other sites get no CORS permission, the API is same-origin only", async t => {
  const s = await start(t);
  const pre = await s.call("/api/requests/x", {method: "OPTIONS", headers: {Origin: "https://evil.example", "Access-Control-Request-Method": "PATCH"}});
  assert.equal(pre.headers.get("access-control-allow-origin"), null);
  const r = await s.call("/api/uploads", {method: "POST", headers: {Origin: "https://evil.example", "Content-Type": "application/json"}, body: JSON.stringify({name: "a.mp3", size: 1})});
  assert.equal(r.headers.get("access-control-allow-origin"), null);
});

test("errors are JSON", async t => {
  const s = await start(t);
  const r = await s.call("/nope");
  assert.equal(r.status, 404);
  assert.ok((await r.json()).error);
});

test("file uploads in chunks and reports its offset", async t => {
  const s = await start(t);
  const bytes = Buffer.from("0123456789");
  const id = await upload(s, bytes);
  const r = await s.call("/api/uploads/" + id);
  assert.deepEqual(await r.json(), {offset: 10, size: 10});
  assert.deepEqual(fs.readFileSync(path.join(s.dataDir, "tmp", id)), bytes);
});

test("chunks can arrive out of order (parallel upload)", async t => {
  const s = await start(t);
  const {id} = await (await s.json("/api/uploads", "POST", {name: "a.mp3", size: 8})).json();
  assert.equal((await s.call("/api/uploads/" + id, {method: "PATCH", headers: {"Upload-Offset": "4"}, body: "efgh"})).status, 200);
  assert.equal((await s.call("/api/uploads/" + id, {method: "PATCH", headers: {"Upload-Offset": "0"}, body: "abcd"})).status, 200);
  assert.equal(fs.readFileSync(path.join(s.dataDir, "tmp", id)).toString(), "abcdefgh");
});

test("chunk past the declared size is refused and not written", async t => {
  const s = await start(t);
  const {id} = await (await s.json("/api/uploads", "POST", {name: "a.mp3", size: 4})).json();
  const r = await s.call("/api/uploads/" + id, {method: "PATCH", headers: {"Upload-Offset": "0"}, body: "abcdef"});
  assert.equal(r.status, 400);
  assert.equal(fs.statSync(path.join(s.dataDir, "tmp", id)).size, 0);
});

test("only audio files are accepted", async t => {
  const s = await start(t);
  const r = await s.json("/api/uploads", "POST", {name: "virus.exe", size: 10});
  assert.equal(r.status, 400);
});

test("files over the size limit are refused up front", async t => {
  const s = await start(t, {maxFile: 100});
  const r = await s.json("/api/uploads", "POST", {name: "big.wav", size: 101});
  assert.equal(r.status, 413);
  assert.match((await r.json()).error, /МБ/);
});

test("uploads stop when the disk is nearly full", async t => {
  const s = await start(t, {minFree: Number.MAX_SAFE_INTEGER});
  const r = await s.json("/api/uploads", "POST", {name: "a.mp3", size: 10});
  assert.equal(r.status, 507);
});

test("submit works without a grade", async t => {
  const s = await start(t);
  const r = await submit(s, {grade: "", note: "без класса"});
  assert.equal(r.status, 200, await r.clone().text());
  const rows = await (await s.call("/api/requests", {headers: await login(s)})).json();
  assert.equal(rows[0].grade, null);
});

test("empty submit is refused", async t => {
  const s = await start(t);
  const r = await submit(s, {grade: "", note: "", songs: [], banned: []});
  assert.equal(r.status, 400);
  assert.match((await r.json()).error, /пустая/);
});

test("submit refuses an unfinished upload", async t => {
  const s = await start(t);
  const {id} = await (await s.json("/api/uploads", "POST", {name: "a.mp3", size: 10})).json();
  const r = await submit(s, {songs: [{title: "t", upload: id}]});
  assert.equal(r.status, 400);
});

test("submitted request shows up in admin with a playable file link", async t => {
  const s = await start(t);
  const id = await upload(s, Buffer.from("music!"), "My Song.MP3");
  const r = await submit(s, {note: "привет", songs: [{title: "A", author: "B", when: "Медляк", upload: id}, {title: "C"}], banned: [{title: "X", author: "Y"}]});
  assert.equal(r.status, 200, await r.clone().text());

  const rows = await (await s.call("/api/requests", {headers: await login(s)})).json();
  assert.equal(rows.length, 1);
  const [row] = rows;
  assert.equal(row.grade, "8-11"); assert.equal(row.note, "привет"); assert.equal(row.status, null);
  assert.ok(row.id && row.created_at);
  assert.equal(row.songs[0].title, "A"); assert.equal(row.songs[0].when, "Медляк");
  assert.equal(row.songs[0].filename, "My Song.MP3");
  assert.match(row.songs[0].url, /^https:\/\/disco\.example\.ru\/files\/[0-9a-f-]{36}\.mp3$/);
  assert.deepEqual(fs.readFileSync(path.join(s.dataDir, "files", row.songs[0].url.split("/").pop())), Buffer.from("music!"));
  assert.equal(row.songs[1].url, null);
  assert.deepEqual(row.banned, [{title: "X", author: "Y"}]);
});

test("an upload can be used in only one request", async t => {
  const s = await start(t);
  const id = await upload(s, Buffer.from("abc"));
  assert.equal((await submit(s, {songs: [{upload: id}]})).status, 200);
  assert.equal((await submit(s, {songs: [{upload: id}]})).status, 400);
});

test("admin list is newest first", async t => {
  const s = await start(t);
  await submit(s, {note: "first"});
  await submit(s, {note: "second"});
  const rows = await (await s.call("/api/requests", {headers: await login(s)})).json();
  assert.deepEqual(rows.map(r => r.note), ["second", "first"]);
});

test("admin endpoints need a valid token", async t => {
  const s = await start(t);
  assert.equal((await s.call("/api/requests")).status, 401);
  assert.equal((await s.call("/api/requests", {headers: {Authorization: "Bearer 9999999999999.forged"}})).status, 401);
  assert.equal((await s.json("/api/login", "POST", {password: "wrong"})).status, 401);
});

test("expired token is refused", async t => {
  const s = await start(t, {tokenTtl: -1000});
  assert.equal((await s.call("/api/requests", {headers: await login(s)})).status, 401);
});

test("login is rate limited after repeated failures", async t => {
  const s = await start(t);
  for (let i = 0; i < 10; i++) await s.json("/api/login", "POST", {password: "wrong"});
  const r = await s.json("/api/login", "POST", {password: PASSWORD});
  assert.equal(r.status, 429);
});

test("extra admins can be added and removed, primary stays", async t => {
  const s = await start(t);
  const auth = await login(s);
  const list = await (await s.call("/api/admins", {headers: auth})).json();
  assert.deepEqual(list.map(a => a.name), ["Основной"]);
  assert.equal(list[0].primary, true);

  const created = await s.json("/api/admins", "POST", {name: "Петя", password: "petya-pass"}, auth);
  assert.equal(created.status, 201);
  const {id} = await created.json();
  assert.equal((await s.json("/api/login", "POST", {password: "petya-pass"})).status, 200);
  assert.equal((await (await s.call("/api/admins", {headers: auth})).json()).length, 2);

  assert.equal((await s.call("/api/admins/primary", {method: "DELETE", headers: auth})).status, 400);
  assert.equal((await s.call("/api/admins/" + id, {method: "DELETE", headers: auth})).status, 200);
  assert.equal((await s.json("/api/login", "POST", {password: "petya-pass"})).status, 401);
  assert.equal((await s.call("/api/admins", {headers: auth})).status, 200);
});

test("short admin passwords are refused", async t => {
  const s = await start(t);
  const auth = await login(s);
  assert.equal((await s.json("/api/admins", "POST", {name: "A", password: "123"}, auth)).status, 400);
  assert.equal((await s.json("/api/admins", "POST", {name: "A", password: "1234567"}, auth)).status, 400);
  assert.equal((await s.json("/api/admins", "POST", {name: "", password: "long-enough"}, auth)).status, 400);
});

test("admin sets and clears status", async t => {
  const s = await start(t);
  await submit(s, {note: "заявка"});
  const auth = await login(s);
  const [row] = await (await s.call("/api/requests", {headers: auth})).json();
  assert.equal((await s.json("/api/requests/" + row.id, "PATCH", {status: "ok"}, auth)).status, 200);
  assert.equal((await (await s.call("/api/requests", {headers: auth})).json())[0].status, "ok");
  assert.equal((await s.json("/api/requests/" + row.id, "PATCH", {status: null}, auth)).status, 200);
  assert.equal((await (await s.call("/api/requests", {headers: auth})).json())[0].status, null);
  assert.equal((await s.json("/api/requests/" + row.id, "PATCH", {status: "lol"}, auth)).status, 400);
  assert.equal((await s.json("/api/requests/" + row.id, "PATCH", {status: "ok"})).status, 401);
});

test("deleting a request removes its files", async t => {
  const s = await start(t);
  const id = await upload(s, Buffer.from("abc"));
  await submit(s, {songs: [{upload: id}]});
  const auth = await login(s);
  const [row] = await (await s.call("/api/requests", {headers: auth})).json();
  const file = path.join(s.dataDir, "files", row.songs[0].url.split("/").pop());
  assert.ok(fs.existsSync(file));
  assert.equal((await s.call("/api/requests/" + row.id, {method: "DELETE", headers: auth})).status, 200);
  assert.ok(!fs.existsSync(file));
  assert.deepEqual(await (await s.call("/api/requests", {headers: auth})).json(), []);
});

test("status changes show who marked what in request history", async t => {
  const s = await start(t);
  await submit(s, {note: "заявка"});
  const primary = await login(s);
  const created = await s.json("/api/admins", "POST", {name: "Петя", password: "petya-pass"}, primary);
  const {id: petyaId} = await created.json();
  const petya = await login(s, "petya-pass");
  const [row] = await (await s.call("/api/requests", {headers: primary})).json();
  const url = "/api/requests/" + row.id + "/history";

  assert.equal((await s.call(url)).status, 401);
  assert.equal((await s.json("/api/requests/" + row.id, "PATCH", {status: "ok"}, petya)).status, 200);
  assert.equal((await s.json("/api/requests/" + row.id, "PATCH", {status: "ok"}, primary)).status, 200);
  assert.equal((await s.json("/api/requests/" + row.id, "PATCH", {status: "no"}, primary)).status, 200);
  assert.equal((await s.json("/api/requests/" + row.id, "PATCH", {status: null}, petya)).status, 200);

  const hist = await (await s.call(url, {headers: primary})).json();
  assert.equal(hist.length, 3);
  assert.deepEqual(hist.map(h => [h.admin_name, h.action, h.old_value, h.new_value]), [
    ["Петя", "status", null, "ok"],
    ["Основной", "status", "ok", "no"],
    ["Петя", "status", "no", null],
  ]);
  assert.equal(hist[0].admin_id, petyaId);
  assert.ok(hist.every(h => h.request_id === row.id && h.created_at));
  assert.equal((await s.call("/api/requests/" + "00000000-0000-0000-0000-000000000000" + "/history", {headers: primary})).status, 404);
});

test("admins chat in a request and in the general chat", async t => {
  const s = await start(t);
  await submit(s, {note: "заявка"});
  const primary = await login(s);
  await s.json("/api/admins", "POST", {name: "Петя", password: "petya-pass"}, primary);
  const petya = await login(s, "petya-pass");
  const petyaId = (await (await s.call("/api/admins", {headers: primary})).json()).find(a => a.name === "Петя").id;
  const [row] = await (await s.call("/api/requests", {headers: primary})).json();

  assert.equal((await s.call("/api/chat")).status, 401);
  assert.equal((await s.call("/api/requests/" + row.id + "/chat")).status, 401);

  const m1 = await s.json("/api/requests/" + row.id + "/chat", "POST", {text: "поставлю в конце"}, petya);
  assert.equal(m1.status, 201);
  const sent = await m1.json();
  assert.equal(sent.admin_name, "Петя");
  assert.equal(sent.admin_id, petyaId);
  assert.equal(sent.request_id, row.id);

  const m2 = await s.json("/api/chat", "POST", {text: "всем привет"}, primary);
  assert.equal(m2.status, 201);
  assert.equal((await m2.json()).admin_name, "Основной");
  assert.equal((await s.json("/api/chat", "POST", {text: "   "}, primary)).status, 400);

  const reqChat = await (await s.call("/api/requests/" + row.id + "/chat", {headers: primary})).json();
  assert.deepEqual(reqChat.map(m => [m.admin_name, m.text]), [["Петя", "поставлю в конце"]]);
  const general = await (await s.call("/api/chat", {headers: petya})).json();
  assert.deepEqual(general.map(m => [m.admin_name, m.text]), [["Основной", "всем привет"]]);
  assert.equal(general[0].request_id, null);

  // удалённый админ больше не может писать и его токен не работает
  await s.call("/api/admins/" + petyaId, {method: "DELETE", headers: primary});
  assert.equal((await s.call("/api/chat", {headers: petya})).status, 401);
  assert.equal((await s.call("/api/requests/" + row.id + "/chat", {headers: primary})).status, 200);

  // чат и история заявки удаляются вместе с заявкой
  assert.equal((await s.call("/api/requests/" + row.id, {method: "DELETE", headers: primary})).status, 200);
  assert.equal(s.app.db.prepare("select count(*) n from messages where request_id = ?").get(row.id).n, 0);
  assert.equal(s.app.db.prepare("select count(*) n from request_history where request_id = ?").get(row.id).n, 0);
  const gen = await (await s.call("/api/chat", {headers: primary})).json();
  assert.equal(gen.length, 1);
});

test("health endpoint and CORS for the Pages frontend", async t => {
  const s = await start(t);
  const h = await s.call("/api/health", {headers: {Origin: "https://www.school5.fun"}});
  assert.equal(h.status, 200);
  assert.deepEqual(await h.json(), {ok: true, maintenance: false});
  assert.equal(h.headers.get("access-control-allow-origin"), "https://www.school5.fun");

  const pre = await s.call("/api/login", {method: "OPTIONS", headers: {Origin: "https://www.school5.fun", "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type"}});
  assert.equal(pre.status, 204);
  assert.equal(pre.headers.get("access-control-allow-origin"), "https://www.school5.fun");
  assert.match(pre.headers.get("access-control-allow-headers"), /Content-Type/i);

  const evil = await s.call("/api/health", {headers: {Origin: "https://evil.example"}});
  assert.equal(evil.status, 200);
  assert.equal(evil.headers.get("access-control-allow-origin"), null);
});

test("admin can switch manual maintenance mode on and off", async t => {
  const s = await start(t);
  const auth = await login(s);

  // без токена переключать нельзя
  assert.equal((await s.call("/api/admin/maintenance")).status, 401);
  assert.equal((await s.json("/api/admin/maintenance", "POST", {enabled: true})).status, 401);

  // обычный админ не может включать тех.работы и управлять админами
  const created = await s.json("/api/admins", "POST", {name: "Петя", password: "petya-pass"}, auth);
  const {id: petyaId} = await created.json();
  const petya = await login(s, "petya-pass");
  const petyaLogin = await (await s.json("/api/login", "POST", {password: "petya-pass"})).json();
  const primaryLogin = await (await s.json("/api/login", "POST", {password: PASSWORD})).json();
  assert.equal(primaryLogin.admin.primary, true);
  assert.equal(petyaLogin.admin.primary, false);
  assert.equal((await s.json("/api/admin/maintenance", "POST", {enabled: true}, petya)).status, 403);
  assert.equal((await s.json("/api/admin/maintenance", "GET", undefined, petya)).status, 200);
  assert.equal((await s.json("/api/admins", "POST", {name: "Вася", password: "vasya-pass"}, petya)).status, 403);
  assert.equal((await s.call("/api/admins/" + petyaId, {method: "DELETE", headers: petya})).status, 403);
  assert.equal((await s.call("/api/admins", {headers: petya})).status, 200);

  const initial = await s.json("/api/admin/maintenance", "GET", undefined, auth);
  assert.equal(initial.status, 200);
  assert.deepEqual(await initial.json(), {enabled: false});

  const on = await s.json("/api/admin/maintenance", "POST", {enabled: true}, auth);
  assert.equal(on.status, 200);
  assert.deepEqual(await on.json(), {enabled: true});
  assert.deepEqual(await (await s.call("/api/health")).json(), {ok: true, maintenance: true});

  // форма и загрузка закрыты, но админка работает
  const blockedSubmit = await submit(s, {note: "привет"});
  assert.equal(blockedSubmit.status, 503);
  assert.match((await blockedSubmit.json()).error, /технических работах/i);
  const blockedUpload = await s.json("/api/uploads", "POST", {name: "a.mp3", size: 10});
  assert.equal(blockedUpload.status, 503);
  const list = await s.call("/api/requests", {headers: auth});
  assert.equal(list.status, 200);

  const off = await s.json("/api/admin/maintenance", "POST", {enabled: false}, auth);
  assert.equal(off.status, 200);
  assert.deepEqual(await off.json(), {enabled: false});
  assert.deepEqual(await (await s.call("/api/health")).json(), {ok: true, maintenance: false});
  assert.equal((await submit(s, {note: "привет"})).status, 200);
});

test("primary admin places and removes request dividers", async t => {
  const s = await start(t);
  await submit(s, {note: "old-1"});
  await submit(s, {note: "old-2"});
  const primary = await login(s);
  await s.json("/api/admins", "POST", {name: "Петя", password: "petya-pass"}, primary);
  const petya = await login(s, "petya-pass");

  assert.equal((await s.call("/api/dividers")).status, 401);
  assert.equal((await s.call("/api/dividers", {headers: petya})).status, 200);
  assert.equal((await s.json("/api/dividers", "POST", {label: "x"}, petya)).status, 403);

  const rows = await (await s.call("/api/requests", {headers: primary})).json();
  const older = rows.find(r => r.note === "old-1");
  const newer = rows.find(r => r.note === "old-2");

  const created = await s.json("/api/dividers", "POST", {anchor_id: older.id, label: "Между"}, primary);
  assert.equal(created.status, 201);
  const d = await created.json();
  assert.equal(d.anchor_id, older.id);
  assert.equal(d.anchor_created_at, older.created_at);
  assert.equal(d.label, "Между");

  const top = await s.json("/api/dividers", "POST", {label: ""}, primary);
  assert.equal(top.status, 201);
  const td = await top.json();
  assert.equal(td.anchor_id, null);
  assert.ok(td.anchor_created_at > newer.created_at);

  const list = await (await s.call("/api/dividers", {headers: petya})).json();
  assert.equal(list.length, 2);

  assert.equal((await s.call("/api/dividers/" + d.id, {method: "DELETE", headers: petya})).status, 403);
  assert.equal((await s.call("/api/dividers/" + d.id, {method: "DELETE", headers: primary})).status, 200);
  assert.equal((await s.call("/api/dividers/" + d.id, {method: "DELETE", headers: primary})).status, 404);
  assert.equal((await (await s.call("/api/dividers", {headers: primary})).json()).length, 1);
  assert.equal((await s.json("/api/dividers", "POST", {anchor_id: "00000000-0000-0000-0000-000000000000"}, primary)).status, 404);
});

test("song statuses combine into request status, mixed becomes mixed", async t => {
  const s = await start(t);
  await submit(s, {songs: [{title: "A"}, {title: "B"}]});
  const primary = await login(s);
  const [row] = await (await s.call("/api/requests", {headers: primary})).json();
  const url = "/api/requests/" + row.id;
  const current = async () => (await (await s.call("/api/requests", {headers: primary})).json())[0];
  assert.equal(row.songs[0].status, null);

  assert.equal((await s.json(url, "PATCH", {songIndex: 0, status: "ok"}, primary)).status, 200);
  let cur = await current();
  assert.deepEqual(cur.songs.map(x => x.status), ["ok", null]);
  assert.equal(cur.status, "ok");

  const r2 = await s.json(url, "PATCH", {songIndex: 1, status: "no"}, primary);
  assert.equal(r2.status, 200);
  const j2 = await r2.json();
  assert.equal(j2.status, "mixed");
  assert.deepEqual(j2.songs.map(x => x.status), ["ok", "no"]);
  assert.equal(j2.songs[0].url, null);
  cur = await current();
  assert.equal(cur.status, "mixed");
  assert.deepEqual(cur.songs.map(x => x.status), ["ok", "no"]);

  // снимаем отметку со второй песни — снова ok
  await s.json(url, "PATCH", {songIndex: 1, status: null}, primary);
  cur = await current();
  assert.equal(cur.status, "ok");

  // общая отметка проставляет всем песням один статус
  await s.json(url, "PATCH", {status: "maybe"}, primary);
  cur = await current();
  assert.equal(cur.status, "maybe");
  assert.deepEqual(cur.songs.map(x => x.status), ["maybe", "maybe"]);

  assert.equal((await s.json(url, "PATCH", {songIndex: 5, status: "ok"}, primary)).status, 400);
  assert.equal((await s.json(url, "PATCH", {songIndex: 0, status: "mixed"}, primary)).status, 400);
  assert.equal((await s.json(url, "PATCH", {status: "mixed"}, primary)).status, 400);

  const hist = await (await s.call(url + "/history", {headers: primary})).json();
  const songHist = hist.filter(h => h.action === "song");
  assert.equal(songHist.length, 3);
  assert.equal(songHist[0].admin_name, "Основной");
  assert.equal(songHist[0].old_value, null);
  assert.deepEqual(JSON.parse(songHist[0].new_value), {index: 0, song: "A", status: "ok"});
  assert.equal(songHist[1].old_value, null);
  assert.deepEqual(JSON.parse(songHist[1].new_value), {index: 1, song: "B", status: "no"});
  assert.equal(songHist[2].old_value, "no");
  assert.equal(JSON.parse(songHist[2].new_value).status, null);
  assert.ok(hist.some(h => h.action === "status" && h.new_value === "mixed"));
});

test("bulk delete removes selected requests with files, chats and history", async t => {
  const s = await start(t);
  for (const note of ["keep", "del-1", "del-2"]) {
    const file = await upload(s, Buffer.from(note), note + ".mp3");
    const r = await submit(s, {note, songs: [{title: note, upload: file}]});
    assert.equal(r.status, 200);
  }
  const primary = await login(s);
  const rows0 = await (await s.call("/api/requests", {headers: primary})).json();
  const idOf = note => rows0.find(r => r.note === note).id;
  const keepId = idOf("keep"), del1 = idOf("del-1"), del2 = idOf("del-2");

  // в удаляемые заявки добавим чат, историю и файл
  await s.json("/api/requests/" + del1 + "/chat", "POST", {text: "привет"}, primary);
  await s.call("/api/requests/" + del1, {method: "PATCH", headers: primary, body: JSON.stringify({status: "ok"})});
  const rows = await (await s.call("/api/requests", {headers: primary})).json();
  const delRow = rows.find(r => r.id === del1);
  const fileName = delRow.songs[0].url.split("/").pop();

  assert.equal((await s.call("/api/requests/bulk-delete", {method: "POST", body: JSON.stringify({ids: [del1]})})).status, 401);
  await s.json("/api/admins", "POST", {name: "Петя", password: "petya-pass"}, primary);
  const extra = await login(s, "petya-pass");
  assert.equal((await s.json("/api/requests/bulk-delete", "POST", {ids: [del1]}, extra)).status, 403);
  assert.equal((await s.json("/api/requests/bulk-delete", "POST", {ids: []}, primary)).status, 400);
  const res = await s.json("/api/requests/bulk-delete", "POST", {ids: [del1, del2, "00000000-0000-0000-0000-000000000000", del1]}, primary);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.deleted, 2);
  assert.deepEqual(body.ids.sort(), [del1, del2].sort());

  const left = await (await s.call("/api/requests", {headers: primary})).json();
  assert.deepEqual(left.map(r => r.id), [keepId]);
  assert.equal((await s.call("/api/requests/" + del1 + "/chat", {headers: primary})).status, 404);
  assert.equal((await s.call("/api/requests/" + del1 + "/history", {headers: primary})).status, 404);
  const files = fs.readdirSync(path.join(s.dataDir, "files"));
  assert.ok(!files.includes(fileName));
});

test("anonymous uploads are capped globally and per IP", async t => {
  const s = await start(t, {maxPendingBytes: 10, maxPendingCount: 5, maxUploadsPerIp: 2});
  assert.equal((await s.json("/api/uploads", "POST", {name: "a.mp3", size: 6})).status, 201);
  assert.equal((await s.json("/api/uploads", "POST", {name: "b.mp3", size: 5})).status, 507);
  assert.equal((await s.json("/api/uploads", "POST", {name: "c.mp3", size: 4})).status, 201);
  // третья загрузка с того же IP упирается в лимит на IP
  assert.equal((await s.json("/api/uploads", "POST", {name: "d.mp3", size: 1})).status, 429);
});

test("malformed JSON bodies are rejected with 400, not 500", async t => {
  const s = await start(t);
  const auth = await login(s);
  const post = (p, headers = {}, body = "null") => s.call(p, {method: "POST", headers: {"Content-Type": "application/json", ...headers}, body});
  assert.equal((await post("/api/submit")).status, 400);
  assert.equal((await post("/api/admin/maintenance", auth)).status, 400);
  assert.equal((await post("/api/uploads", {}, "[1,2]")).status, 400);
  await submit(s, {note: "x"});
  const [row] = await (await s.call("/api/requests", {headers: auth})).json();
  const patch = await s.call("/api/requests/" + row.id, {method: "PATCH", headers: {"Content-Type": "application/json", ...auth}, body: "null"});
  assert.equal(patch.status, 400);
});

test("submit cooldown allows one request per 10 seconds per IP", async t => {
  const s = await start(t, {submitCooldown: 10e3});
  assert.equal((await submit(s, {note: "first"})).status, 200);
  const again = await submit(s, {note: "second"});
  assert.equal(again.status, 429);
  const err = await again.json();
  assert.match(err.error, /через \d+ с/);
  assert.ok(err.retryAfter >= 1 && err.retryAfter <= 10);
  // с другого IP можно (заголовок X-Forwarded-For)
  const other = await s.call("/api/submit", {method: "POST", headers: {"Content-Type": "application/json", "X-Forwarded-For": "10.0.0.2"},
    body: JSON.stringify({grade: "8-11", note: "other ip", songs: [], banned: []})});
  assert.equal(other.status, 200);

  // после остывания снова можно
  const fast = await start(t, {submitCooldown: 40});
  assert.equal((await submit(fast, {note: "a"})).status, 200);
  assert.equal((await submit(fast, {note: "b"})).status, 429);
  await new Promise(r => setTimeout(r, 60));
  assert.equal((await submit(fast, {note: "c"})).status, 200);
  const rows = await (await s.call("/api/requests", {headers: await login(s)})).json();
  assert.equal(rows.length, 2); // отклонённая заявка не сохранилась
});

test("repeatedly submitting too fast bans the IP, blocks uploads and can be unbanned by primary", async t => {
  const s = await start(t, {submitCooldown: 400, submitBanAfter: 3, submitBanMs: 60e3});
  // Цепочка как за nginx → Caddy: слева может быть подделанный клиентом IP,
  // реальный — последний публичный перед адресами прокси.
  const botChain = "8.8.8.8, 198.51.100.7, 172.18.0.2, 127.0.0.1";
  const submitFrom = (xff, note) => s.call("/api/submit", {method: "POST", headers: {"Content-Type": "application/json", "X-Forwarded-For": xff},
    body: JSON.stringify({grade: "8-11", note, songs: [], banned: []})});
  assert.equal((await submitFrom("198.51.100.7, 172.18.0.2", "first")).status, 200);
  assert.equal((await submitFrom("1.2.3.4, 198.51.100.7, 172.18.0.2", "spam 1")).status, 429);
  assert.equal((await submitFrom(botChain, "spam 2")).status, 429);
  const banned = await submitFrom("9.9.9.9, 198.51.100.7, 127.0.0.1", "spam 3");
  assert.equal(banned.status, 403);
  const bj = await banned.json();
  assert.equal(bj.banned, true);
  assert.ok(bj.retryAfter > 0 && bj.retryAfter <= 3600);
  assert.match(bj.error, /заблокирован/);

  // забаненный IP не может даже начать загрузку, даже с другим поддельным XFF
  const up = await s.call("/api/uploads", {method: "POST", headers: {"Content-Type": "application/json", "X-Forwarded-For": botChain},
    body: JSON.stringify({name: "a.mp3", size: 10})});
  assert.equal(up.status, 403);
  assert.equal((await up.json()).banned, true);

  // другой IP не затронут
  assert.equal((await submitFrom("198.51.100.8, 172.18.0.2", "not banned")).status, 200);
  // и после остывания забаненный IP всё ещё заблокирован
  await new Promise(r => setTimeout(r, 450));
  assert.equal((await submitFrom("198.51.100.7, 172.18.0.2", "still banned")).status, 403);

  const primary = await login(s);
  await s.json("/api/admins", "POST", {name: "Петя", password: "petya-pass"}, primary);
  const extra = await login(s, "petya-pass");
  const list = await (await s.call("/api/bans", {headers: primary})).json();
  assert.equal(list.ips.length, 1);
  assert.equal(list.ips[0].ip, "198.51.100.7");
  assert.equal(list.ips[0].strikes, 3);
  assert.equal(list.ips[0].bans, 1);
  assert.ok(list.ips[0].retryAfter > 500 && list.ips[0].retryAfter <= 600, "первый бан — 10 минут");
  assert.deepEqual(list.devices, []);
  assert.equal((await s.call("/api/bans", {headers: extra})).status, 200);
  assert.equal((await s.call("/api/bans/198.51.100.7", {method: "DELETE", headers: extra})).status, 403);
  assert.equal((await s.call("/api/bans/198.51.100.7", {method: "DELETE", headers: primary})).status, 200);
  assert.equal((await s.call("/api/bans/198.51.100.7", {method: "DELETE", headers: primary})).status, 404);
  assert.equal((await submitFrom("198.51.100.7, 172.18.0.2", "after unban")).status, 200);
  assert.deepEqual(await (await s.call("/api/bans", {headers: primary})).json(), {ips: [], devices: []});
});

test("device fingerprint bans work across IPs, escalate 10 min → 1 hour and can be unbanned", async t => {
  const s = await start(t, {submitCooldown: 400, submitBanAfter: 2, submitBanShortMs: 300, submitBanMs: 3600e3});
  const DEV = "a1b2c3d4e5f60718";
  const send = (ip, note, dev = DEV) => s.call("/api/submit", {method: "POST",
    headers: {"Content-Type": "application/json", "X-Forwarded-For": ip, "X-Device-Id": dev},
    body: JSON.stringify({grade: "8-11", note, songs: [], banned: []})});
  const up = (ip, dev = DEV) => s.call("/api/uploads", {method: "POST",
    headers: {"Content-Type": "application/json", "X-Forwarded-For": ip, "X-Device-Id": dev},
    body: JSON.stringify({name: "a.mp3", size: 10})});

  // Первая заявка с устройства проходит
  assert.equal((await send("203.0.113.1", "first")).status, 200);
  // С других IP, но с того же устройства слишком часто → бан устройства (IP при этом разные)
  assert.equal((await send("203.0.113.2", "spam 1")).status, 429);
  const firstBan = await send("203.0.113.3", "spam 2");
  assert.equal(firstBan.status, 403);
  const fb = await firstBan.json();
  assert.equal(fb.banned, true);
  assert.ok(fb.retryAfter >= 1 && fb.retryAfter <= 300, "первый бан короткий (10 мин)"); // 300 мс в тесте
  // даже с нового IP устройство не может загружать файлы
  assert.equal((await up("203.0.113.4")).status, 403);
  assert.equal((await send("203.0.113.4", "still banned")).status, 403);

  await new Promise(r => setTimeout(r, 450));
  // после короткого бана снова можно; повторное нарушение — уже длинный бан (1 час)
  assert.equal((await send("203.0.113.5", "after short ban")).status, 200);
  assert.equal((await send("203.0.113.6", "spam again 1")).status, 429);
  const longBan = await send("203.0.113.7", "spam again 2");
  assert.equal(longBan.status, 403);
  const lb = await longBan.json();
  assert.ok(lb.retryAfter > 3000 && lb.retryAfter <= 3600);

  const primary = await login(s);
  const list = await (await s.call("/api/bans", {headers: primary})).json();
  assert.equal(list.ips.length, 0);
  assert.equal(list.devices.length, 1);
  assert.equal(list.devices[0].device_id, DEV);
  assert.equal(list.devices[0].bans, 2);

  await s.json("/api/admins", "POST", {name: "Петя", password: "petya-pass"}, primary);
  const extra = await login(s, "petya-pass");
  assert.equal((await s.call("/api/device-bans/" + DEV, {method: "DELETE", headers: extra})).status, 403);
  assert.equal((await s.call("/api/device-bans/" + DEV, {method: "DELETE", headers: primary})).status, 200);
  // после ручной разблокировки устройство снова может отправлять (в т.ч. загружать)
  await new Promise(r => setTimeout(r, 450));
  assert.equal((await send("203.0.113.8", "after unban")).status, 200);
  assert.equal((await up("203.0.113.8")).status, 201);
});

test("cleanup drops abandoned uploads but keeps fresh ones", async t => {
  const s = await start(t, {uploadTtl: 1000});
  const old = await upload(s, Buffer.from("old"));
  s.app.cleanup(Date.now() + 2000);
  assert.ok(!fs.existsSync(path.join(s.dataDir, "tmp", old)));
  assert.equal((await s.call("/api/uploads/" + old)).status, 404);
  const fresh = await upload(s, Buffer.from("new"));
  s.app.cleanup(Date.now());
  assert.ok(fs.existsSync(path.join(s.dataDir, "tmp", fresh)));
});
