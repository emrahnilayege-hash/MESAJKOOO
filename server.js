const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { WebSocketServer, WebSocket } = require("ws");

const PORT = process.env.PORT || 3000;
const DATA_FILE = path.join(__dirname, "data.json");
const clients = new Map(); // username -> WebSocket

function loadData() {
  try { return JSON.parse(fs.readFileSync(DATA_FILE, "utf8")); }
  catch { return { users: {}, messages: [] }; }
}
let db = loadData();
function saveData() {
  const tmp = DATA_FILE + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, DATA_FILE);
}
function send(ws, obj) {
  if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(obj));
}
function cleanName(s, max=32) {
  return typeof s === "string" ? s.trim().slice(0, max) : "";
}
function publicUser(u) { return { name: u.name, username: u.username }; }
function sendUsers(ws) {
  send(ws, { type: "users", users: Object.values(db.users).map(publicUser) });
}
function fail(ws, message) { send(ws, { type: "error", message }); }

const server = http.createServer((req, res) => {
  if (req.url === "/" || req.url === "/health") {
    res.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
    res.end("EgenMesaj WebSocket server is running.");
  } else {
    res.writeHead(404); res.end("Not found");
  }
});
const wss = new WebSocketServer({ server, maxPayload: 16 * 1024 });
wss.on("connection", ws => {
  ws.username = null;
  ws.on("message", raw => {
    let d;
    try { d = JSON.parse(raw.toString()); }
    catch { return fail(ws, "Geçersiz veri."); }
    if (!d || typeof d.type !== "string") return fail(ws, "Geçersiz istek.");

    if (d.type === "register" || d.type === "login") {
      const username = cleanName(d.username, 24).toLowerCase();
      const password = typeof d.password === "string" ? d.password : "";
      const name = cleanName(d.name, 32);
      if (!/^[a-z0-9_]{3,24}$/.test(username)) return fail(ws, "Kullanıcı adı 3-24 karakter olmalı.");
      if (password.length < 6 || password.length > 200) return fail(ws, "Şifre en az 6 karakter olmalı.");
      if (d.type === "register") {
        if (!name) return fail(ws, "Ad alanı boş olamaz.");
        if (db.users[username]) return fail(ws, "Bu kullanıcı adı alınmış.");
        const salt = crypto.randomBytes(16).toString("hex");
        const hash = crypto.scryptSync(password, salt, 64).toString("hex");
        db.users[username] = { username, name, salt, hash, createdAt: Date.now() };
        saveData();
      } else {
        const user = db.users[username];
        if (!user) return fail(ws, "Kullanıcı adı veya şifre hatalı.");
        const hash = crypto.scryptSync(password, user.salt, 64).toString("hex");
        const a = Buffer.from(hash, "hex"), b = Buffer.from(user.hash, "hex");
        if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return fail(ws, "Kullanıcı adı veya şifre hatalı.");
      }
      if (ws.username && clients.get(ws.username) === ws) clients.delete(ws.username);
      ws.username = username;
      clients.set(username, ws);
      send(ws, { type: "auth", ok: true, user: publicUser(db.users[username]) });
      sendUsers(ws);
      for (const client of clients.values()) sendUsers(client);
      return;
    }

    if (!ws.username || !db.users[ws.username]) return fail(ws, "Önce giriş yapmalısın.");

    if (d.type === "users") {
      sendUsers(ws);
      return;
    }

    if (d.type === "history") {
      const other = cleanName(d.with, 24).toLowerCase();
      if (!db.users[other]) return fail(ws, "Kullanıcı bulunamadı.");
      const messages = db.messages.filter(m =>
        (m.from === ws.username && m.to === other) ||
        (m.from === other && m.to === ws.username)
      ).slice(-100);
      send(ws, { type: "history", with: other, messages });
      return;
    }

    if (d.type === "message") {
      const to = cleanName(d.to, 24).toLowerCase();
      const text = typeof d.text === "string" ? d.text.trim() : "";
      if (!db.users[to]) return fail(ws, "Alıcı bulunamadı.");
      if (to === ws.username) return fail(ws, "Kendine mesaj gönderemezsin.");
      if (!text || text.length > 2000) return fail(ws, "Mesaj 1-2000 karakter olmalı.");
      const msg = { from: ws.username, to, text, time: new Date().toISOString() };
      db.messages.push(msg);
      if (db.messages.length > 10000) db.messages = db.messages.slice(-10000);
      saveData();
      send(ws, { type: "message", ...msg });
      const recipient = clients.get(to);
      if (recipient && recipient !== ws) send(recipient, { type: "message", ...msg });
      return;
    }

    if (d.type === "logout") {
      if (clients.get(ws.username) === ws) clients.delete(ws.username);
      ws.username = null;
      send(ws, { type: "notice", message: "Çıkış yapıldı." });
      for (const client of clients.values()) sendUsers(client);
      return;
    }
    fail(ws, "Bilinmeyen istek.");
  });

  ws.on("close", () => {
    if (ws.username && clients.get(ws.username) === ws) {
      clients.delete(ws.username);
      for (const client of clients.values()) sendUsers(client);
    }
  });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`EgenMesaj server listening on ${PORT}`);
});
