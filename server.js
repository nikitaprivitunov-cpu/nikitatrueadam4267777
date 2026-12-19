const express = require("express");
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");
const multer = require("multer");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const SECRET = process.env.JWT_SECRET;
const ADMIN_KEY = process.env.ADMIN_KEY;
const MAX_MB = Number(process.env.MAX_UPLOAD_MB || 1024);
const ROOT = __dirname;
const UPLOAD_DIR = path.join(ROOT, "uploads");
if (!SECRET || SECRET.length < 32) {
  console.error("Set JWT_SECRET to a random value of at least 32 characters in .env");
  process.exit(1);
}
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR, { recursive: true });

app.use(helmet({ crossOriginResourcePolicy: { policy: "cross-origin" } }));
app.use(express.json({ limit: "1mb" }));
app.use(cookieParser());
app.use(express.static(path.join(ROOT, "public")));
app.use("/uploads", express.static(UPLOAD_DIR, { fallthrough: false, immutable: true, maxAge: "1h" }));

const db = new Database(path.join(ROOT, "data.sqlite"));
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
 created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS videos (
 id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, title TEXT NOT NULL, description TEXT DEFAULT '',
 filename TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL,
 category TEXT DEFAULT 'other', visibility TEXT DEFAULT 'public',
 created_at TEXT DEFAULT CURRENT_TIMESTAMP, views INTEGER DEFAULT 0,
 FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS likes (
 user_id INTEGER NOT NULL, video_id INTEGER NOT NULL, PRIMARY KEY(user_id, video_id)
);
CREATE TABLE IF NOT EXISTS comments (
 id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, video_id INTEGER NOT NULL,
 body TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS subscriptions (
 subscriber_id INTEGER NOT NULL, creator_id INTEGER NOT NULL,
 PRIMARY KEY(subscriber_id, creator_id)
);
CREATE TABLE IF NOT EXISTS reports (
 id INTEGER PRIMARY KEY, reporter_id INTEGER, video_id INTEGER, reason TEXT NOT NULL,
 details TEXT DEFAULT '', status TEXT DEFAULT 'open', created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);

const authLimit = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false });
const uploadLimit = rateLimit({ windowMs: 60 * 60 * 1000, limit: 12, standardHeaders: true, legacyHeaders: false });
const storage = multer.diskStorage({
 destination: (_req, _file, cb) => cb(null, UPLOAD_DIR),
 filename: (_req, file, cb) => cb(null, crypto.randomUUID() + path.extname(file.originalname).toLowerCase().slice(0, 12))
});
const upload = multer({
 storage, limits: { fileSize: MAX_MB * 1024 * 1024 },
 fileFilter: (_req, file, cb) => {
   const allowed = new Set(["video/mp4","video/webm","video/ogg","video/quicktime","video/x-matroska"]);
   cb(allowed.has(file.mimetype) ? null : new Error("Unsupported video type"), allowed.has(file.mimetype));
 }
});

function tokenFor(user) { return jwt.sign({ id: user.id, username: user.username }, SECRET, { expiresIn: "7d" }); }
function optionalAuth(req, _res, next) {
 const token = req.cookies.vm_session;
 if (token) { try { req.user = jwt.verify(token, SECRET); } catch {} }
 next();
}
function requireAuth(req, res, next) {
 optionalAuth(req, res, () => req.user ? next() : res.status(401).json({ error: "Требуется вход в аккаунт" }));
}
function safeUser(row) { return row && { id: row.id, username: row.username, created_at: row.created_at }; }
app.use(optionalAuth);

app.post("/api/register", authLimit, async (req, res) => {
 const username = String(req.body.username || "").trim();
 const password = String(req.body.password || "");
 if (!/^[a-zA-Z0-9_]{3,24}$/.test(username)) return res.status(400).json({ error: "Имя: 3–24 символа, латиница, цифры и _" });
 if (password.length < 10) return res.status(400).json({ error: "Пароль должен содержать минимум 10 символов" });
 try {
  const hash = await bcrypt.hash(password, 12);
  const info = db.prepare("INSERT INTO users(username,password_hash) VALUES(?,?)").run(username, hash);
  const user = db.prepare("SELECT id,username,created_at FROM users WHERE id=?").get(info.lastInsertRowid);
  res.cookie("vm_session", tokenFor(user), { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 7*864e5 });
  res.json({ user: safeUser(user) });
 } catch { res.status(409).json({ error: "Это имя пользователя уже занято" }); }
});
app.post("/api/login", authLimit, async (req, res) => {
 const user = db.prepare("SELECT * FROM users WHERE username=?").get(String(req.body.username || "").trim());
 if (!user || !(await bcrypt.compare(String(req.body.password || ""), user.password_hash))) return res.status(401).json({ error: "Неверное имя пользователя или пароль" });
 res.cookie("vm_session", tokenFor(user), { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 7*864e5 });
 res.json({ user: safeUser(user) });
});
app.post("/api/logout", (_req, res) => { res.clearCookie("vm_session"); res.json({ ok: true }); });
app.get("/api/me", (req, res) => {
 if (!req.user) return res.json({ user: null });
 const user = db.prepare("SELECT id,username,created_at FROM users WHERE id=?").get(req.user.id);
 res.json({ user: safeUser(user) });
});

app.get("/api/videos", (req, res) => {
 const q = String(req.query.q || "").slice(0,100);
 const category = String(req.query.category || "");
 const rows = db.prepare(`
 SELECT v.id,v.user_id,v.title,v.description,v.filename,v.mime,v.category,v.created_at,v.views,u.username,
 (SELECT COUNT(*) FROM likes l WHERE l.video_id=v.id) likes,
 (SELECT COUNT(*) FROM comments c WHERE c.video_id=v.id) comments
 FROM videos v JOIN users u ON u.id=v.user_id
 WHERE v.visibility='public' AND (?='' OR v.title LIKE ? OR v.description LIKE ? OR u.username LIKE ?)
 AND (?='' OR v.category=?)
 ORDER BY v.created_at DESC LIMIT 100
 `).all(q, `%${q}%`, `%${q}%`, `%${q}%`, category, category);
 res.json({ videos: rows.map(v => ({...v, url:`/api/videos/${v.id}/stream`})) });
});
app.post("/api/videos", requireAuth, uploadLimit, upload.single("video"), (req, res) => {
 if (!req.file) return res.status(400).json({ error: "Выберите видеофайл" });
 const title = String(req.body.title || "").trim().slice(0,120);
 const description = String(req.body.description || "").trim().slice(0,2000);
 const category = String(req.body.category || "other").slice(0,32);
 if (!title) { fs.unlinkSync(req.file.path); return res.status(400).json({ error: "Укажите название видео" }); }
 const info = db.prepare(`INSERT INTO videos(user_id,title,description,filename,mime,size,category)
 VALUES(?,?,?,?,?,?,?)`).run(req.user.id,title,description,req.file.filename,req.file.mimetype,req.file.size,category);
 res.status(201).json({ id: info.lastInsertRowid, message: "Видео опубликовано" });
});
app.get("/api/videos/:id/stream", (req, res) => {
 const video = db.prepare("SELECT * FROM videos WHERE id=? AND visibility='public'").get(Number(req.params.id));
 if (!video) return res.sendStatus(404);
 const filePath = path.join(UPLOAD_DIR, video.filename);
 if (!fs.existsSync(filePath)) return res.sendStatus(404);
 const stat = fs.statSync(filePath), range = req.headers.range;
 db.prepare("UPDATE videos SET views=views+1 WHERE id=?").run(video.id);
 res.setHeader("Content-Type", video.mime);
 res.setHeader("Accept-Ranges", "bytes");
 if (!range) { res.setHeader("Content-Length", stat.size); fs.createReadStream(filePath).pipe(res); return; }
 const parts = range.replace(/bytes=/,"").split("-");
 const start = Number(parts[0]), end = parts[1] ? Number(parts[1]) : stat.size - 1;
 if (!Number.isInteger(start) || start < 0 || end >= stat.size || start > end) return res.status(416).end();
 res.status(206).set({ "Content-Range": `bytes ${start}-${end}/${stat.size}`, "Content-Length": end-start+1 });
 fs.createReadStream(filePath, { start, end }).pipe(res);
});
app.get("/api/videos/:id/comments", (req,res) => {
 const rows = db.prepare(`SELECT c.id,c.body,c.created_at,u.username FROM comments c JOIN users u ON u.id=c.user_id WHERE c.video_id=? ORDER BY c.created_at`).all(Number(req.params.id));
 res.json({ comments: rows });
});
app.post("/api/videos/:id/comments", requireAuth, (req,res) => {
 const body = String(req.body.body || "").trim().slice(0,1000);
 if (!body) return res.status(400).json({error:"Комментарий пуст"});
 const videoId = Number(req.params.id);
 if (!db.prepare("SELECT id FROM videos WHERE id=? AND visibility='public'").get(videoId)) return res.sendStatus(404);
 const info = db.prepare("INSERT INTO comments(user_id,video_id,body) VALUES(?,?,?)").run(req.user.id,videoId,body);
 res.status(201).json({id:info.lastInsertRowid});
});
app.post("/api/videos/:id/like", requireAuth, (req,res) => {
 const id=Number(req.params.id);
 try { db.prepare("INSERT INTO likes(user_id,video_id) VALUES(?,?)").run(req.user.id,id); }
 catch { db.prepare("DELETE FROM likes WHERE user_id=? AND video_id=?").run(req.user.id,id); }
 res.json({likes:db.prepare("SELECT COUNT(*) n FROM likes WHERE video_id=?").get(id).n});
});
app.post("/api/users/:id/subscribe", requireAuth, (req,res) => {
 const creator=Number(req.params.id);
 if(creator===req.user.id) return res.status(400).json({error:"Нельзя подписаться на себя"});
 try { db.prepare("INSERT INTO subscriptions(subscriber_id,creator_id) VALUES(?,?)").run(req.user.id,creator); }
 catch { db.prepare("DELETE FROM subscriptions WHERE subscriber_id=? AND creator_id=?").run(req.user.id,creator); }
 res.json({subscribed:!!db.prepare("SELECT 1 FROM subscriptions WHERE subscriber_id=? AND creator_id=?").get(req.user.id,creator)});
});
app.get("/api/users/:username", (req,res) => {
 const user=db.prepare("SELECT id,username,created_at FROM users WHERE username=?").get(req.params.username);
 if(!user) return res.sendStatus(404);
 const videos=db.prepare("SELECT id,title,description,category,views,created_at FROM videos WHERE user_id=? AND visibility='public' ORDER BY created_at DESC").all(user.id);
 const subscribers=db.prepare("SELECT COUNT(*) n FROM subscriptions WHERE creator_id=?").get(user.id).n;
 res.json({user,subscribers,videos});
});
app.post("/api/videos/:id/report", optionalAuth, (req,res) => {
 const reason=String(req.body.reason || "").trim().slice(0,80);
 const details=String(req.body.details || "").trim().slice(0,1000);
 if(!reason) return res.status(400).json({error:"Укажите причину"});
 const videoId=Number(req.params.id);
 if(!db.prepare("SELECT id FROM videos WHERE id=?").get(videoId)) return res.sendStatus(404);
 db.prepare("INSERT INTO reports(reporter_id,video_id,reason,details) VALUES(?,?,?,?)").run(req.user?.id||null,videoId,reason,details);
 res.status(201).json({message:"Жалоба принята к рассмотрению"});
});
app.get("/api/admin/reports", (req,res) => {
 if(!ADMIN_KEY || req.get("x-admin-key")!==ADMIN_KEY) return res.sendStatus(403);
 res.json({reports:db.prepare(`SELECT r.*,v.title,u.username reporter FROM reports r LEFT JOIN videos v ON v.id=r.video_id LEFT JOIN users u ON u.id=r.reporter_id ORDER BY r.created_at DESC LIMIT 500`).all()});
});
app.post("/api/admin/videos/:id/hide", (req,res) => {
 if(!ADMIN_KEY || req.get("x-admin-key")!==ADMIN_KEY) return res.sendStatus(403);
 db.prepare("UPDATE videos SET visibility='hidden' WHERE id=?").run(Number(req.params.id));
 res.json({ok:true});
});

app.use((err,req,res,_next) => {
 console.error(err.message);
 if(err instanceof multer.MulterError && err.code==="LIMIT_FILE_SIZE") return res.status(413).json({error:`Файл превышает лимит ${MAX_MB} МБ`});
 if(err.message==="Unsupported video type") return res.status(400).json({error:"Этот формат видео пока не поддерживается"});
 res.status(500).json({error:"Внутренняя ошибка сервера"});
});
app.listen(PORT, () => console.log(`Видеомир запущен: http://localhost:${PORT}`));
