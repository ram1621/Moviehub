const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const { S3Client, PutObjectCommand, GetObjectCommand } = require("@aws-sdk/client-s3");
const { getSignedUrl } = require("@aws-sdk/s3-request-presigner");
const crypto = require("node:crypto");
const path = require("node:path");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
const DATABASE_URL = process.env.DATABASE_URL;
const pool = DATABASE_URL ? new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "false" ? false : { rejectUnauthorized: false },
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
}) : null;

const bucket = process.env.S3_BUCKET;
const s3 = process.env.S3_ENDPOINT && process.env.S3_ACCESS_KEY_ID && process.env.S3_SECRET_ACCESS_KEY && bucket
  ? new S3Client({
      region: process.env.S3_REGION || "auto",
      endpoint: process.env.S3_ENDPOINT,
      forcePathStyle: process.env.S3_FORCE_PATH_STYLE !== "false",
      credentials: { accessKeyId: process.env.S3_ACCESS_KEY_ID, secretAccessKey: process.env.S3_SECRET_ACCESS_KEY }
    }) : null;

app.disable("x-powered-by");
app.use(helmet({ crossOriginResourcePolicy: { policy: "cross-origin" } }));
app.use(cors({ origin: process.env.CORS_ORIGIN ? process.env.CORS_ORIGIN.split(",").map(x => x.trim()) : true }));
app.use(express.json({ limit: "1mb" }));
app.use("/api/auth", rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: "draft-7", legacyHeaders: false }));

const asyncRoute = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const clean = value => typeof value === "string" ? value.trim() : "";
const emailValid = value => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
const categories = new Set(["Movies", "Music", "Gaming", "Education", "Sports", "Comedy", "Other"]);
const fail = (res, status, error) => res.status(status).json({ error });

function requireDatabase(req, res, next) {
  if (!pool) return res.status(503).json({ error: "Database is not configured. Set DATABASE_URL and run schema.sql." });
  next();
}
function requireStorage(req, res, next) {
  if (!s3) return res.status(503).json({ error: "Video storage is not configured. Set the S3-compatible storage environment variables." });
  next();
}
function authenticate(req, res, next) {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  if (!token || !JWT_SECRET) return fail(res, 401, "Please sign in.");
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { return fail(res, 401, "Your session is invalid or expired. Please sign in again."); }
}
function adminOnly(req, res, next) {
  if (req.user.role !== "admin") return fail(res, 403, "Administrator access required.");
  next();
}
const publicVideo = v => ({
  id: v.id, title: v.title, description: v.description, category: v.category,
  thumbnailUrl: v.thumbnail_url, sourceType: v.source_type, youtubeId: v.youtube_id,
  creator: { id: v.user_id, username: v.username }, views: Number(v.views || 0),
  createdAt: v.created_at
});

app.get("/health", (req, res) => res.json({ ok: true, app: "MOVIEHUB", status: "running" }));
app.get("/api/status", (req, res) => res.json({
  name: "MOVIEHUB", version: "1.1.0",
  services: { database: Boolean(pool), videoStorage: Boolean(s3), authentication: Boolean(JWT_SECRET) }
}));

app.post("/api/auth/register", requireDatabase, asyncRoute(async (req, res) => {
  const username = clean(req.body.username);
  const email = clean(req.body.email).toLowerCase();
  const password = typeof req.body.password === "string" ? req.body.password : "";
  if (!/^[a-zA-Z0-9_]{3,24}$/.test(username)) return fail(res, 400, "Username must be 3–24 characters using letters, numbers or underscores.");
  if (!emailValid(email) || email.length > 254) return fail(res, 400, "Enter a valid email address.");
  if (password.length < 10 || password.length > 128) return fail(res, 400, "Password must be at least 10 characters.");
  if (!JWT_SECRET) return fail(res, 503, "Authentication is not configured on the server.");
  const exists = await pool.query("SELECT 1 FROM users WHERE lower(email)=lower($1) OR lower(username)=lower($2)", [email, username]);
  if (exists.rowCount) return fail(res, 409, "That email or username is already registered.");
  const hash = await bcrypt.hash(password, 12);
  const admins = (process.env.ADMIN_EMAILS || "").split(",").map(x => x.trim().toLowerCase()).filter(Boolean);
  const role = admins.includes(email) ? "admin" : "user";
  const result = await pool.query(
    "INSERT INTO users(username,email,password_hash,role) VALUES($1,$2,$3,$4) RETURNING id,username,email,role,created_at",
    [username, email, hash, role]
  );
  const user = result.rows[0];
  const token = jwt.sign({ sub: user.id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: "7d", issuer: "moviehub" });
  res.status(201).json({ user: { id: user.id, username: user.username, email: user.email, role: user.role }, token });
}));

app.post("/api/auth/login", requireDatabase, asyncRoute(async (req, res) => {
  const email = clean(req.body.email).toLowerCase();
  const password = typeof req.body.password === "string" ? req.body.password : "";
  if (!emailValid(email) || !password || !JWT_SECRET) return fail(res, 400, "Enter your email and password.");
  const result = await pool.query("SELECT id,username,email,password_hash,role FROM users WHERE lower(email)=lower($1)", [email]);
  const user = result.rows[0];
  if (!user || !(await bcrypt.compare(password, user.password_hash))) return fail(res, 401, "Email or password is incorrect.");
  const token = jwt.sign({ sub: user.id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: "7d", issuer: "moviehub" });
  res.json({ user: { id: user.id, username: user.username, email: user.email, role: user.role }, token });
}));

app.get("/api/auth/me", requireDatabase, authenticate, asyncRoute(async (req, res) => {
  const result = await pool.query("SELECT id,username,email,role,created_at FROM users WHERE id=$1", [req.user.sub]);
  if (!result.rowCount) return fail(res, 401, "Account no longer exists.");
  res.json({ user: result.rows[0] });
}));

app.get("/api/videos", requireDatabase, asyncRoute(async (req, res) => {
  const q = clean(req.query.q).slice(0, 100);
  const category = clean(req.query.category);
  const values = [];
  let where = "v.status='published'";
  if (q) { values.push("%" + q.replace(/[\\%_]/g, "\\$&") + "%"); where += " AND (v.title ILIKE $" + values.length + " OR v.description ILIKE $" + values.length + ")"; }
  if (categories.has(category)) { values.push(category); where += " AND v.category=$" + values.length; }
  values.push(Math.min(Math.max(Number(req.query.limit) || 24, 1), 50));
  const result = await pool.query(
    `SELECT v.*,u.username FROM videos v JOIN users u ON u.id=v.user_id WHERE ${where} ORDER BY v.created_at DESC LIMIT $${values.length}`, values
  );
  const items = await Promise.all(result.rows.map(async v => {
    const item = publicVideo(v);
    if (v.source_type === "upload" && s3 && v.storage_key) item.playbackUrl = await getSignedUrl(s3, new GetObjectCommand({ Bucket: bucket, Key: v.storage_key }), { expiresIn: 3600 });
    return item;
  }));
  res.json({ videos: items });
}));

app.get("/api/videos/:id", requireDatabase, asyncRoute(async (req, res) => {
  const result = await pool.query("SELECT v.*,u.username FROM videos v JOIN users u ON u.id=v.user_id WHERE v.id=$1 AND v.status='published'", [req.params.id]);
  if (!result.rowCount) return fail(res, 404, "Video not found.");
  const v = result.rows[0];
  await pool.query("UPDATE videos SET views=views+1 WHERE id=$1", [v.id]);
  const item = publicVideo(v);
  if (v.source_type === "upload" && s3 && v.storage_key) item.playbackUrl = await getSignedUrl(s3, new GetObjectCommand({ Bucket: bucket, Key: v.storage_key }), { expiresIn: 3600 });
  res.json({ video: item });
}));

app.post("/api/videos/youtube", requireDatabase, authenticate, asyncRoute(async (req, res) => {
  const title = clean(req.body.title), description = clean(req.body.description).slice(0, 5000);
  const category = clean(req.body.category);
  const youtubeId = clean(req.body.youtubeId);
  if (title.length < 2 || title.length > 120 || !categories.has(category) || !/^[a-zA-Z0-9_-]{11}$/.test(youtubeId))
    return fail(res, 400, "Provide a title, valid category and valid YouTube video ID.");
  const result = await pool.query(
    "INSERT INTO videos(user_id,title,description,category,source_type,youtube_id,status) VALUES($1,$2,$3,$4,'youtube',$5,'published') RETURNING *",
    [req.user.sub, title, description, category, youtubeId]
  );
  const u = await pool.query("SELECT username FROM users WHERE id=$1", [req.user.sub]);
  res.status(201).json({ video: publicVideo({ ...result.rows[0], username: u.rows[0].username }) });
}));

app.post("/api/uploads/sign", requireDatabase, requireStorage, authenticate, asyncRoute(async (req, res) => {
  const title = clean(req.body.title), description = clean(req.body.description).slice(0, 5000);
  const category = clean(req.body.category), contentType = clean(req.body.contentType);
  const size = Number(req.body.size);
  const allowed = new Set(["video/mp4", "video/webm", "video/quicktime"]);
  if (title.length < 2 || title.length > 120 || !categories.has(category)) return fail(res, 400, "Enter a valid title and category.");
  if (!allowed.has(contentType) || !Number.isFinite(size) || size < 1 || size > 2 * 1024 * 1024 * 1024)
    return fail(res, 400, "Use an MP4, WebM or MOV video up to 2 GB.");
  const id = crypto.randomUUID();
  const key = `uploads/${req.user.sub}/${id}`;
  const result = await pool.query(
    "INSERT INTO videos(id,user_id,title,description,category,source_type,storage_key,status) VALUES($1,$2,$3,$4,$5,'upload',$6,'pending') RETURNING id",
    [id, req.user.sub, title, description, category, key]
  );
  const uploadUrl = await getSignedUrl(s3, new PutObjectCommand({ Bucket: bucket, Key: key, ContentType: contentType }), { expiresIn: 900 });
  res.status(201).json({ videoId: result.rows[0].id, uploadUrl, method: "PUT", expiresIn: 900, message: "Upload directly to your configured storage. The video remains pending until an administrator approves it." });
}));

app.get("/api/videos/:id/comments", requireDatabase, asyncRoute(async (req, res) => {
  const result = await pool.query(
    "SELECT c.id,c.body,c.created_at,u.id AS user_id,u.username FROM comments c JOIN users u ON u.id=c.user_id JOIN videos v ON v.id=c.video_id WHERE c.video_id=$1 AND v.status='published' AND c.status='visible' ORDER BY c.created_at DESC LIMIT 100",
    [req.params.id]
  );
  res.json({ comments: result.rows });
}));
app.post("/api/videos/:id/comments", requireDatabase, authenticate, asyncRoute(async (req, res) => {
  const body = clean(req.body.body);
  if (body.length < 1 || body.length > 2000) return fail(res, 400, "Comment must be 1–2,000 characters.");
  const video = await pool.query("SELECT id FROM videos WHERE id=$1 AND status='published'", [req.params.id]);
  if (!video.rowCount) return fail(res, 404, "Video not found.");
  const result = await pool.query("INSERT INTO comments(video_id,user_id,body) VALUES($1,$2,$3) RETURNING id,body,created_at", [req.params.id, req.user.sub, body]);
  res.status(201).json({ comment: result.rows[0] });
}));
app.post("/api/videos/:id/like", requireDatabase, authenticate, asyncRoute(async (req, res) => {
  const video = await pool.query("SELECT id FROM videos WHERE id=$1 AND status='published'", [req.params.id]);
  if (!video.rowCount) return fail(res, 404, "Video not found.");
  await pool.query("INSERT INTO video_likes(video_id,user_id) VALUES($1,$2) ON CONFLICT DO NOTHING", [req.params.id, req.user.sub]);
  const count = await pool.query("SELECT count(*)::int AS count FROM video_likes WHERE video_id=$1", [req.params.id]);
  res.json({ liked: true, likes: count.rows[0].count });
}));
app.delete("/api/videos/:id/like", requireDatabase, authenticate, asyncRoute(async (req, res) => {
  await pool.query("DELETE FROM video_likes WHERE video_id=$1 AND user_id=$2", [req.params.id, req.user.sub]);
  const count = await pool.query("SELECT count(*)::int AS count FROM video_likes WHERE video_id=$1", [req.params.id]);
  res.json({ liked: false, likes: count.rows[0].count });
}));

app.post("/api/videos/:id/report", requireDatabase, asyncRoute(async (req, res) => {
  const reason = clean(req.body.reason);
  if (reason.length < 5 || reason.length > 500) return fail(res, 400, "Please explain the report in 5–500 characters.");
  const video = await pool.query("SELECT id FROM videos WHERE id=$1 AND status='published'", [req.params.id]);
  if (!video.rowCount) return fail(res, 404, "Video not found.");
  await pool.query("INSERT INTO reports(video_id,reason) VALUES($1,$2)", [req.params.id, reason]);
  res.status(201).json({ message: "Report received for review." });
}));
app.get("/api/admin/videos/pending", requireDatabase, authenticate, adminOnly, asyncRoute(async (req, res) => {
  const result = await pool.query("SELECT v.id,v.title,v.category,v.created_at,u.username FROM videos v JOIN users u ON u.id=v.user_id WHERE v.status='pending' ORDER BY v.created_at ASC LIMIT 100");
  res.json({ videos: result.rows });
}));
app.patch("/api/admin/videos/:id", requireDatabase, authenticate, adminOnly, asyncRoute(async (req, res) => {
  const status = clean(req.body.status);
  if (!["published", "rejected", "removed"].includes(status)) return fail(res, 400, "Invalid moderation status.");
  const result = await pool.query("UPDATE videos SET status=$1,updated_at=now() WHERE id=$2 RETURNING id,status", [status, req.params.id]);
  if (!result.rowCount) return fail(res, 404, "Video not found.");
  res.json({ video: result.rows[0] });
}));

app.use(express.static(path.join(__dirname), { index: "index.html", dotfiles: "ignore" }));
app.use((req, res) => res.status(404).json({ error: "Route not found." }));
app.use((err, req, res, next) => {
  console.error("MOVIEHUB request error:", err.message);
  if (res.headersSent) return next(err);
  res.status(500).json({ error: "An unexpected server error occurred." });
});

if (!JWT_SECRET && process.env.NODE_ENV === "production") console.warn("WARNING: JWT_SECRET is not configured; account endpoints are disabled.");
if (!DATABASE_URL) console.warn("WARNING: DATABASE_URL is not configured; database endpoints return HTTP 503.");
if (!s3) console.warn("WARNING: S3-compatible video storage is not configured; video upload endpoints return HTTP 503.");

const server = app.listen(PORT, "0.0.0.0", () => console.log(`MOVIEHUB API listening on port ${PORT}`));
async function shutdown() {
  server.close(async () => { if (pool) await pool.end(); process.exit(0); });
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
