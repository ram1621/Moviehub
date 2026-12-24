const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const path = require("node:path");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
const pool = process.env.DATABASE_URL ? new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "false" ? false : { rejectUnauthorized: false },
  max: 10, idleTimeoutMillis: 30000, connectionTimeoutMillis: 10000
}) : null;

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], scriptSrc: ["'self'", "'unsafe-inline'"], styleSrc: ["'self'", "'unsafe-inline'"], imgSrc: ["'self'", "data:"], connectSrc: ["'self'"], fontSrc: ["'self'", "data:"], objectSrc: ["'none'"], baseUri: ["'self'"], frameAncestors: ["'none'"] } }, crossOriginResourcePolicy: { policy: "same-origin" } }));
app.use(cors({ origin: process.env.CORS_ORIGIN ? process.env.CORS_ORIGIN.split(",").map(x => x.trim()) : true }));
app.use(express.json({ limit: "256kb" }));
app.use("/api/auth", rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: "draft-7", legacyHeaders: false }));
app.use("/api/chat", rateLimit({ windowMs: 60 * 1000, limit: 120, standardHeaders: "draft-7", legacyHeaders: false }));

const asyncRoute = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const clean = v => typeof v === "string" ? v.trim() : "";
const fail = (res, status, error) => res.status(status).json({ error });
function requireDatabase(req, res, next) {
  if (!pool) return fail(res, 503, "Chat database is not connected yet.");
  next();
}
function authenticate(req, res, next) {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  if (!token || !JWT_SECRET) return fail(res, 401, "Please sign in.");
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { return fail(res, 401, "Your session expired. Please sign in again."); }
}
function issueToken(user) {
  return jwt.sign({ sub: user.id, username: user.username }, JWT_SECRET, { expiresIn: "7d", issuer: "moviehub-chat" });
}
const publicUser = u => ({
  id: u.id, username: u.username, displayName: u.display_name || u.username,
  avatarUrl: u.avatar_url || null, about: u.about || "",
  isOnline: Boolean(u.is_online), lastSeenAt: u.last_seen_at || null
});

const featureSchemaReady = pool ? pool.query(`
  CREATE TABLE IF NOT EXISTS mh_user_blocks (
    blocker_id uuid NOT NULL REFERENCES mh_users(id) ON DELETE CASCADE,
    blocked_id uuid NOT NULL REFERENCES mh_users(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(blocker_id, blocked_id), CHECK(blocker_id <> blocked_id)
  );
  CREATE TABLE IF NOT EXISTS mh_reports (
    id bigserial PRIMARY KEY,
    reporter_id uuid NOT NULL REFERENCES mh_users(id) ON DELETE CASCADE,
    reported_user_id uuid NOT NULL REFERENCES mh_users(id) ON DELETE CASCADE,
    reason varchar(40) NOT NULL, details varchar(1000) NOT NULL DEFAULT '',
    status varchar(20) NOT NULL DEFAULT 'open', created_at timestamptz NOT NULL DEFAULT now()
  );
  CREATE TABLE IF NOT EXISTS mh_message_reactions (
    message_id uuid NOT NULL REFERENCES mh_messages(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES mh_users(id) ON DELETE CASCADE,
    emoji varchar(8) NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(message_id,user_id,emoji)
  );
`).catch(e => { console.error("MOVIEHUB feature schema:", e.message); throw e; }) : Promise.resolve();

app.get("/health", (req, res) => res.json({ ok: true, app: "MOVIEHUB Chat", status: "running" }));
app.get("/api/status", (req, res) => res.json({
  name: "MOVIEHUB Chat", services: { database: Boolean(pool), authentication: Boolean(JWT_SECRET), messaging: Boolean(pool && JWT_SECRET) }
}));

app.post("/api/auth/register", requireDatabase, asyncRoute(async (req, res) => {
  const username = clean(req.body.username).toLowerCase();
  const email = clean(req.body.email).toLowerCase();
  const displayName = clean(req.body.displayName || req.body.username);
  const password = typeof req.body.password === "string" ? req.body.password : "";
  if (!/^[a-z0-9_]{3,24}$/.test(username)) return fail(res, 400, "Username must be 3–24 characters: letters, numbers or underscores.");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return fail(res, 400, "Enter a valid email address.");
  if (displayName.length < 2 || displayName.length > 60) return fail(res, 400, "Display name must be 2–60 characters.");
  if (password.length < 10 || password.length > 128) return fail(res, 400, "Password must be at least 10 characters.");
  if (!JWT_SECRET) return fail(res, 503, "Sign-in is not configured on the server.");
  const hash = await bcrypt.hash(password, 12);
  try {
    const result = await pool.query(
      "INSERT INTO mh_users(username,email,password_hash,display_name) VALUES($1,$2,$3,$4) RETURNING id,username,email,display_name,avatar_url,about,is_online,last_seen_at",
      [username, email, hash, displayName]
    );
    const user = result.rows[0];
    res.status(201).json({ user: { ...publicUser(user), email: user.email }, token: issueToken(user) });
  } catch (e) {
    if (e.code === "23505") return fail(res, 409, "That username or email is already in use.");
    throw e;
  }
}));

app.post("/api/auth/login", requireDatabase, asyncRoute(async (req, res) => {
  const email = clean(req.body.email).toLowerCase();
  const password = typeof req.body.password === "string" ? req.body.password : "";
  if (!email || !password) return fail(res, 400, "Enter your email and password.");
  if (!JWT_SECRET) return fail(res, 503, "Sign-in is not configured on the server.");
  const result = await pool.query(
    "SELECT id,username,email,display_name,avatar_url,about,is_online,last_seen_at,password_hash FROM mh_users WHERE lower(email)=lower($1)",
    [email]
  );
  const user = result.rows[0];
  if (!user || !(await bcrypt.compare(password, user.password_hash))) return fail(res, 401, "Email or password is incorrect.");
  await pool.query("UPDATE mh_users SET is_online=true,last_seen_at=now() WHERE id=$1", [user.id]);
  res.json({ user: { ...publicUser(user), isOnline: true, email: user.email }, token: issueToken(user) });
}));

app.get("/api/auth/me", requireDatabase, authenticate, asyncRoute(async (req, res) => {
  const result = await pool.query(
    "UPDATE mh_users SET is_online=true,last_seen_at=now() WHERE id=$1 RETURNING id,username,email,display_name,avatar_url,about,is_online,last_seen_at",
    [req.user.sub]
  );
  if (!result.rowCount) return fail(res, 401, "Account no longer exists.");
  res.json({ user: { ...publicUser(result.rows[0]), email: result.rows[0].email } });
}));

app.post("/api/auth/logout", requireDatabase, authenticate, asyncRoute(async (req, res) => {
  await pool.query("UPDATE mh_users SET is_online=false,last_seen_at=now() WHERE id=$1", [req.user.sub]);
  res.json({ ok: true });
}));

app.post("/api/chat/ping", requireDatabase, authenticate, asyncRoute(async (req, res) => {
  await pool.query("UPDATE mh_users SET is_online=true,last_seen_at=now() WHERE id=$1", [req.user.sub]);
  res.json({ ok: true });
}));

app.get("/api/chat/users", requireDatabase, authenticate, asyncRoute(async (req, res) => {
  await featureSchemaReady;
  const q = clean(req.query.q).replace(/^@/, "").slice(0, 40);
  if (q.length < 2) return res.json({ users: [] });
  const result = await pool.query(
    "SELECT id,username,display_name,avatar_url,about,(last_seen_at > now()-interval '60 seconds') AS is_online,last_seen_at FROM mh_users u WHERE id<>$1 AND (username ILIKE $2 OR display_name ILIKE $2) AND NOT EXISTS(SELECT 1 FROM mh_user_blocks b WHERE (b.blocker_id=$1 AND b.blocked_id=u.id) OR (b.blocker_id=u.id AND b.blocked_id=$1)) ORDER BY (last_seen_at > now()-interval '60 seconds') DESC,display_name LIMIT 20",
    [req.user.sub, "%" + q.replace(/[\\%_]/g, "\\$&") + "%"]
  );
  res.json({ users: result.rows.map(publicUser) });
}));

app.get("/api/chat/conversations", requireDatabase, authenticate, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT c.id,c.kind,c.title,c.updated_at,
      (SELECT row_to_json(x) FROM (
        SELECT u.id,u.username,u.display_name,u.avatar_url,u.about,
          (u.last_seen_at > now()-interval '60 seconds') AS is_online,u.last_seen_at
        FROM mh_conversation_members cm2 JOIN mh_users u ON u.id=cm2.user_id
        WHERE cm2.conversation_id=c.id AND cm2.user_id<>$1 ORDER BY u.created_at LIMIT 1
      ) x) AS other_user,
      (SELECT m.body FROM mh_messages m WHERE m.conversation_id=c.id AND m.deleted_at IS NULL ORDER BY m.created_at DESC LIMIT 1) AS last_message,
      (SELECT m.created_at FROM mh_messages m WHERE m.conversation_id=c.id ORDER BY m.created_at DESC LIMIT 1) AS last_message_at,
      (SELECT count(*)::int FROM mh_messages m
        WHERE m.conversation_id=c.id AND m.sender_id<>$1 AND m.deleted_at IS NULL
        AND m.created_at > COALESCE(mine.last_read_at,'-infinity'::timestamptz)) AS unread_count
     FROM mh_conversations c JOIN mh_conversation_members mine ON mine.conversation_id=c.id AND mine.user_id=$1
     ORDER BY COALESCE((SELECT max(m.created_at) FROM mh_messages m WHERE m.conversation_id=c.id),c.updated_at) DESC
     LIMIT 100`,
    [req.user.sub]
  );
  res.json({ conversations: result.rows });
}));

app.post("/api/chat/conversations", requireDatabase, authenticate, asyncRoute(async (req, res) => {
  await featureSchemaReady;
  const kind = req.body.kind === "group" ? "group" : "direct";
  const names = Array.isArray(req.body.usernames) ? [...new Set(req.body.usernames.map(x => clean(x).toLowerCase()).filter(x => x && x !== req.user.username))].slice(0, 20) : [];
  const title = clean(req.body.title);
  if (!names.length) return fail(res, 400, "Choose at least one person.");
  if (kind === "group" && (title.length < 2 || title.length > 80)) return fail(res, 400, "Group name must be 2–80 characters.");
  const found = await pool.query("SELECT u.id,u.username FROM mh_users u WHERE u.username=ANY($1::text[]) AND NOT EXISTS(SELECT 1 FROM mh_user_blocks b WHERE (b.blocker_id=$2 AND b.blocked_id=u.id) OR (b.blocker_id=u.id AND b.blocked_id=$2))", [names, req.user.sub]);
  if (found.rowCount !== names.length) return fail(res, 404, "One or more usernames could not be found.");
  if (kind === "direct" && names.length !== 1) return fail(res, 400, "A private chat is between two people.");
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    let conversation;
    if (kind === "direct") {
      const ids = [req.user.sub, found.rows[0].id].sort();
      const pairKey = ids.join(":");
      const existing = await client.query("SELECT id FROM mh_conversations WHERE dm_pair_key=$1", [pairKey]);
      if (existing.rowCount) {
        conversation = existing.rows[0];
      } else {
        const created = await client.query(
          "INSERT INTO mh_conversations(kind,created_by,dm_pair_key) VALUES('direct',$1,$2) RETURNING id",
          [req.user.sub, pairKey]
        );
        conversation = created.rows[0];
        await client.query("INSERT INTO mh_conversation_members(conversation_id,user_id,role) VALUES($1,$2,'owner'),($1,$3,'member')",
          [conversation.id, req.user.sub, found.rows[0].id]);
      }
    } else {
      const created = await client.query("INSERT INTO mh_conversations(kind,title,created_by) VALUES('group',$1,$2) RETURNING id", [title, req.user.sub]);
      conversation = created.rows[0];
      await client.query("INSERT INTO mh_conversation_members(conversation_id,user_id,role) VALUES($1,$2,'owner')", [conversation.id, req.user.sub]);
      for (const u of found.rows) await client.query("INSERT INTO mh_conversation_members(conversation_id,user_id) VALUES($1,$2)", [conversation.id, u.id]);
    }
    await client.query("COMMIT");
    res.status(201).json({ conversationId: conversation.id });
  } catch (e) {
    await client.query("ROLLBACK");
    throw e;
  } finally { client.release(); }
}));


app.get("/api/chat/conversations/:id/members", requireDatabase, authenticate, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT u.id,u.username,u.display_name,u.avatar_url,u.about,
      (u.last_seen_at > now()-interval '60 seconds') AS is_online,u.last_seen_at,
      cm.role,cm.joined_at
     FROM mh_conversation_members cm JOIN mh_users u ON u.id=cm.user_id
     WHERE cm.conversation_id=$1 AND EXISTS (
       SELECT 1 FROM mh_conversation_members mine WHERE mine.conversation_id=$1 AND mine.user_id=$2
     ) ORDER BY CASE WHEN cm.role='owner' THEN 0 ELSE 1 END, u.display_name`,
    [req.params.id, req.user.sub]
  );
  if (!result.rowCount) {
    const check = await pool.query("SELECT 1 FROM mh_conversation_members WHERE conversation_id=$1 AND user_id=$2", [req.params.id, req.user.sub]);
    if (!check.rowCount) return fail(res, 404, "Conversation not found.");
  }
  res.json({ members: result.rows.map(u => ({ ...publicUser(u), role: u.role, joinedAt: u.joined_at })) });
}));

app.post("/api/chat/conversations/:id/members", requireDatabase, authenticate, asyncRoute(async (req, res) => {
  const username = clean(req.body.username).toLowerCase();
  if (!/^[a-z0-9_]{3,24}$/.test(username)) return fail(res, 400, "Enter a valid username.");
  const owner = await pool.query(
    "SELECT c.kind FROM mh_conversations c JOIN mh_conversation_members m ON m.conversation_id=c.id WHERE c.id=$1 AND m.user_id=$2 AND m.role='owner'",
    [req.params.id, req.user.sub]
  );
  if (!owner.rowCount || owner.rows[0].kind !== "group") return fail(res, 403, "Only the group owner can add members.");
  const user = await pool.query("SELECT id FROM mh_users WHERE username=$1", [username]);
  if (!user.rowCount) return fail(res, 404, "That username was not found.");
  try {
    await pool.query("INSERT INTO mh_conversation_members(conversation_id,user_id) VALUES($1,$2)", [req.params.id, user.rows[0].id]);
  } catch (e) {
    if (e.code === "23505") return fail(res, 409, "That person is already in this group.");
    throw e;
  }
  await pool.query("UPDATE mh_conversations SET updated_at=now() WHERE id=$1", [req.params.id]);
  res.status(201).json({ ok: true });
}));

app.delete("/api/chat/conversations/:id/members/:userId", requireDatabase, authenticate, asyncRoute(async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const conversation = await client.query("SELECT kind FROM mh_conversations WHERE id=$1 FOR UPDATE", [req.params.id]);
    if (!conversation.rowCount || conversation.rows[0].kind !== "group") {
      await client.query("ROLLBACK");
      return fail(res, 404, "Group not found.");
    }
    const actor = await client.query("SELECT role FROM mh_conversation_members WHERE conversation_id=$1 AND user_id=$2", [req.params.id, req.user.sub]);
    if (!actor.rowCount) {
      await client.query("ROLLBACK");
      return fail(res, 404, "You are not a member of this group.");
    }
    const targetId = req.params.userId === "me" ? req.user.sub : req.params.userId;
    if (targetId !== req.user.sub && actor.rows[0].role !== "owner") {
      await client.query("ROLLBACK");
      return fail(res, 403, "Only the group owner can remove other members.");
    }
    const target = await client.query("SELECT role FROM mh_conversation_members WHERE conversation_id=$1 AND user_id=$2", [req.params.id, targetId]);
    if (!target.rowCount) {
      await client.query("ROLLBACK");
      return fail(res, 404, "Member not found.");
    }
    if (target.rows[0].role === "owner") {
      if (targetId !== req.user.sub) {
        await client.query("ROLLBACK");
        return fail(res, 400, "The group owner cannot be removed.");
      }
      const successor = await client.query(
        "SELECT user_id FROM mh_conversation_members WHERE conversation_id=$1 AND user_id<>$2 ORDER BY joined_at ASC LIMIT 1",
        [req.params.id, req.user.sub]
      );
      if (!successor.rowCount) {
        await client.query("ROLLBACK");
        return fail(res, 400, "Add another member before leaving this group.");
      }
      await client.query("UPDATE mh_conversation_members SET role='owner' WHERE conversation_id=$1 AND user_id=$2", [req.params.id, successor.rows[0].user_id]);
    }
    await client.query("DELETE FROM mh_conversation_members WHERE conversation_id=$1 AND user_id=$2", [req.params.id, targetId]);
    await client.query("COMMIT");
    res.json({ ok: true });
  } catch (e) {
    try { await client.query("ROLLBACK"); } catch {}
    throw e;
  } finally { client.release(); }
}));


const typingUsers = new Map();
app.post("/api/chat/conversations/:id/typing", requireDatabase, authenticate, asyncRoute(async (req, res) => {
  const member = await pool.query("SELECT 1 FROM mh_conversation_members WHERE conversation_id=$1 AND user_id=$2", [req.params.id, req.user.sub]);
  if (!member.rowCount) return fail(res, 404, "Conversation not found.");
  const key = req.params.id + ":" + req.user.sub;
  if (req.body.typing === true) typingUsers.set(key, { conversationId: req.params.id, userId: req.user.sub, username: req.user.username, expiresAt: Date.now() + 6000 });
  else typingUsers.delete(key);
  res.json({ ok: true });
}));
app.get("/api/chat/conversations/:id/typing", requireDatabase, authenticate, asyncRoute(async (req, res) => {
  const member = await pool.query("SELECT 1 FROM mh_conversation_members WHERE conversation_id=$1 AND user_id=$2", [req.params.id, req.user.sub]);
  if (!member.rowCount) return fail(res, 404, "Conversation not found.");
  const now = Date.now();
  const users = [];
  for (const [key, item] of typingUsers) {
    if (item.expiresAt <= now) { typingUsers.delete(key); continue; }
    if (item.conversationId === req.params.id && item.userId !== req.user.sub) users.push(item.username);
  }
  res.json({ users });
}));

app.get("/api/chat/conversations/:id/messages", requireDatabase, authenticate, asyncRoute(async (req, res) => {
  const member = await pool.query("SELECT 1 FROM mh_conversation_members WHERE conversation_id=$1 AND user_id=$2", [req.params.id, req.user.sub]);
  if (!member.rowCount) return fail(res, 404, "Conversation not found.");
  await featureSchemaReady;
  const result = await pool.query(
    `SELECT m.id,m.body,m.created_at,m.edited_at,m.sender_id,u.username,u.display_name,
      (SELECT count(*)::int FROM mh_conversation_members reader WHERE reader.conversation_id=m.conversation_id AND reader.user_id<>m.sender_id AND reader.last_read_at>=m.created_at) AS read_by_count,
      (SELECT COALESCE(json_agg(json_build_object('emoji',r.emoji,'count',r.reaction_count,'reactedByMe',r.reacted_by_me)),'[]'::json)
       FROM (SELECT emoji,count(*)::int AS reaction_count,bool_or(user_id=$2) AS reacted_by_me
             FROM mh_message_reactions WHERE message_id=m.id GROUP BY emoji) r) AS reactions
     FROM mh_messages m JOIN mh_users u ON u.id=m.sender_id
     WHERE m.conversation_id=$1 AND m.deleted_at IS NULL ORDER BY m.created_at DESC LIMIT 100`,
    [req.params.id, req.user.sub]
  );
  await pool.query("UPDATE mh_conversation_members SET last_read_at=now() WHERE conversation_id=$1 AND user_id=$2", [req.params.id, req.user.sub]);
  res.json({ messages: result.rows.reverse() });
}));

app.post("/api/chat/conversations/:id/messages", requireDatabase, authenticate, asyncRoute(async (req, res) => {
  const body = clean(req.body.body);
  if (!body || body.length > 4000) return fail(res, 400, "Message must be 1–4,000 characters.");
  const member = await pool.query(`SELECT c.kind FROM mh_conversation_members mine JOIN mh_conversations c ON c.id=mine.conversation_id WHERE mine.conversation_id=$1 AND mine.user_id=$2`, [req.params.id, req.user.sub]);
  if (!member.rowCount) return fail(res, 404, "Conversation not found.");
  if(member.rows[0].kind==="direct"){
   const blocked=await pool.query(`SELECT 1 FROM mh_conversation_members other JOIN mh_user_blocks b ON (b.blocker_id=$1 AND b.blocked_id=other.user_id) OR (b.blocker_id=other.user_id AND b.blocked_id=$1) WHERE other.conversation_id=$2 AND other.user_id<>$1 LIMIT 1`,[req.user.sub,req.params.id]);
   if(blocked.rowCount)return fail(res,403,"Messaging is unavailable because one of you has blocked the other.");
  }
  const result = await pool.query(
    "INSERT INTO mh_messages(conversation_id,sender_id,body) VALUES($1,$2,$3) RETURNING id,body,created_at,sender_id",
    [req.params.id, req.user.sub, body]
  );
  await pool.query("UPDATE mh_conversations SET updated_at=now() WHERE id=$1", [req.params.id]);
  res.status(201).json({ message: result.rows[0] });
}));


app.patch("/api/chat/messages/:messageId", requireDatabase, authenticate, asyncRoute(async (req,res) => {
 const body=clean(req.body.body);
 if(!body||body.length>4000)return fail(res,400,"Message must be 1–4,000 characters.");
 const result=await pool.query("UPDATE mh_messages m SET body=$1,edited_at=now() WHERE m.id=$2 AND m.sender_id=$3 AND m.deleted_at IS NULL AND m.created_at>now()-interval '15 minutes' AND EXISTS(SELECT 1 FROM mh_conversation_members cm WHERE cm.conversation_id=m.conversation_id AND cm.user_id=$3) RETURNING m.id,m.body,m.edited_at",[body,req.params.messageId,req.user.sub]);
 if(!result.rowCount)return fail(res,404,"Message not found, or the 15-minute edit period has passed.");
 res.json({message:result.rows[0]});
}));
app.delete("/api/chat/messages/:messageId", requireDatabase, authenticate, asyncRoute(async (req,res) => {
 const result=await pool.query("UPDATE mh_messages m SET deleted_at=now(),body='This message was deleted.' WHERE m.id=$1 AND m.sender_id=$2 AND m.deleted_at IS NULL AND EXISTS(SELECT 1 FROM mh_conversation_members cm WHERE cm.conversation_id=m.conversation_id AND cm.user_id=$2) RETURNING m.id",[req.params.messageId,req.user.sub]);
 if(!result.rowCount)return fail(res,404,"Message not found or already deleted.");
 res.json({ok:true});
}));
app.post("/api/chat/messages/:messageId/reactions", requireDatabase, authenticate, asyncRoute(async (req,res) => {
 await featureSchemaReady;
 const emoji=clean(req.body.emoji);
 if(!["👍","❤️","😂","😮","😢","🔥"].includes(emoji))return fail(res,400,"Choose a supported reaction.");
 const message=await pool.query(
  "SELECT m.id FROM mh_messages m JOIN mh_conversation_members cm ON cm.conversation_id=m.conversation_id AND cm.user_id=$2 WHERE m.id=$1 AND m.deleted_at IS NULL",
  [req.params.messageId,req.user.sub]
 );
 if(!message.rowCount)return fail(res,404,"Message not found.");
 const removed=await pool.query("DELETE FROM mh_message_reactions WHERE message_id=$1 AND user_id=$2 AND emoji=$3 RETURNING message_id",[req.params.messageId,req.user.sub,emoji]);
 if(!removed.rowCount){
  await pool.query("INSERT INTO mh_message_reactions(message_id,user_id,emoji) VALUES($1,$2,$3) ON CONFLICT DO NOTHING",[req.params.messageId,req.user.sub,emoji]);
 }
 res.json({ok:true,active:!removed.rowCount});
}));

app.post("/api/chat/conversations/:id/read", requireDatabase, authenticate, asyncRoute(async (req, res) => {
  const member = await pool.query("UPDATE mh_conversation_members SET last_read_at=now() WHERE conversation_id=$1 AND user_id=$2 RETURNING conversation_id", [req.params.id, req.user.sub]);
  if (!member.rowCount) return fail(res, 404, "Conversation not found.");
  res.json({ ok: true });
}));

app.patch("/api/chat/profile", requireDatabase, authenticate, asyncRoute(async (req, res) => {
  const displayName = clean(req.body.displayName);
  const about = clean(req.body.about);
  if (displayName.length < 2 || displayName.length > 60 || about.length > 160) return fail(res, 400, "Check your name and bio lengths.");
  const result = await pool.query(
    "UPDATE mh_users SET display_name=$1,about=$2 WHERE id=$3 RETURNING id,username,email,display_name,avatar_url,about,is_online,last_seen_at",
    [displayName, about, req.user.sub]
  );
  res.json({ user: { ...publicUser(result.rows[0]), email: result.rows[0].email } });
}));


app.get("/api/chat/notifications", requireDatabase, authenticate, asyncRoute(async (req,res) => {
 await featureSchemaReady;
 const result=await pool.query(`SELECT m.id,m.body,m.created_at,m.conversation_id,u.username,u.display_name
 FROM mh_messages m JOIN mh_conversation_members mine ON mine.conversation_id=m.conversation_id AND mine.user_id=$1
 JOIN mh_users u ON u.id=m.sender_id WHERE m.sender_id<>$1 AND m.deleted_at IS NULL
 AND m.created_at>COALESCE(mine.last_read_at,'-infinity'::timestamptz)
 AND NOT EXISTS(SELECT 1 FROM mh_user_blocks b WHERE b.blocker_id=$1 AND b.blocked_id=m.sender_id)
 ORDER BY m.created_at DESC LIMIT 30`,[req.user.sub]);
 res.json({notifications:result.rows});
}));
app.post("/api/chat/users/:userId/block", requireDatabase, authenticate, asyncRoute(async (req,res) => {
 await featureSchemaReady;
 if(req.params.userId===req.user.sub)return fail(res,400,"You cannot block yourself.");
 const user=await pool.query("SELECT id FROM mh_users WHERE id=$1",[req.params.userId]);
 if(!user.rowCount)return fail(res,404,"User not found.");
 await pool.query("INSERT INTO mh_user_blocks(blocker_id,blocked_id) VALUES($1,$2) ON CONFLICT DO NOTHING",[req.user.sub,req.params.userId]);
 res.json({ok:true});
}));
app.delete("/api/chat/users/:userId/block", requireDatabase, authenticate, asyncRoute(async (req,res) => {
 await featureSchemaReady;
 await pool.query("DELETE FROM mh_user_blocks WHERE blocker_id=$1 AND blocked_id=$2",[req.user.sub,req.params.userId]);
 res.json({ok:true});
}));
app.post("/api/chat/users/:userId/report", requireDatabase, authenticate, asyncRoute(async (req,res) => {
 await featureSchemaReady;
 const reason=clean(req.body.reason).slice(0,40), details=clean(req.body.details).slice(0,1000);
 if(req.params.userId===req.user.sub)return fail(res,400,"You cannot report yourself.");
 if(!["spam","harassment","impersonation","inappropriate","other"].includes(reason))return fail(res,400,"Choose a valid report reason.");
 const user=await pool.query("SELECT id FROM mh_users WHERE id=$1",[req.params.userId]);
 if(!user.rowCount)return fail(res,404,"User not found.");
 await pool.query("INSERT INTO mh_reports(reporter_id,reported_user_id,reason,details) VALUES($1,$2,$3,$4)",[req.user.sub,req.params.userId,reason,details]);
 res.status(201).json({ok:true});
}));
app.use(express.static(path.join(__dirname), { index: "index.html", dotfiles: "ignore" }));
app.use((req, res) => res.status(404).json({ error: "Route not found." }));
app.use((err, req, res, next) => {
  console.error("MOVIEHUB Chat error:", err.message);
  if (res.headersSent) return next(err);
  res.status(500).json({ error: "Something went wrong. Please try again." });
});

if (!JWT_SECRET && process.env.NODE_ENV === "production") console.warn("WARNING: JWT_SECRET is not configured.");
if (!pool) console.warn("WARNING: DATABASE_URL is not configured.");
const server = app.listen(PORT, "0.0.0.0", () => console.log(`MOVIEHUB Chat listening on port ${PORT}`));
async function shutdown() { server.close(async () => { if (pool) await pool.end(); process.exit(0); }); }
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
