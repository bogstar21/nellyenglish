const express = require("express");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const path = require("path");

const SECRET = process.env.JWT_SECRET;
const INVITE = process.env.INVITE_CODE || "";
const DB = process.env.DATABASE_URL;
if (!SECRET || !DB) { console.error("Missing JWT_SECRET or DATABASE_URL"); process.exit(1); }

const pool = new Pool({
  connectionString: DB,
  ssl: /localhost|railway\.internal/.test(DB) ? false : { rejectUnauthorized: false },
});
const app = express();
app.use(express.json({ limit: "100kb" }));
app.use(express.static(path.join(__dirname, "public")));

// very simple brute-force limiter: 10 tries per 10 minutes per IP
const tries = new Map();
function limited(req) {
  const k = req.ip, now = Date.now();
  const a = (tries.get(k) || []).filter(t => now - t < 600000);
  a.push(now); tries.set(k, a);
  return a.length > 10;
}
const sign = (u) => jwt.sign({ id: u.id, username: u.username }, SECRET, { expiresIn: "90d" });

app.post("/api/register", async (req, res) => {
  try {
    if (limited(req)) return res.status(429).json({ error: "Too many tries. Wait 10 minutes." });
    const { username = "", password = "", invite = "" } = req.body;
    if (INVITE && invite !== INVITE) return res.status(403).json({ error: "Wrong invite code." });
    if (!/^[a-z0-9_]{3,20}$/.test(username)) return res.status(400).json({ error: "Username: 3-20 letters, numbers or _" });
    if (password.length < 6) return res.status(400).json({ error: "Password: at least 6 characters." });
    const hash = await bcrypt.hash(password, 10);
    const r = await pool.query(
      "INSERT INTO users(username, pass) VALUES($1,$2) ON CONFLICT DO NOTHING RETURNING id, username",
      [username, hash]);
    if (!r.rows[0]) return res.status(409).json({ error: "That username is taken." });
    res.json({ token: sign(r.rows[0]), username });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

app.post("/api/login", async (req, res) => {
  try {
    if (limited(req)) return res.status(429).json({ error: "Too many tries. Wait 10 minutes." });
    const { username = "", password = "" } = req.body;
    const r = await pool.query("SELECT id, username, pass FROM users WHERE username=$1", [username]);
    const u = r.rows[0];
    if (!u || !(await bcrypt.compare(password, u.pass))) return res.status(401).json({ error: "Wrong username or password." });
    res.json({ token: sign(u), username: u.username });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

function auth(req, res, next) {
  try {
    req.user = jwt.verify((req.headers.authorization || "").replace("Bearer ", ""), SECRET);
    next();
  } catch (e) { res.status(401).json({ error: "auth" }); }
}

// Merge two devices' progress so nothing is lost
function merge(a = {}, b = {}) {
  return {
    pts: Math.max(+a.pts || 0, +b.pts || 0),
    posts: Object.assign({}, a.posts, b.posts),
    done: [...new Set([...(a.done || []), ...(b.done || [])])],
    sent: Math.max(+a.sent || 0, +b.sent || 0),
  };
}

app.get("/api/state", auth, async (req, res) => {
  const r = await pool.query("SELECT state FROM users WHERE id=$1", [req.user.id]);
  res.json({ state: r.rows[0] ? r.rows[0].state : {} });
});

app.post("/api/state", auth, async (req, res) => {
  try {
    const r = await pool.query("SELECT state FROM users WHERE id=$1", [req.user.id]);
    const merged = merge(r.rows[0] && r.rows[0].state, req.body.state);
    await pool.query("UPDATE users SET state=$1, updated=now() WHERE id=$2", [merged, req.user.id]);
    res.json({ state: merged });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

(async () => {
  await pool.query(`CREATE TABLE IF NOT EXISTS users(
    id SERIAL PRIMARY KEY, username TEXT UNIQUE NOT NULL, pass TEXT NOT NULL,
    state JSONB NOT NULL DEFAULT '{}', updated TIMESTAMPTZ DEFAULT now())`);
  app.listen(process.env.PORT || 3000, () => console.log("Running"));
})();
