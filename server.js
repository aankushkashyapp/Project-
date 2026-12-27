// StudyTogether server: a blind relay. It stores and forwards ENCRYPTED messages only.
// It never sees names, tasks, questions, drawings, times or passwords: phones encrypt before sending.
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 3000;
const PUB = path.join(__dirname, 'public');
const FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');
const HEX64 = /^[0-9a-f]{64}$/;

// ---------- storage: PostgreSQL if DATABASE_URL is set, otherwise a local file ----------
function fileStore() {
  let g = {}; try { g = JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch (e) { /* first run */ }
  let t; const flush = () => { clearTimeout(t); t = setTimeout(() => { const tmp = FILE + '.tmp'; fs.writeFile(tmp, JSON.stringify(g), (e) => { if (!e) fs.rename(tmp, FILE, () => {}); }); }, 400); };
  return { name: 'file ' + FILE, load: async () => g, addGroup: async () => flush(), addOp: async () => flush(), compact: async () => flush() };
}
async function pgStore(url) {
  const { Pool } = require('pg');
  const pool = new Pool({ connectionString: url, ssl: process.env.PGSSL === '0' || /localhost|127\.0\.0\.1/.test(url) ? false : { rejectUnauthorized: false } });
  await pool.query('create table if not exists st_groups(gh text primary key, salt text not null, hash text not null)');
  await pool.query('create table if not exists st_ops(gh text not null, seq bigint not null, d text not null, primary key(gh, seq))');
  return {
    name: 'PostgreSQL',
    async load() {
      const g = {};
      (await pool.query('select gh, salt, hash from st_groups')).rows.forEach((r) => { g[r.gh] = { salt: r.salt, hash: r.hash, ops: [], next: 0, base: 0 }; });
      (await pool.query('select gh, seq, d from st_ops order by seq')).rows.forEach((r) => { const x = g[r.gh]; if (x) { x.ops.push({ seq: +r.seq, d: r.d }); x.next = Math.max(x.next, +r.seq); } });
      return g;
    },
    addGroup: (gh, x) => pool.query('insert into st_groups(gh, salt, hash) values($1,$2,$3) on conflict do nothing', [gh, x.salt, x.hash]),
    addOp: (gh, seq, d) => pool.query('insert into st_ops(gh, seq, d) values($1,$2,$3) on conflict do nothing', [gh, seq, d]),
    async compact(gh, upTo, d) {
      const c = await pool.connect();
      try { await c.query('begin'); await c.query('delete from st_ops where gh=$1 and seq<=$2', [gh, upTo]); await c.query('insert into st_ops(gh, seq, d) values($1,$2,$3)', [gh, upTo, d]); await c.query('commit'); }
      catch (e) { await c.query('rollback'); throw e; } finally { c.release(); }
    }
  };
}

(async () => {
  const store = process.env.DATABASE_URL ? await pgStore(process.env.DATABASE_URL) : fileStore();
  const groups = await store.load();
  const log = (e) => console.error('storage error:', e && e.message);
  const rooms = new Map(); // group hash -> Set of sockets
  const fails = new Map(); // ip -> { n, t } failed logins

  const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png' };
  const server = http.createServer((req, res) => {
    let p = decodeURIComponent(req.url.split('?')[0]);
    if (p === '/healthz') { res.writeHead(200); return res.end('ok'); }
    if (p === '/') p = '/index.html';
    const f = path.join(PUB, path.normalize(p));
    if (!f.startsWith(PUB)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (err, data) => {
      if (err) { res.writeHead(404); return res.end('Not found'); }
      res.writeHead(200, { 'Content-Type': MIME[path.extname(f)] || 'application/octet-stream', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' });
      res.end(data);
    });
  });

  const hashAuth = (auth, salt) => crypto.scryptSync(auth, salt, 32).toString('hex');
  const send = (w, o) => { if (w.readyState === 1) w.send(JSON.stringify(o)); };
  const toRoom = (gh, o, except) => { const m = JSON.stringify(o); (rooms.get(gh) || []).forEach((w) => { if (w !== except && w.readyState === 1) w.send(m); }); };

  function handle(w, m) {
    if (m.t === 'join') {
      const fl = fails.get(w.ip) || { n: 0, t: Date.now() };
      if (Date.now() - fl.t > 600000) { fl.n = 0; fl.t = Date.now(); }
      if (fl.n >= 10) return send(w, { t: 'err', m: 'Too many wrong attempts. Try again in a few minutes.' });
      if (!HEX64.test(m.gh) || !HEX64.test(m.auth)) return send(w, { t: 'err', m: 'Something went wrong. Update the app and try again.' });
      let g = groups[m.gh];
      if (m.create) {
        if (g) return send(w, { t: 'err', m: 'That group ID is taken. Pick another, or join it.' });
        const salt = crypto.randomBytes(16).toString('hex');
        g = groups[m.gh] = { salt, hash: hashAuth(m.auth, salt), ops: [], next: 0, base: 0 };
        store.addGroup(m.gh, g).catch(log);
      } else {
        const ok = g && crypto.timingSafeEqual(Buffer.from(hashAuth(m.auth, g.salt)), Buffer.from(g.hash));
        if (!ok) { fl.n++; fails.set(w.ip, fl); return send(w, { t: 'err', m: 'Wrong group ID or password.' }); }
      }
      w.gh = m.gh;
      if (!rooms.has(w.gh)) rooms.set(w.gh, new Set());
      rooms.get(w.gh).add(w);
      return send(w, { t: 'ready', now: Date.now(), ops: g.ops });
    }
    const g = groups[w.gh];
    if (!g) return;
    if (m.t === 'op') {
      if (typeof m.d !== 'string' || m.d.length > 16000 || g.ops.length > 3000) return;
      const op = { seq: ++g.next, d: m.d };
      g.ops.push(op);
      toRoom(w.gh, { t: 'op', seq: op.seq, d: op.d, now: Date.now() });
      store.addOp(w.gh, op.seq, op.d).catch(log);
    } else if (m.t === 'eph') {
      if (typeof m.d === 'string' && m.d.length < 2000) toRoom(w.gh, { t: 'eph', d: m.d }, w);
    } else if (m.t === 'compact') {
      const up = m.upTo;
      if (!Number.isInteger(up) || up <= g.base || up > g.next || typeof m.d !== 'string' || m.d.length > 250000) return;
      g.ops = [{ seq: up, d: m.d }].concat(g.ops.filter((o) => o.seq > up));
      g.base = up;
      store.compact(w.gh, up, m.d).catch(log);
    }
  }

  const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 300000 });
  wss.on('connection', (w, req) => {
    w.ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
    w.alive = true; w.cnt = 0; w.win = Date.now();
    w.on('pong', () => { w.alive = true; });
    w.on('message', (raw) => {
      if (Date.now() - w.win > 10000) { w.win = Date.now(); w.cnt = 0; }
      if (++w.cnt > 150) return w.close();
      try { handle(w, JSON.parse(raw)); } catch (e) { /* ignore bad message */ }
    });
    w.on('close', () => { const s = rooms.get(w.gh); if (s) s.delete(w); });
  });
  setInterval(() => wss.clients.forEach((w) => { if (!w.alive) return w.terminate(); w.alive = false; w.ping(); }), 30000);

  server.listen(PORT, () => console.log('StudyTogether on port ' + PORT + ', storage: ' + store.name));
})();
