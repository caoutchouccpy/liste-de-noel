// Serveur de la liste de Noël familiale : sert la page et garde les listes dans Postgres.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const SECRET = process.env.SECRET || 'dev-secret-change-me';
const ADMIN_KEY = process.env.ADMIN_KEY || '';
const OLD_ORIGINS = (process.env.OLD_ORIGINS || 'https://liste-de-noel-o5n6.onrender.com').split(',').map(s => s.trim()).filter(Boolean);
const IDS = ['youssef', 'sarra', 'maman'];
const KIDS = ['youssef', 'sarra'];
const CATS = ['tech', 'mode', 'livres', 'jeux', 'maison', 'exp', 'autre'];
const PAGE = path.join(__dirname, 'public', 'index.html');

/* ---------- stockage ---------- */
const fresh = () => ({ profiles: Object.fromEntries(IDS.map(id => [id, { pin: '', budget: 0, items: [] }])) });
let pool = null;
if (process.env.DATABASE_URL) {
  const { Pool } = require('pg');
  const url = process.env.DATABASE_URL;
  pool = new Pool({ connectionString: url, ssl: /\.render\.com/.test(url) ? { rejectUnauthorized: false } : false });
}
const FILE = path.join(__dirname, 'data.json');
let DATA = fresh();

async function load() {
  if (pool) {
    await pool.query('create table if not exists app (id int primary key, data jsonb not null)');
    await pool.query('insert into app (id, data) values (1, $1) on conflict (id) do nothing', [JSON.stringify(fresh())]);
    DATA = (await pool.query('select data from app where id = 1')).rows[0].data;
  } else {
    try { DATA = JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch (e) { DATA = fresh(); }
  }
  DATA.profiles = DATA.profiles || {};
  for (const id of IDS) {
    const p = DATA.profiles[id] = DATA.profiles[id] || {};
    p.pin = p.pin || ''; p.budget = +p.budget || 0; p.items = Array.isArray(p.items) ? p.items : [];
  }
}
let saving = Promise.resolve();
function persist() {
  const snap = JSON.stringify(DATA);
  saving = saving.then(() => pool
    ? pool.query('update app set data = $1 where id = 1', [snap])
    : fs.promises.writeFile(FILE, snap)).catch(e => console.error('Sauvegarde impossible', e));
  return saving;
}

/* ---------- codes et sessions ---------- */
const hashPin = (id, pin, salt = crypto.randomBytes(16).toString('hex')) => salt + ':' + crypto.scryptSync(id + '|' + pin, salt, 32).toString('hex');
function checkPin(id, pin, stored) {
  const [salt, h] = String(stored || '').split(':');
  if (!salt || !h) return false;
  const x = crypto.scryptSync(id + '|' + pin, salt, 32), y = Buffer.from(h, 'hex');
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
const sign = s => crypto.createHmac('sha256', SECRET).update(s).digest('base64url');
function makeToken(id) {
  const body = `${id}.${Date.now() + 60 * 864e5}.${DATA.profiles[id].pin.slice(0, 10)}`;
  return body + '.' + sign(body);
}
function readToken(req) {
  const t = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  const parts = t.split('.');
  if (parts.length !== 4) return null;
  const [id, exp, pv, sig] = parts, body = `${id}.${exp}.${pv}`;
  const good = Buffer.from(sign(body)), got = Buffer.from(sig);
  if (good.length !== got.length || !crypto.timingSafeEqual(good, got)) return null;
  if (!IDS.includes(id) || +exp < Date.now()) return null;
  const pin = DATA.profiles[id].pin;
  if (!pin || pin.slice(0, 10) !== pv) return null;
  return id;
}
const fails = {};
function locked(id) {
  const f = fails[id];
  return f && f.until > Date.now() ? Math.ceil((f.until - Date.now()) / 1000) : 0;
}
function failed(id) {
  const f = fails[id] = fails[id] || { n: 0, level: 0, until: 0 };
  f.n++;
  if (f.n >= 5) { f.n = 0; f.level++; f.until = Date.now() + 30000 * 2 ** (f.level - 1); }
  return f;
}
// Vérifie un code ; renvoie null si bon, sinon [statut, message]
function verify(id, pin) {
  const wait = locked(id);
  if (wait) return [429, `Trop d'essais. Réessaie dans ${wait} s.`];
  if (checkPin(id, pin, DATA.profiles[id].pin)) { delete fails[id]; return null; }
  const f = failed(id), w = locked(id);
  return w ? [429, `Trop d'essais. Réessaie dans ${w} s.`] : [401, `Code incorrect. Encore ${5 - f.n} essai${5 - f.n > 1 ? 's' : ''}.`];
}

/* ---------- souhaits ---------- */
const BLANK = { title: 'Souhait', url: '', price: 0, cat: 'autre', prio: 2, note: '', img: '' };
function cleanFields(b, it) {
  if ('title' in b) it.title = String(b.title || '').trim().slice(0, 90) || 'Souhait';
  if ('url' in b) it.url = String(b.url || '').trim().slice(0, 800);
  if ('price' in b) it.price = Math.max(0, Math.min(1e6, +b.price || 0));
  if ('cat' in b) it.cat = CATS.includes(b.cat) ? b.cat : 'autre';
  if ('prio' in b) it.prio = Math.min(3, Math.max(1, Math.round(+b.prio) || 2));
  if ('note' in b) it.note = String(b.note || '').slice(0, 240);
  if ('img' in b) { const s = String(b.img || ''); it.img = s.length < 600000 && /^data:image\/(png|jpe?g|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(s) ? s : ''; }
  return it;
}
const newId = () => crypto.randomBytes(6).toString('hex');
const canEdit = (me, owner) => me === owner || me === 'maman';
function viewFor(me) {
  const profiles = {};
  for (const id of IDS) {
    const p = DATA.profiles[id], own = id === me;
    profiles[id] = {
      hasPin: !!p.pin,
      items: p.items.filter(i => !i.hid || own).map(i => ({ ...i, got: own ? false : !!i.got, hid: own ? !!i.hid : false }))
    };
    if (me === 'maman') profiles[id].budget = p.budget || 0;
  }
  return { me, profiles };
}

/* ---------- HTTP ---------- */
function send(res, status, obj, extra = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...extra });
  res.end(body);
}
function readBody(req) {
  return new Promise((ok, ko) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > 2e6) { ko(Object.assign(new Error('Trop gros'), { status: 413 })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { ok(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); } catch (e) { ko(Object.assign(new Error('JSON invalide'), { status: 400 })); } });
    req.on('error', ko);
  });
}

async function handle(req, res) {
  const url = new URL(req.url, 'http://x');
  const p = url.pathname, m = req.method;

  if (!p.startsWith('/api/')) {
    if (m !== 'GET' && m !== 'HEAD') return send(res, 405, { error: 'Méthode refusée' });
    if (p === '/' || p === '/index.html') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache' });
      return res.end(m === 'HEAD' ? '' : fs.readFileSync(PAGE));
    }
    if (p === '/healthz') return send(res, 200, { ok: true, storage: pool ? 'postgres' : 'file' });
    res.writeHead(302, { location: '/' }); return res.end();
  }

  // Transfert depuis l'ancien site (autre adresse) : CORS limité à cette adresse
  const origin = req.headers.origin;
  const cors = origin && OLD_ORIGINS.includes(origin) ? { 'access-control-allow-origin': origin, vary: 'Origin' } : {};
  if (m === 'OPTIONS' && p === '/api/import') {
    res.writeHead(204, { ...cors, 'access-control-allow-methods': 'POST', 'access-control-allow-headers': 'content-type', 'access-control-max-age': '600' });
    return res.end();
  }

  const body = m === 'POST' || m === 'PUT' ? await readBody(req) : {};

  if (m === 'GET' && p === '/api/profiles') return send(res, 200, { profiles: IDS.map(id => ({ id, hasPin: !!DATA.profiles[id].pin })) });

  if (m === 'POST' && p === '/api/pin') {
    const { id, pin } = body;
    if (!IDS.includes(id) || !/^\d{4}$/.test(String(pin))) return send(res, 400, { error: 'Code invalide' });
    if (DATA.profiles[id].pin) return send(res, 409, { error: 'Ce profil a déjà un code' });
    DATA.profiles[id].pin = hashPin(id, String(pin)); await persist();
    return send(res, 200, { token: makeToken(id) });
  }

  if (m === 'POST' && p === '/api/login') {
    const { id, pin } = body;
    if (!IDS.includes(id)) return send(res, 400, { error: 'Profil inconnu' });
    if (!DATA.profiles[id].pin) return send(res, 409, { error: 'Ce profil n’a pas encore de code' });
    const err = verify(id, String(pin));
    if (err) return send(res, err[0], { error: err[1] });
    return send(res, 200, { token: makeToken(id) });
  }

  if (m === 'POST' && p === '/api/reset-pin') {
    const { id, key } = body;
    const a = Buffer.from(String(key || '')), b = Buffer.from(ADMIN_KEY);
    const wait = locked('admin');
    if (wait) return send(res, 429, { error: `Trop d'essais. Réessaie dans ${wait} s.` });
    if (!ADMIN_KEY || a.length !== b.length || !crypto.timingSafeEqual(a, b)) { failed('admin'); return send(res, 403, { error: 'Clé de secours incorrecte' }); }
    if (!IDS.includes(id)) return send(res, 400, { error: 'Profil inconnu' });
    DATA.profiles[id].pin = ''; delete fails[id]; await persist();
    return send(res, 200, { ok: true });
  }

  if (m === 'POST' && p === '/api/import') {
    const { id, pin, items } = body;
    if (!IDS.includes(id) || !/^\d{4}$/.test(String(pin)) || !Array.isArray(items)) return send(res, 400, { error: 'Données invalides' }, cors);
    if (DATA.profiles[id].pin) { const err = verify(id, String(pin)); if (err) return send(res, err[0], { error: err[1] }, cors); }
    else DATA.profiles[id].pin = hashPin(id, String(pin));
    const list = DATA.profiles[id].items, have = new Set(list.map(i => i.title.toLowerCase()));
    let added = 0;
    for (const raw of items.slice(0, 200)) {
      const it = cleanFields(raw || {}, { id: newId(), t: +raw?.t || Date.now(), got: false, hid: KIDS.includes(id) && !!raw?.hid, ...BLANK });
      if (have.has(it.title.toLowerCase())) continue;
      have.add(it.title.toLowerCase()); list.push(it); added++;
    }
    await persist();
    return send(res, 200, { added }, cors);
  }

  const me = readToken(req);
  if (!me) return send(res, 401, { error: 'Reconnecte-toi' });

  if (m === 'GET' && p === '/api/state') return send(res, 200, viewFor(me));

  if (m === 'PUT' && p === '/api/pin') {
    if (!/^\d{4}$/.test(String(body.pin))) return send(res, 400, { error: 'Code invalide' });
    DATA.profiles[me].pin = hashPin(me, String(body.pin)); await persist();
    return send(res, 200, { token: makeToken(me) });
  }

  let r;
  if ((r = p.match(/^\/api\/budget\/(\w+)$/)) && m === 'PUT') {
    if (me !== 'maman' || !IDS.includes(r[1])) return send(res, 403, { error: 'Réservé à Maman' });
    DATA.profiles[r[1]].budget = Math.max(0, Math.min(1e6, +body.budget || 0)); await persist();
    return send(res, 200, viewFor(me));
  }
  if ((r = p.match(/^\/api\/items\/(\w+)$/)) && m === 'POST') {
    const owner = r[1];
    if (!IDS.includes(owner) || !canEdit(me, owner)) return send(res, 403, { error: 'Tu ne peux pas modifier cette liste' });
    const it = cleanFields(body, { id: newId(), t: Date.now(), got: false, hid: false, ...BLANK });
    DATA.profiles[owner].items.push(it); await persist();
    return send(res, 200, { ...viewFor(me), added: it.id });
  }
  if ((r = p.match(/^\/api\/items\/(\w+)\/(\w+)$/)) && (m === 'PUT' || m === 'DELETE')) {
    const [, owner, id] = r;
    if (!IDS.includes(owner)) return send(res, 404, { error: 'Liste introuvable' });
    const list = DATA.profiles[owner].items, it = list.find(i => i.id === id);
    if (!it || (it.hid && owner !== me)) return send(res, 404, { error: 'Ce souhait n’existe plus' });
    if (m === 'DELETE') {
      if (!canEdit(me, owner)) return send(res, 403, { error: 'Tu ne peux pas modifier cette liste' });
      list.splice(list.indexOf(it), 1); await persist();
      return send(res, 200, viewFor(me));
    }
    const edits = ['title', 'url', 'price', 'cat', 'prio', 'note', 'img'].some(k => k in body);
    if (edits && !canEdit(me, owner)) return send(res, 403, { error: 'Tu ne peux pas modifier cette liste' });
    if ('got' in body && owner === me) return send(res, 403, { error: 'Pas sur ta propre liste' });
    if ('hid' in body && !(owner === me && KIDS.includes(me))) return send(res, 403, { error: 'Option réservée à Youssef et Sarra' });
    cleanFields(body, it);
    if ('got' in body) it.got = !!body.got;
    if ('hid' in body) it.hid = !!body.hid;
    await persist();
    return send(res, 200, viewFor(me));
  }
  return send(res, 404, { error: 'Introuvable' });
}

load().then(() => {
  http.createServer((req, res) => {
    handle(req, res).catch(e => { console.error(e); if (!res.headersSent) send(res, e.status || 500, { error: e.status ? e.message : 'Erreur du serveur' }); });
  }).listen(PORT, () => console.log('Liste de Noël prête sur le port ' + PORT));
}).catch(e => { console.error('Démarrage impossible', e); process.exit(1); });
