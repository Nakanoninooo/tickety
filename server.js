// tickety — сервер с API перепродажи билетов.
// Данные (пользователи, объявления, заказы, файлы билетов) хранятся в PostgreSQL.
//   • В облаке: задайте переменную DATABASE_URL (строка подключения Neon, Supabase и т. п.).
//   • На своём компьютере без DATABASE_URL: база создаётся сама в папке pgdata/ и тоже не пропадает.
// Запуск: npm install, затем npm start → http://localhost:8080
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 8080;
const TZ = process.env.APP_TIMEZONE || 'Asia/Bishkek'; // для фильтров «дата с / по»
const MAX_FILE = 5 * 1024 * 1024;
const EXT = { 'application/pdf': '.pdf', 'image/png': '.png', 'image/jpeg': '.jpg' };

// ---------- база данных ----------
let db; // { query(sql, params) → { rows } }
async function connect() {
  if (process.env.DATABASE_URL) {
    const { Pool } = require('pg');
    const url = process.env.DATABASE_URL;
    const local = /@(localhost|127\.0\.0\.1)[:/]/.test(url);
    db = new Pool({ connectionString: url, ssl: local || /sslmode=disable/.test(url) ? false : { rejectUnauthorized: false }, max: 5 });
    console.log('База: облачный PostgreSQL');
  } else {
    const { PGlite } = await import('@electric-sql/pglite');
    db = new PGlite(path.join(__dirname, 'pgdata'));
    console.log('База: локальная, папка pgdata/');
  }
  const schema = [
    `CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
      password TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
    `CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY, user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
    `CREATE TABLE IF NOT EXISTS listings (
      id SERIAL PRIMARY KEY, seller_id INT NOT NULL REFERENCES users(id),
      title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', category TEXT NOT NULL DEFAULT '',
      city TEXT NOT NULL DEFAULT '', venue TEXT NOT NULL DEFAULT '', date TIMESTAMPTZ NOT NULL,
      price INT NOT NULL, status TEXT NOT NULL DEFAULT 'active', buyer_id INT REFERENCES users(id),
      file_type TEXT, file_data BYTEA, created_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
    `CREATE TABLE IF NOT EXISTS orders (
      id SERIAL PRIMARY KEY, listing_id INT NOT NULL REFERENCES listings(id),
      buyer_id INT NOT NULL REFERENCES users(id), price INT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now())`
  ];
  for (const s of schema) await db.query(s);
}
const q = async (sql, params = []) => (await db.query(sql, params)).rows;
const one = async (sql, params) => (await q(sql, params))[0];

// поля объявления без самого файла (он тяжёлый)
const COLS = `l.id, l.seller_id, l.title, l.description, l.category, l.city, l.venue, l.date, l.price,
  l.status, l.buyer_id, l.created_at, l.file_type, u.name AS seller_name`;
const FROM = `FROM listings l JOIN users u ON u.id = l.seller_id`;
const pub = r => r && ({
  id: r.id, title: r.title, description: r.description, category: r.category, city: r.city, venue: r.venue,
  date: new Date(r.date).toISOString(), price: r.price, status: r.status, sellerId: r.seller_id,
  sellerName: r.seller_name, buyerId: r.buyer_id ?? undefined, hasFile: !!r.file_type,
  createdAt: new Date(r.created_at).toISOString()
});
const getListing = async id => {
  if (!/^\d+$/.test(id)) err(404, 'Объявление не найдено');
  return (await one(`SELECT ${COLS} ${FROM} WHERE l.id = $1`, [Number(id)])) || err(404, 'Объявление не найдено');
};

// ---------- пароли ----------
const hash = (pw, salt = crypto.randomBytes(16).toString('hex')) =>
  salt + ':' + crypto.scryptSync(pw, salt, 64).toString('hex');
const check = (pw, stored) => {
  const [salt, h] = stored.split(':');
  const a = Buffer.from(h, 'hex'), b = crypto.scryptSync(pw, salt, 64);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
};

// ---------- ответы ----------
class HttpError extends Error { constructor(code, msg) { super(msg); this.code = code; } }
const err = (code, msg) => { throw new HttpError(code, msg); };
const send = (res, code, obj) => {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(obj === undefined ? '' : JSON.stringify(obj));
};
const readBody = (req, limit) => new Promise((ok, bad) => {
  const chunks = []; let size = 0;
  req.on('data', c => { size += c.length; if (size > limit) { bad(new HttpError(413, 'Файл больше 5 МБ')); req.destroy(); } else chunks.push(c); });
  req.on('end', () => ok(Buffer.concat(chunks)));
  req.on('error', bad);
});
const json = async req => {
  const b = await readBody(req, 1024 * 1024);
  if (!b.length) return {};
  try { return JSON.parse(b.toString('utf8')); } catch { err(400, 'Неверный формат данных'); }
};
const auth = async req => {
  const m = (req.headers.authorization || '').match(/^Bearer (.+)$/);
  const user = m && await one(`SELECT u.id, u.name, u.email FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = $1`, [m[1]]);
  if (!user) err(401, 'Нужно войти в аккаунт');
  return { user, token: m[1] };
};
const newSession = async user => {
  const token = crypto.randomBytes(24).toString('hex');
  await q(`INSERT INTO sessions (token, user_id) VALUES ($1, $2)`, [token, user.id]);
  return { token, user: { id: user.id, name: user.name, email: user.email } };
};

function validate(b, partial) {
  const out = {};
  const str = (k, max) => { if (b[k] !== undefined && b[k] !== null) out[k] = String(b[k]).trim().slice(0, max); };
  str('title', 120); str('description', 2000); str('category', 40); str('city', 60); str('venue', 120);
  if (b.date !== undefined) { if (!b.date || isNaN(new Date(b.date))) err(400, 'Неверная дата'); out.date = new Date(b.date).toISOString(); }
  if (b.price !== undefined) { const p = Number(b.price); if (!(p > 0) || p > 1e9) err(400, 'Цена должна быть больше нуля'); out.price = Math.round(p); }
  if (!partial) {
    if (!out.title) err(400, 'Укажите название');
    if (!out.date) err(400, 'Укажите дату');
    if (!out.price) err(400, 'Укажите цену');
  } else if (out.title === '') err(400, 'Укажите название');
  return out;
}

// ---------- маршруты ----------
async function handle(req, res) {
  const url = new URL(req.url, 'http://x');
  const p = url.pathname, M = req.method;
  let m;

  if (M === 'POST' && p === '/api/auth/register') {
    const b = await json(req);
    const email = String(b.email || '').trim().toLowerCase(), password = String(b.password || '');
    if (!/^\S+@\S+\.\S+$/.test(email)) err(400, 'Введите корректный email');
    if (password.length < 6) err(400, 'Пароль должен быть не короче 6 символов');
    if (await one(`SELECT 1 FROM users WHERE email = $1`, [email])) err(409, 'Пользователь с таким email уже есть');
    const name = String(b.name || '').trim().slice(0, 60) || email.split('@')[0];
    const user = await one(`INSERT INTO users (name, email, password) VALUES ($1, $2, $3) RETURNING id, name, email`, [name, email, hash(password)]);
    return send(res, 201, await newSession(user));
  }
  if (M === 'POST' && p === '/api/auth/login') {
    const b = await json(req);
    const user = await one(`SELECT * FROM users WHERE email = $1`, [String(b.email || '').trim().toLowerCase()]);
    if (!user || !check(String(b.password || ''), user.password)) err(401, 'Неверный email или пароль');
    return send(res, 200, await newSession(user));
  }
  if (M === 'POST' && p === '/api/auth/logout') {
    const { token } = await auth(req);
    await q(`DELETE FROM sessions WHERE token = $1`, [token]);
    return send(res, 200, { ok: true });
  }

  if (M === 'GET' && p === '/api/listings') {
    const s = url.searchParams, where = [`l.status = 'active'`], args = [];
    const add = (cond, v) => { args.push(v); where.push(cond.replace('?', '$' + args.length)); };
    if (s.get('q')) add(`(l.title || ' ' || l.description || ' ' || l.venue || ' ' || l.city) ILIKE ?`, '%' + s.get('q').replace(/[\\%_]/g, '\\$&') + '%');
    if (s.get('category')) add(`l.category = ?`, s.get('category'));
    if (s.get('city')) add(`l.city = ?`, s.get('city'));
    if (s.get('minPrice') && !isNaN(s.get('minPrice'))) add(`l.price >= ?`, Number(s.get('minPrice')));
    if (s.get('maxPrice') && !isNaN(s.get('maxPrice'))) add(`l.price <= ?`, Number(s.get('maxPrice')));
    const day = `(l.date AT TIME ZONE '${TZ.replace(/'/g, '')}')::date`;
    if (/^\d{4}-\d{2}-\d{2}$/.test(s.get('dateFrom') || '')) add(`${day} >= ?::date`, s.get('dateFrom'));
    if (/^\d{4}-\d{2}-\d{2}$/.test(s.get('dateTo') || '')) add(`${day} <= ?::date`, s.get('dateTo'));
    const rows = await q(`SELECT ${COLS} ${FROM} WHERE ${where.join(' AND ')} ORDER BY l.date LIMIT 500`, args);
    return send(res, 200, rows.map(pub));
  }
  if (M === 'POST' && p === '/api/listings') {
    const { user } = await auth(req);
    const v = validate(await json(req));
    const r = await one(`INSERT INTO listings (seller_id, title, description, category, city, venue, date, price)
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`,
      [user.id, v.title, v.description || '', v.category || '', v.city || '', v.venue || '', v.date, v.price]);
    return send(res, 201, pub(await getListing(String(r.id))));
  }

  if ((m = p.match(/^\/api\/listings\/([^/]+)$/))) {
    if (M === 'GET') return send(res, 200, pub(await getListing(m[1])));
    const { user } = await auth(req); const l = await getListing(m[1]);
    if (l.seller_id !== user.id) err(403, 'Это не ваше объявление');
    if (l.status === 'sold') err(400, 'Проданный билет нельзя изменить или удалить');
    if (M === 'PUT') {
      const v = validate(await json(req), true), keys = Object.keys(v);
      if (keys.length) await q(`UPDATE listings SET ${keys.map((k, i) => `${k} = $${i + 2}`).join(', ')} WHERE id = $1`, [l.id, ...keys.map(k => v[k])]);
      return send(res, 200, pub(await getListing(String(l.id))));
    }
    if (M === 'DELETE') {
      await q(`DELETE FROM listings WHERE id = $1 AND status = 'active'`, [l.id]);
      return send(res, 200, { ok: true });
    }
  }

  if ((m = p.match(/^\/api\/listings\/([^/]+)\/file$/))) {
    const { user } = await auth(req); const l = await getListing(m[1]);
    if (M === 'POST') {
      if (l.seller_id !== user.id) err(403, 'Это не ваше объявление');
      if (l.status === 'sold') err(400, 'Билет уже продан');
      const data = await readBody(req, MAX_FILE);
      if (!data.length) err(400, 'Файл пустой');
      const sig = data.subarray(0, 4).toString('hex');
      const type = sig.startsWith('25504446') ? 'application/pdf' : sig === '89504e47' ? 'image/png' : sig.startsWith('ffd8ff') ? 'image/jpeg' : null;
      if (!type) err(400, 'Подходит только PDF, PNG или JPG');
      await q(`UPDATE listings SET file_type = $2, file_data = $3 WHERE id = $1`, [l.id, type, data]);
      return send(res, 200, { ok: true });
    }
    if (M === 'GET') {
      if (l.seller_id !== user.id && l.buyer_id !== user.id) err(403, 'Скачать файл может только продавец или покупатель');
      if (!l.file_type) err(404, 'Файл билета ещё не загружен');
      const f = await one(`SELECT file_data FROM listings WHERE id = $1`, [l.id]);
      const buf = Buffer.from(f.file_data);
      res.writeHead(200, { 'Content-Type': l.file_type, 'Content-Length': buf.length,
        'Content-Disposition': `attachment; filename="ticket-${l.id}${EXT[l.file_type]}"` });
      return res.end(buf);
    }
  }

  if ((m = p.match(/^\/api\/listings\/([^/]+)\/buy$/)) && M === 'POST') {
    const { user } = await auth(req); const l = await getListing(m[1]);
    if (l.seller_id === user.id) err(400, 'Нельзя купить свой билет');
    if (l.status === 'sold') err(409, 'Билет уже продан');
    if (!l.file_type) err(409, 'Продавец ещё не загрузил файл билета, купить его пока нельзя');
    // атомарно: билет купит только один человек, даже если нажали одновременно
    const won = await one(`UPDATE listings SET status = 'sold', buyer_id = $2 WHERE id = $1 AND status = 'active' AND file_type IS NOT NULL RETURNING id`, [l.id, user.id]);
    if (!won) err(409, 'Билет уже продан');
    const order = await one(`INSERT INTO orders (listing_id, buyer_id, price) VALUES ($1, $2, $3) RETURNING *`, [l.id, user.id, l.price]);
    return send(res, 201, { id: order.id, listingId: l.id, buyerId: user.id, price: order.price,
      createdAt: new Date(order.created_at).toISOString(), listing: pub(await getListing(String(l.id))) });
  }

  if (M === 'GET' && p === '/api/my/listings') {
    const { user } = await auth(req);
    return send(res, 200, (await q(`SELECT ${COLS} ${FROM} WHERE l.seller_id = $1 ORDER BY l.created_at DESC`, [user.id])).map(pub));
  }
  if (M === 'GET' && p === '/api/my/orders') {
    const { user } = await auth(req);
    const rows = await q(`SELECT o.id AS order_id, o.price AS order_price, o.created_at AS order_created, ${COLS}
      FROM orders o JOIN listings l ON l.id = o.listing_id JOIN users u ON u.id = l.seller_id
      WHERE o.buyer_id = $1 ORDER BY o.created_at DESC`, [user.id]);
    return send(res, 200, rows.map(r => ({ id: r.order_id, listingId: r.id, buyerId: user.id, price: r.order_price,
      createdAt: new Date(r.order_created).toISOString(), listing: pub(r) })));
  }

  if (p.startsWith('/api/')) err(404, 'Неизвестный запрос');

  // сайт
  if (M === 'GET' && (p === '/' || p === '/index.html')) {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return fs.createReadStream(path.join(__dirname, 'index.html')).pipe(res);
  }
  if (M === 'GET' && p === '/health') return send(res, 200, { ok: true });
  err(404, 'Страница не найдена');
}

const server = http.createServer((req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  res.setHeader('Access-Control-Expose-Headers', 'Content-Disposition');
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
  handle(req, res).catch(e => {
    if (!(e instanceof HttpError)) console.error(e);
    if (!res.headersSent) send(res, e.code || 500, { error: e instanceof HttpError ? e.message : 'Ошибка сервера' });
  });
});

connect()
  .then(() => server.listen(PORT, () => console.log(`tickety: http://localhost:${PORT}`)))
  .catch(e => { console.error('Не удалось подключиться к базе данных:', e.message); process.exit(1); });
