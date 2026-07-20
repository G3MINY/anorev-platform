require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');
const { randomBytes, createHmac } = require('crypto');
const axios = require('axios');

const app = express();
app.use(cors());
app.use(express.json());

const db = new Database('anorev.db');
db.pragma('journal_mode=WAL');
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, password TEXT NOT NULL,
    username TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    api_key TEXT, api_secret TEXT, balance REAL DEFAULT 0,
    total_pnl REAL DEFAULT 0, total_fees REAL DEFAULT 0, fee_pct REAL DEFAULT 15,
    last_ping DATETIME
  );
  CREATE TABLE IF NOT EXISTS trades (
    id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL,
    symbol TEXT NOT NULL, side TEXT NOT NULL, entry REAL,
    exit_price REAL, qty REAL, pnl REAL, fee REAL,
    opened_at DATETIME DEFAULT CURRENT_TIMESTAMP, closed_at DATETIME,
    status TEXT DEFAULT 'open'
  );
`);

const JWT_SECRET = process.env.JWT_SECRET || 'anorev_key_' + randomBytes(32).toString('hex');

function auth(req, res, next) {
  const t = req.headers.authorization?.split(' ')[1];
  if (!t) return res.status(401).json({ error: 'Token richiesto' });
  try { req.user = jwt.verify(t, JWT_SECRET); next(); }
  catch { res.status(401).json({ error: 'Token non valido' }); }
}

// ─── BYBIT API FUNCTIONS ──────────────────
async function bybitCall(apiKey, apiSecret, endpoint, params = {}) {
  const timestamp = Date.now().toString();
  const query = Object.entries(params).sort(([a],[b])=>a.localeCompare(b)).map(([k,v])=>`${k}=${v}`).join('&');
  const signStr = timestamp + apiKey + '5000' + (endpoint.includes('?') ? endpoint.split('?')[1] : '') + (query ? '?'+query : '');
  const sign = createHmac('sha256', apiSecret).update(signStr).digest('hex');
  
  const base = 'https://api.bybit.com';
  const url = base + endpoint + (query ? '?'+query : '');
  
  try {
    const resp = await axios.get(url, {
      headers: { 'X-BAPI-API-KEY': apiKey, 'X-BAPI-TIMESTAMP': timestamp, 'X-BAPI-SIGN': sign, 'X-BAPI-RECV-WINDOW': '5000' }
    });
    return resp.data;
  } catch (e) { throw new Error(e.response?.data?.retMsg || e.message); }
}

async function bybitPost(apiKey, apiSecret, endpoint, body) {
  const timestamp = Date.now().toString();
  const jsonBody = JSON.stringify(body);
  const signStr = timestamp + apiKey + '5000' + jsonBody;
  const sign = createHmac('sha256', apiSecret).update(signStr).digest('hex');
  
  try {
    const resp = await axios.post('https://api.bybit.com' + endpoint, body, {
      headers: { 'X-BAPI-API-KEY': apiKey, 'X-BAPI-TIMESTAMP': timestamp, 'X-BAPI-SIGN': sign, 'X-BAPI-RECV-WINDOW': '5000', 'Content-Type': 'application/json' }
    });
    return resp.data;
  } catch (e) { throw new Error(e.response?.data?.retMsg || e.message); }
}

async function getBalance(apiKey, apiSecret) {
  const data = await bybitCall(apiKey, apiSecret, '/v5/account/wallet-balance', { accountType: 'UNIFIED', coin: 'USDT' });
  const coin = data.result?.list?.[0]?.coin || [];
  for (const c of coin) if (c.coin === 'USDT') return parseFloat(c.walletBalance);
  return 0;
}

async function getPositions(apiKey, apiSecret) {
  const data = await bybitCall(apiKey, apiSecret, '/v5/position/list', { category: 'linear', settleCoin: 'USDT' });
  const positions = [];
  for (const p of data.result?.list || []) {
    if (parseFloat(p.size) > 0) positions.push({ symbol: p.symbol, side: p.side, entry: parseFloat(p.avgPrice), mark: parseFloat(p.markPrice), size: parseFloat(p.size), pnl: parseFloat(p.unrealisedPnl) });
  }
  return positions;
}

async function getKlines(apiKey, apiSecret, symbol, interval = 3, limit = 40) {
  const data = await bybitCall(apiKey, apiSecret, '/v5/market/kline', { category: 'linear', symbol, interval, limit });
  return data.result?.list || [];
}

async function placeOrder(apiKey, apiSecret, symbol, side, qty, tp, sl) {
  const body = { category: 'linear', symbol, side, orderType: 'Market', qty: String(qty), positionIdx: 0, timeInForce: 'IOC' };
  if (tp) body.takeProfit = String(tp);
  if (sl) body.stopLoss = String(sl);
  return await bybitPost(apiKey, apiSecret, '/v5/order/create', body);
}

async function setLeverage(apiKey, apiSecret, symbol, leverage) {
  return await bybitPost(apiKey, apiSecret, '/v5/position/set-leverage', { category: 'linear', symbol, buyLeverage: String(leverage), sellLeverage: String(leverage) });
}

// ─── ROUTE AUTH ────────────────────────────
app.post('/api/register', (req, res) => {
  const { email, password, username } = req.body;
  if (!email || !password || password.length < 6) return res.status(400).json({ error: 'Email e password (6+) richieste' });
  try {
    if (db.prepare('SELECT id FROM users WHERE email = ?').get(email)) return res.status(400).json({ error: 'Email già in uso' });
    const id = randomBytes(12).toString('hex');
    db.prepare('INSERT INTO users (id, email, password, username) VALUES (?,?,?,?)').run(id, email, bcrypt.hashSync(password,10), username || email.split('@')[0]);
    const token = jwt.sign({ id, email }, JWT_SECRET, { expiresIn: '365d' });
    res.json({ token, user: { id, email, username: username || email.split('@')[0] } });
  } catch(e) { res.status(500).json({ error: 'Errore registrazione' }); }
});

app.post('/api/login', (req, res) => {
  const { email, password } = req.body;
  const u = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!u || !bcrypt.compareSync(password, u.password)) return res.status(401).json({ error: 'Credenziali errate' });
  const token = jwt.sign({ id: u.id, email: u.email }, JWT_SECRET, { expiresIn: '365d' });
  res.json({ token, user: { id: u.id, email: u.email, username: u.username } });
});

app.post('/api/keys', auth, (req, res) => {
  const { api_key, api_secret } = req.body;
  if (!api_key || !api_secret) return res.status(400).json({ error: 'Tutte le chiavi sono richieste' });
  db.prepare('UPDATE users SET api_key=?, api_secret=? WHERE id=?').run(api_key, Buffer.from(api_secret).toString('base64'), req.user.id);
  res.json({ success: true });
});

app.get('/api/keys', auth, (req, res) => {
  const u = db.prepare('SELECT api_key FROM users WHERE id=?').get(req.user.id);
  res.json({ connected: !!u?.api_key });
});

app.get('/api/dashboard', auth, (req, res) => {
  const u = db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id);
  const open = db.prepare('SELECT * FROM trades WHERE user_id=? AND status=? ORDER BY opened_at DESC').all(req.user.id, 'open');
  const closed = db.prepare('SELECT * FROM trades WHERE user_id=? AND status=? ORDER BY closed_at DESC LIMIT 30').all(req.user.id, 'closed');
  let bal = u.balance;
  res.json({
    balance: bal + u.total_pnl, totalPnl: u.total_pnl, totalFees: u.total_fees,
    feePct: u.fee_pct, apiConnected: !!u.api_key, username: u.username,
    openTrades: open.map(t => ({ id: t.id, symbol: t.symbol, side: t.side, entry: t.entry, qty: t.qty, opened_at: t.opened_at })),
    closedTrades: closed.map(t => ({ symbol: t.symbol, side: t.side, entry: t.entry, exit_price: t.exit_price, pnl: t.pnl, fee: t.fee, closed_at: t.closed_at }))
  });
});

app.get('/api/admin/stats', auth, (req, res) => {
  res.json({
    users: db.prepare('SELECT COUNT(*) as c FROM users').get().c,
    active: db.prepare('SELECT COUNT(*) as c FROM users WHERE api_key IS NOT NULL').get().c,
    fees: db.prepare('SELECT COALESCE(SUM(total_fees),0) as t FROM users').get().t,
    pnl: db.prepare('SELECT COALESCE(SUM(total_pnl),0) as t FROM users').get().t
  });
});

// ─── BOT TRADING ──────────────────────────
const SYMBOLS = ["BTCUSDT","ETHUSDT","BNBUSDT","SOLUSDT","XRPUSDT","ADAUSDT"];

function calcSignal(klines) {
  if (!klines || klines.length < 25) return null;
  const c = klines.map(k => parseFloat(k[4]));
  const ema9 = c.slice(-9).reduce((a,b)=>a+b,0)/9;
  const ema9p = c.slice(-10,-1).reduce((a,b)=>a+b,0)/9;
  const ema21 = c.slice(-21).reduce((a,b)=>a+b,0)/21;
  const g = c.slice(-14).reduce((a,v,i,arr)=>i>0&&v>arr[i-1]?a+(v-arr[i-1]):a,0)/14;
  const l = c.slice(-14).reduce((a,v,i,arr)=>i>0&&v<arr[i-1]?a+(arr[i-1]-v):a,0)/14;
  const r = l===0?50:100-(100/(1+g/l));
  const p = c[c.length-1];
  if (ema9 > ema21 && r > 40) return { side: 'Buy', price: p, rsi: r };
  if (ema9 < ema21 && r < 60) return { side: 'Sell', price: p, rsi: r };
  return null;
}

async function runBot(user) {
  const { api_key, api_secret, id, fee_pct } = user;
  if (!api_key || !api_secret) return;
  const secret = Buffer.from(api_secret, 'base64').toString('utf-8');

  try {
    // Leva
    for (const sym of SYMBOLS) {
      try { await setLeverage(api_key, secret, sym, 3); } catch {}
    }

    // Posizioni
    const positions = await getPositions(api_key, secret);
    const activeSyms = positions.map(p => p.symbol);

    // Chiudi
    for (const pos of positions) {
      try {
        const pnlPct = pos.side === 'Buy' ? (pos.mark-pos.entry)/pos.entry*100 : (pos.entry-pos.mark)/pos.entry*100;
        if (pnlPct >= 1.5 || pnlPct <= -1.0) {
          const closeSide = pos.side === 'Buy' ? 'Sell' : 'Buy';
          await placeOrder(api_key, secret, pos.symbol, closeSide, pos.size);
          db.prepare('UPDATE trades SET status=?, exit_price=?, pnl=?, closed_at=CURRENT_TIMESTAMP WHERE user_id=? AND symbol=? AND status=?').run('closed', pos.mark, pos.pnl, id, pos.symbol, 'open');
          const fee = pos.pnl > 0 ? pos.pnl * (fee_pct/100) : 0;
          db.prepare('UPDATE users SET total_pnl=total_pnl+?, total_fees=total_fees+? WHERE id=?').run(pos.pnl, fee, id);
          console.log(`✅ ${pos.symbol} CHIUSO PnL:$${pos.pnl.toFixed(2)}`);
        }
      } catch {}
    }

    // Nuove entrate
    for (const sym of SYMBOLS) {
      if (activeSyms.includes(sym)) continue;
      try {
        const klines = await getKlines(api_key, secret, sym);
        const sig = calcSignal(klines);
        if (!sig) continue;

        const bal = await getBalance(api_key, secret);
        if (bal < 5) continue;

        const qty = Math.round(bal * 0.8 * 3 / sig.price / 0.001) * 0.001;
        if (qty <= 0) continue;

        const tp = sig.side === 'Buy' ? (sig.price * 1.015).toFixed(1) : (sig.price * 0.985).toFixed(1);
        const sl = sig.side === 'Buy' ? (sig.price * 0.99).toFixed(1) : (sig.price * 1.01).toFixed(1);

        await placeOrder(api_key, secret, sym, sig.side, qty, tp, sl);
        db.prepare('INSERT INTO trades (user_id, symbol, side, entry, qty, status) VALUES (?,?,?,?,?,?)').run(id, sym, sig.side, sig.price, qty, 'open');
        console.log(`✅ ${sym} ${sig.side} @$${sig.price.toFixed(2)}`);
      } catch (e) {
        const msg = e.message || '';
        if (!msg.includes('ab not enough') && !msg.includes('position mode')) console.log(`❌ ${sym}: ${msg.slice(0,80)}`);
      }
    }

    // Aggiorna saldo
    try {
      const b = await getBalance(api_key, secret);
      db.prepare('UPDATE users SET balance=?, last_ping=CURRENT_TIMESTAMP WHERE id=?').run(b, id);
    } catch {}
  } catch (e) {
    console.log(`Bot error: ${e.message.slice(0,80)}`);
  }
}

async function botLoop() {
  while (true) {
    try {
      const users = db.prepare('SELECT * FROM users WHERE api_key IS NOT NULL').all();
      for (const u of users) await runBot(u);
    } catch (e) { console.log('Loop:', e.message?.slice(0,80)); }
    await new Promise(r => setTimeout(r, 60));
  }
}


// ─── SETTINGS ────────────────────────────────────
app.post('/api/settings', auth, (req, res) => {
  const { username } = req.body;
  db.prepare('UPDATE users SET username = ? WHERE id = ?').run(username, req.user.id);
  res.json({ success: true });
});

// ─── AVVIO ──────────────────────────────────
app.use(express.static('public'));
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log('═══════════════════════════════════════');
  console.log('  🤖 ANOREV TRADING PLATFORM v1.0');
  console.log(`  🌐 http://localhost:${PORT}`);
  console.log('  📊 Bot multi-utente | Fee 15%');
  console.log('═══════════════════════════════════════');
  botLoop();
});
