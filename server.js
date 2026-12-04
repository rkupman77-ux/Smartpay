import 'dotenv/config';
import express from 'express';
import crypto from 'node:crypto';
import { createClient } from '@supabase/supabase-js';

const app = express();
app.use(express.json({ limit: '1mb' }));
app.use(express.static('public'));

const {
  SUPABASE_URL,
  SUPABASE_SERVICE_ROLE_KEY,
  ADMIN_PHONE,
  ADMIN_PASSWORD,
  SESSION_SECRET
} = process.env;

if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY || !SESSION_SECRET) {
  console.error('Missing required environment variables');
  process.exit(1);
}

if (SESSION_SECRET.length < 32) {
  console.error('SESSION_SECRET must be at least 32 characters');
  process.exit(1);
}

const db = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
  auth: {
    autoRefreshToken: false,
    persistSession: false
  }
});

const PORT = process.env.PORT || 3000;

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, hash] = String(stored || '').split(':');
  if (!salt || !hash) return false;

  const actual = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(hash, 'hex');

  return actual.length === expected.length &&
    crypto.timingSafeEqual(actual, expected);
}

function sign(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');

  const signature = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(body)
    .digest('base64url');

  return `${body}.${signature}`;
}

function readToken(token) {
  try {
    const [body, signature] = String(token || '').split('.');

    const expected = crypto
      .createHmac('sha256', SESSION_SECRET)
      .update(body)
      .digest();

    const received = Buffer.from(signature, 'base64url');

    if (
      expected.length !== received.length ||
      !crypto.timingSafeEqual(expected, received)
    ) return null;

    const data = JSON.parse(
      Buffer.from(body, 'base64url').toString()
    );

    if (data.exp < Date.now()) return null;

    return data;
  } catch {
    return null;
  }
}

const auth = async (req, res, next) => {
  const token = (req.headers.authorization || '')
    .replace(/^Bearer\s+/i, '');

  const data = readToken(token);

  if (!data?.id) {
    return res.status(401).json({ error: 'Please login again' });
  }

  const { data: user, error } = await db
    .from('game_users')
    .select('id,phone,uid,role,points,created_at')
    .eq('id', data.id)
    .maybeSingle();

  if (error || !user) {
    return res.status(401).json({ error: 'Account not found' });
  }

  req.user = user;
  next();
};

const adminOnly = (req, res, next) => {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Admin access only' });
  }
  next();
};

function safeUser(user) {
  return {
    id: user.id,
    phone: user.phone,
    uid: user.uid,
    role: user.role,
    points: Number(user.points || 0)
  };
}

function periodAt(ms) {
  const parts = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Kolkata',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23'
  }).formatToParts(new Date(ms));

  const p = Object.fromEntries(parts.map(x => [x.type, x.value]));

  return `WG${p.year}${p.month}${p.day}${p.hour}${p.minute}`;
}

function minuteStart(ms) {
  return Math.floor(ms / 60000) * 60000;
}

async function ensureWingoPeriods() {
  const now = Date.now();
  const rows = [];

  for (let i = 0; i < 12; i++) {
    const start = minuteStart(now) + i * 60000;

    rows.push({
      period: periodAt(start),
      starts_at: new Date(start).toISOString(),
      ends_at: new Date(start + 60000).toISOString()
    });
  }

  const { error } = await db
    .from('wingo_rounds')
    .upsert(rows, {
      onConflict: 'period',
      ignoreDuplicates: true
    });

  if (error) console.error(error.message);
}

async function settleWingo() {
  await ensureWingoPeriods();

  const { data: due } = await db
    .from('wingo_rounds')
    .select('period,result_mode,result_number')
    .eq('completed', false)
    .lte('ends_at', new Date().toISOString());

  for (const round of due || []) {
    const number =
      round.result_mode === 'admin' &&
      round.result_number !== null
        ? round.result_number
        : crypto.randomInt(0, 10);

    const { error: payoutError } = await db.rpc('settle_wingo_bets', {
      p_period: round.period,
      p_result_number: number
    });
    if (payoutError) {
      console.error('Wingo bet settlement failed:', payoutError.message);
      continue;
    }

    const { error: settleError } = await db
      .from('wingo_rounds')
      .update({
        result_number: number,
        completed: true
      })
      .eq('period', round.period)
      .eq('completed', false);

    if (settleError) console.error('Wingo result update failed:', settleError.message);
  }
}

/* REGISTER */

app.post('/api/auth/register', async (req, res) => {
  try {
    const phone = String(req.body.phone || '').trim();
    const password = String(req.body.password || '');

    if (!/^[0-9]{10,15}$/.test(phone) || password.length < 6) {
      return res.status(400).json({
        error: 'Valid phone and minimum 6 character password required'
      });
    }

    const { data: existing } = await db
      .from('game_users')
      .select('id')
      .eq('phone', phone)
      .maybeSingle();

    if (existing) {
      return res.status(409).json({
        error: 'Phone number already registered'
      });
    }

    const role =
      ADMIN_PHONE &&
      ADMIN_PASSWORD &&
      phone === ADMIN_PHONE &&
      password === ADMIN_PASSWORD
        ? 'admin'
        : 'user';

    const uid =
      `RG${crypto.randomInt(100000, 999999)}${Date.now().toString().slice(-3)}`;

    const { data, error } = await db
      .from('game_users')
      .insert({
        phone,
        uid,
        password_hash: hashPassword(password),
        role,
        points: 0
      })
      .select('id,phone,uid,role,points')
      .single();

    if (error) {
      return res.status(400).json({ error: error.message });
    }

    res.json({
      token: sign({
        id: data.id,
        exp: Date.now() + 7 * 86400000
      }),
      user: safeUser(data)
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

/* LOGIN */

app.post('/api/auth/login', async (req, res) => {
  const phone = String(req.body.phone || '').trim();
  const password = String(req.body.password || '');

  const { data: user } = await db
    .from('game_users')
    .select('*')
    .eq('phone', phone)
    .maybeSingle();

  if (!user || !verifyPassword(password, user.password_hash)) {
    return res.status(401).json({
      error: 'Phone or password is incorrect'
    });
  }

  res.json({
    token: sign({
      id: user.id,
      exp: Date.now() + 7 * 86400000
    }),
    user: safeUser(user)
  });
});

/* USER */

app.get('/api/me', auth, (req, res) => {
  res.json({ user: safeUser(req.user) });
});

app.get('/api/transactions', auth, async (req, res) => {
  const { data, error } = await db
    .from('point_transactions')
    .select('id,delta,type,description,created_at')
    .eq('user_id', req.user.id)
    .order('created_at', { ascending: false })
    .limit(30);

  if (error) return res.status(400).json({ error: error.message });

  res.json({ transactions: data || [] });
});

/* POINT REQUEST */

app.post('/api/points/request', auth, async (req, res) => {
  const points = Math.floor(Number(req.body.points));

  if (!Number.isFinite(points) || points < 1 || points > 1000000) {
    return res.status(400).json({ error: 'Invalid points amount' });
  }

  const { data, error } = await db
    .from('point_requests')
    .insert({
      user_id: req.user.id,
      points,
      note: 'Free practice points request; no payment claimed'
    })
    .select('id,points,status,created_at')
    .single();

  if (error) return res.status(400).json({ error: error.message });

  res.json({
    request: data,
    message: 'Request sent. Points are added after admin approval.'
  });
});

/* ADMIN REQUESTS */

app.get('/api/admin/point-requests', auth, adminOnly, async (req, res) => {
  const { data, error } = await db
    .from('point_requests')
    .select('id,points,status,note,created_at,user:game_users(phone,uid)')
    .eq('status', 'pending')
    .order('created_at', { ascending: true });

  if (error) return res.status(400).json({ error: error.message });

  res.json({ requests: data || [] });
});

app.post('/api/admin/point-requests/:id/review', auth, adminOnly, async (req, res) => {
  const { data, error } = await db.rpc('admin_review_point_request', {
    p_request_id: req.params.id,
    p_admin_id: req.user.id,
    p_decision: req.body.decision
  });

  if (error) return res.status(400).json({ error: error.message });

  res.json({ result: data });
});

app.post('/api/admin/points/grant', auth, adminOnly, async (req, res) => {
  const { data, error } = await db.rpc('admin_grant_points', {
    p_user_uid: String(req.body.uid || '').trim(),
    p_points: Math.floor(Number(req.body.points)),
    p_admin_id: req.user.id,
    p_note: String(req.body.note || 'Admin granted free practice points')
  });

  if (error) return res.status(400).json({ error: error.message });

  res.json({ result: data });
});

/* WINGO */

app.get('/api/wingo', auth, async (req, res) => {
  await ensureWingoPeriods();
  await settleWingo();

  const { data, error } = await db
    .from('wingo_rounds')
    .select('*')
    .order('starts_at', { ascending: false })
    .limit(30);

  if (error) return res.status(400).json({ error: error.message });

  const now = Date.now();

  const rounds = (data || []).map(round => ({
    period: round.period,
    startsAt: round.starts_at,
    endsAt: round.ends_at,
    completed: round.completed,
    adminSet: round.result_mode === 'admin',
    result: (round.completed || round.result_mode === 'admin') ? round.result_number : null,
    remainingMs: Math.max(
      0,
      new Date(round.ends_at).getTime() - now
    )
  }));

  const current = rounds.find(round =>
    new Date(round.startsAt).getTime() <= now &&
    new Date(round.endsAt).getTime() > now
  ) || rounds[0];

  const { data: myBets, error: betsError } = await db
    .from('wingo_bets')
    .select('id,period,bet_type,selection,amount,status,payout')
    .eq('user_id', req.user.id)
    .eq('period', current.period)
    .order('created_at', { ascending: true });

  if (betsError) return res.status(400).json({ error: betsError.message });

  res.json({ current, rounds, myBets: myBets || [] });
});

/* PLACE WINGO POINTS BET */
app.post('/api/wingo/bets', auth, async (req, res) => {
  const period = String(req.body.period || '');
  const betType = String(req.body.betType || '');
  const selection = req.body.selection;
  const amount = Math.floor(Number(req.body.amount));

  if (!/^WG\d{12}$/.test(period) ||
      !['color', 'number'].includes(betType) ||
      !Number.isSafeInteger(amount) || amount < 1 || amount > 1000000) {
    return res.status(400).json({ error: 'Invalid bet details' });
  }

  if (betType === 'color' && !['red', 'green', 'violet'].includes(String(selection))) {
    return res.status(400).json({ error: 'Choose Red, Green or Violet' });
  }
  if (betType === 'number' &&
      (!Number.isInteger(Number(selection)) || Number(selection) < 0 || Number(selection) > 9)) {
    return res.status(400).json({ error: 'Choose a number from 0 to 9' });
  }

  const { data, error } = await db.rpc('place_wingo_bet', {
    p_user_id: req.user.id,
    p_period: period,
    p_bet_type: betType,
    p_selection: String(selection),
    p_amount: amount
  });

  if (error) return res.status(400).json({ error: error.message });
  res.json({ ok: true, bet: data });
});

/* ADMIN WINGO RESULT LOCK */

app.post('/api/admin/wingo/lock', auth, adminOnly, async (req, res) => {
  const period = String(req.body.period || '');
  const number = Number(req.body.number);

  if (
    !/^WG\d{12}$/.test(period) ||
    !Number.isInteger(number) ||
    number < 0 ||
    number > 9
  ) {
    return res.status(400).json({
      error: 'Select a valid period and number 0 to 9'
    });
  }

  await ensureWingoPeriods();

  const { data: round } = await db
    .from('wingo_rounds')
    .select('*')
    .eq('period', period)
    .maybeSingle();

  if (!round) {
    return res.status(404).json({ error: 'Period not found' });
  }

  if (
    round.completed ||
    new Date(round.ends_at).getTime() <= Date.now()
  ) {
    return res.status(400).json({
      error: 'This period has already ended'
    });
  }

  const { error } = await db
    .from('wingo_rounds')
    .update({
      result_number: number,
      result_mode: 'admin'
    })
    .eq('period', period)
    .eq('completed', false);

  if (error) return res.status(400).json({ error: error.message });

  res.json({
    ok: true,
    message: 'Wingo result locked'
  });
});

/* HEALTH */

app.get('/api/health', (req, res) => {
  res.json({ ok: true, app: 'RAJA GAME' });
});

app.get('/{*splat}', (req, res) => {
  res.sendFile(process.cwd() + '/public/index.html');
});

app.listen(PORT, () => {
  console.log(`RAJA GAME running on ${PORT}`);
});
  
