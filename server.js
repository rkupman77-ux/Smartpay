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

// Admin can pause new Wingo bets. Round outcomes remain automatically generated.
let wingoBettingLocked = false;

function normalizePhone(value) {
  let phone = String(value || '').replace(/[\s()-]/g, '');
  if (phone.startsWith('+91')) phone = phone.slice(3);
  else if (phone.startsWith('91') && phone.length === 12) phone = phone.slice(2);
  return phone;
}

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
    .select('id,phone,uid,role,points,created_at,referral_code')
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
    points: Number(user.points || 0),
    referralCode: user.referral_code || null
  };
}

function periodAt(ms, mode = '1m') {
  const parts = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Kolkata', year: 'numeric', month: '2-digit',
    day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
    hourCycle: 'h23'
  }).formatToParts(new Date(ms));
  const p = Object.fromEntries(parts.map(x => [x.type, x.value]));
  const stamp = `${p.year}${p.month}${p.day}${p.hour}${p.minute}${p.second}`;
  return mode === '1m' ? `WG${stamp.slice(0,12)}` : `WG${mode}_${stamp}`;
}

async function ensureWingoPeriods() {
  const now = Date.now();
  const rows = [];
  const modes = [
    { id: '30s', ms: 30000, count: 60 },
    { id: '1m', ms: 60000, count: 30 },
    { id: '3m', ms: 180000, count: 20 },
    { id: '5m', ms: 300000, count: 12 }
  ];
  for (const mode of modes) {
    const first = Math.floor(now / mode.ms) * mode.ms;
    for (let i = 0; i < mode.count; i++) {
      const start = first + i * mode.ms;
      rows.push({
        period: periodAt(start, mode.id),
        starts_at: new Date(start).toISOString(),
        ends_at: new Date(start + mode.ms).toISOString()
      });
    }
  }
  const { error } = await db.from('wingo_rounds').upsert(rows, {
    onConflict: 'period', ignoreDuplicates: true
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
    const number = round.result_mode === 'scheduled' && Number.isInteger(round.result_number)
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
    const phone = normalizePhone(req.body.phone);
    const password = String(req.body.password || '');
    const confirmPassword = String(req.body.confirmPassword || '');
    const invitationCode = String(req.body.invitationCode || '').trim().toUpperCase();

    if (password !== confirmPassword) {
      return res.status(400).json({ error: 'Password and Confirm Password do not match' });
    }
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

    let inviter = null;
    if (invitationCode) {
      const { data: foundInviter, error: inviterError } = await db
        .from('game_users')
        .select('id')
        .eq('referral_code', invitationCode)
        .maybeSingle();
      if (inviterError) return res.status(400).json({ error: inviterError.message });
      if (!foundInviter) return res.status(400).json({ error: 'Invitation Code is invalid' });
      inviter = foundInviter;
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
        points: 0,
        referral_code: 'RG' + crypto.randomBytes(5).toString('hex').toUpperCase(),
        referred_by: inviter?.id || null
      })
      .select('id,phone,uid,role,points,referral_code')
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
  const phone = normalizePhone(req.body.phone);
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

app.get('/api/referrals/me', auth, async (req, res) => {
  const { data: invitedUsers, error } = await db
    .from('game_users')
    .select('uid,created_at')
    .eq('referred_by', req.user.id)
    .order('created_at', { ascending: false });
  if (error) return res.status(400).json({ error: error.message });
  res.json({
    referralCode: req.user.referral_code,
    invitedCount: (invitedUsers || []).length,
    invitedUsers: invitedUsers || []
  });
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
  const utr = String(req.body.utr || '').trim().slice(0, 40);

  if (!Number.isSafeInteger(points) || points < 1 || points > 1000000) {
    return res.status(400).json({ error: 'Invalid points amount' });
  }
  const note = utr
    ? 'UTR submitted for manual review: ' + utr
    : 'Points request submitted without UTR';

  const { data, error } = await db
    .from('point_requests')
    .insert({ user_id: req.user.id, points, note })
    .select('id,points,status,created_at,note')
    .single();

  if (error) return res.status(400).json({ error: error.message });

  res.json({
    request: data,
    message: 'Request sent. Points are added only after manual approval.'
  });
});


/* POINTS WITHDRAWAL — points are deducted; no cash or UPI payment is sent */
app.post('/api/withdrawals', auth, async (req, res) => {
  const points = Math.floor(Number(req.body.points));
  const upiId = String(req.body.upiId || '').trim();

  if (!Number.isSafeInteger(points) || points < 1 || points > 1000000) {
    return res.status(400).json({ error: 'Enter a valid points amount' });
  }
  if (upiId.length < 3 || upiId.length > 120 || !/^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+$/.test(upiId)) {
    return res.status(400).json({ error: 'Enter a valid UPI ID' });
  }

  const { data, error } = await db.rpc('submit_game_point_withdrawal', {
    p_user_id: req.user.id,
    p_points: points,
    p_upi_id: upiId
  });
  if (error) return res.status(400).json({ error: error.message });

  res.json({
    withdrawal: data,
    message: points.toLocaleString('en-IN') + ' points deducted successfully. No money was sent.'
  });
});

app.get('/api/admin/withdrawals', auth, adminOnly, async (req, res) => {
  const { data, error } = await db
    .from('game_point_withdrawals')
    .select('id,points,upi_id,status,created_at,user:game_users(phone,uid)')
    .order('created_at', { ascending: false })
    .limit(100);
  if (error) return res.status(400).json({ error: error.message });
  res.json({ withdrawals: data || [] });
});

app.get('/api/withdrawals', auth, async (req, res) => {
  const { data, error } = await db
    .from('game_point_withdrawals')
    .select('id,points,upi_id,status,created_at')
    .eq('user_id', req.user.id)
    .order('created_at', { ascending: false })
    .limit(30);
  if (error) return res.status(400).json({ error: error.message });
  res.json({ withdrawals: data || [] });
});

/* ADMIN USER LOOKUP */

app.get('/api/admin/users/by-uid-suffix', auth, adminOnly, async (req, res) => {
  const suffix = String(req.query.last4 || '').trim().toUpperCase();
  if (!/^[A-Z0-9]{4}$/.test(suffix)) {
    return res.status(400).json({ error: 'Enter exactly 4 UID characters' });
  }

  const { data, error } = await db
    .from('game_users')
    .select('uid,phone,points,role')
    .ilike('uid', '%' + suffix)
    .order('created_at', { ascending: false })
    .limit(20);

  if (error) return res.status(400).json({ error: error.message });
  res.json({ users: data || [] });
});

/* ADMIN REQUESTS */

app.get('/api/admin/point-requests', auth, adminOnly, async (req, res) => {
  const { data, error } = await db
    .from('point_requests')
    .select('id,points,status,note,created_at,user:game_users!point_requests_user_id_fkey(phone,uid)')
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

  const mode = ['30s', '1m', '3m', '5m'].includes(String(req.query.mode || '1m'))
    ? String(req.query.mode || '1m') : '1m';
  // Query only the selected duration. A combined WG% query can fill its
  // limit with other modes/future rounds and hide this mode's current/history.
  const periodQuery = db.from('wingo_rounds').select('*');
  const filteredQuery = mode === '1m'
    ? periodQuery.like('period', 'WG____________')
    : periodQuery.like('period', 'WG' + mode + '_%');
  const { data, error } = await filteredQuery
    .order('starts_at', { ascending: false }).limit(200);

  if (error) return res.status(400).json({ error: error.message });

  const now = Date.now();
  const modePattern = mode === '1m'
    ? /^WG\\d{12}$/
    : new RegExp('^WG' + mode + '_\\d{14}$');
  const modeRows = (data || []).filter(round => modePattern.test(String(round.period)));

  const rounds = modeRows.map(round => ({
    period: round.period,
    startsAt: round.starts_at,
    endsAt: round.ends_at,
    completed: round.completed,
    result: round.completed ? round.result_number : null,
    remainingMs: Math.max(
      0,
      new Date(round.ends_at).getTime() - now
    )
  }));

  const current = rounds.find(round =>
    new Date(round.startsAt).getTime() <= now &&
    new Date(round.endsAt).getTime() > now
  ) || null;

  if (!current) {
    return res.json({ current: null, rounds, myBets: [], bettingLocked: wingoBettingLocked });
  }

  const { data: myBets, error: betsError } = await db
    .from('wingo_bets')
    .select('id,period,bet_type,selection,amount,status,payout')
    .eq('user_id', req.user.id)
    .eq('period', current.period)
    .order('created_at', { ascending: true });

  if (betsError) return res.status(400).json({ error: betsError.message });

  res.json({ current, rounds, myBets: myBets || [], bettingLocked: wingoBettingLocked });
});

app.get('/api/wingo/history', auth, async (req, res) => {
  const { data, error } = await db
    .from('wingo_bets')
    .select('id,period,bet_type,selection,amount,status,payout,created_at,settled_at')
    .eq('user_id', req.user.id)
    .order('created_at', { ascending: false })
    .limit(100);
  if (error) return res.status(400).json({ error: error.message });
  res.json({ bets: data || [] });
});

app.post('/api/admin/wingo/lock', auth, adminOnly, (req, res) => {
  wingoBettingLocked = !wingoBettingLocked;
  res.json({ ok: true, bettingLocked: wingoBettingLocked });
});

// Admin-only preview for a small subset of future non-cash points rounds.
app.get('/api/admin/wingo/preview', auth, adminOnly, async (req, res) => {
  const { data, error } = await db
    .from('wingo_rounds')
    .select('period,starts_at,ends_at,result_number')
    .eq('completed', false)
    .eq('result_mode', 'scheduled')
    .not('period', 'like', 'WG%_%')
    .gt('starts_at', new Date().toISOString())
    .order('starts_at', { ascending: true })
    .limit(10);

  if (error) return res.status(400).json({ error: error.message });
  res.json({ rounds: (data || []).map(round => ({
    period: round.period,
    startsAt: round.starts_at,
    endsAt: round.ends_at,
    result: round.result_number
  })) });
});

app.post('/api/admin/wingo/schedule-preview', auth, adminOnly, async (req, res) => {
  await ensureWingoPeriods();
  const nowIso = new Date().toISOString();
  const { data: upcoming, error } = await db
    .from('wingo_rounds')
    .select('period,starts_at,ends_at,result_mode,result_number,completed')
    .eq('completed', false)
    .not('period', 'like', 'WG%_%')
    .gt('starts_at', nowIso)
    .gt('ends_at', nowIso)
    .order('starts_at', { ascending: true })
    .limit(10);

  if (error) return res.status(400).json({ error: error.message });
  if (!upcoming || upcoming.length < 10) {
    return res.status(409).json({ error: 'Next 10 Wingo rounds are not ready yet. Try again shortly.' });
  }

  const existing = upcoming.filter(round =>
    round.result_mode === 'scheduled' && Number.isInteger(round.result_number)
  );
  if (existing.length) {
    return res.json({
      rounds: existing.map(round => ({
        period: round.period, startsAt: round.starts_at,
        endsAt: round.ends_at, result: round.result_number
      })),
      message: 'Existing upcoming preview loaded.'
    });
  }

  const count = crypto.randomInt(2, 4);
  const shuffled = [...upcoming];
  for (let index = shuffled.length - 1; index > 0; index--) {
    const swap = crypto.randomInt(0, index + 1);
    [shuffled[index], shuffled[swap]] = [shuffled[swap], shuffled[index]];
  }

  const scheduled = [];
  for (const round of shuffled.slice(0, count)) {
    const result = crypto.randomInt(0, 10);
    const { data: updated, error: updateError } = await db
      .from('wingo_rounds')
      .update({ result_mode: 'scheduled', result_number: result })
      .eq('period', round.period)
      .eq('completed', false)
      .eq('result_mode', 'automatic')
      .is('result_number', null)
      .select('period,starts_at,ends_at,result_number')
      .maybeSingle();

    if (updateError) return res.status(400).json({ error: updateError.message });
    if (updated) scheduled.push({
      period: updated.period, startsAt: updated.starts_at,
      endsAt: updated.ends_at, result: updated.result_number
    });
  }

  res.json({
    rounds: scheduled.sort((a, b) => new Date(a.startsAt) - new Date(b.startsAt)),
    message: 'A random 2–3 of the next 10 demo-point rounds has been scheduled.'
  });
});

/* PLACE WINGO POINTS BET */
app.post('/api/wingo/bets', auth, async (req, res) => {
  if (wingoBettingLocked) {
    return res.status(423).json({ error: 'Wingo bets are currently locked by admin' });
  }
  const period = String(req.body.period || '');
  const betType = String(req.body.betType || '');
  const selection = req.body.selection;
  const amount = Math.floor(Number(req.body.amount));

  if (!/^WG(?:\d{12}|(?:30s|3m|5m)_\d{14})$/.test(period) ||
      !['color', 'number', 'size'].includes(betType) ||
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
  if (betType === 'size' && !['big', 'small'].includes(String(selection))) {
    return res.status(400).json({ error: 'Choose Big or Small' });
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


/* AVIATOR — shared server-authoritative points game */
function aviatorMultiplierAt(round, nowMs = Date.now()) {
  const elapsed = Math.max(0, (nowMs - new Date(round.starts_at).getTime()) / 1000);
  return Math.min(
    Number(round.crash_multiplier),
    Math.max(1, 1 + 0.42 * elapsed + 0.055 * elapsed * elapsed)
  );
}

async function getOrCreateAviatorRound() {
  const { data: latest, error } = await db
    .from('aviator_rounds')
    .select('*')
    .order('created_at', { ascending: false })
    .limit(1)
    .maybeSingle();
  if (error) throw error;

  if (latest && latest.status !== 'crashed') return latest;
  if (latest?.status === 'crashed' &&
      Date.now() - new Date(latest.crashed_at || latest.created_at).getTime() < 5000) {
    return latest;
  }

  const startsAt = Date.now() + 8000;
  const crashMultiplier = crypto.randomInt(110, 601) / 100;
  const seconds = (-0.42 + Math.sqrt(0.42 * 0.42 + 4 * 0.055 * (crashMultiplier - 1))) / (2 * 0.055);
  const crashAt = startsAt + Math.max(100, seconds * 1000);
  const { data: created, error: insertError } = await db
    .from('aviator_rounds')
    .insert({
      status: 'betting',
      starts_at: new Date(startsAt).toISOString(),
      crash_at: new Date(crashAt).toISOString(),
      crash_multiplier: crashMultiplier
    })
    .select('*')
    .single();

  if (insertError) {
    // A concurrent request may have created the next shared round.
    const { data: active } = await db.from('aviator_rounds')
      .select('*').in('status', ['betting', 'flying'])
      .order('created_at', { ascending: false }).limit(1).maybeSingle();
    if (active) return active;
    throw insertError;
  }
  return created;
}

async function advanceAviatorRound(round) {
  const now = Date.now();
  if (round.status === 'betting' && now >= new Date(round.starts_at).getTime()) {
    const { error } = await db.from('aviator_rounds')
      .update({ status: 'flying' }).eq('id', round.id).eq('status', 'betting');
    if (error) throw error;
  }
  if (round.status !== 'crashed' && now >= new Date(round.crash_at).getTime()) {
    const { error } = await db.rpc('aviator_crash_round', { p_round_id: round.id });
    if (error) throw error;
  }
  const { data, error } = await db.from('aviator_rounds')
    .select('*').eq('id', round.id).single();
  if (error) throw error;
  return data;
}

app.get('/api/aviator', auth, async (req, res) => {
  try {
    let round = await getOrCreateAviatorRound();
    round = await advanceAviatorRound(round);
    const now = Date.now();
    const multiplier = round.status === 'crashed'
      ? Number(round.crash_multiplier)
      : round.status === 'flying' ? aviatorMultiplierAt(round, now) : 1;

    const { data: myBet, error: betError } = await db.from('aviator_bets')
      .select('id,amount,status,cashout_multiplier,payout')
      .eq('round_id', round.id).eq('user_id', req.user.id)
      .order('created_at', { ascending: false }).limit(1).maybeSingle();
    if (betError) throw betError;

    res.json({
      round: {
        id: round.id,
        status: round.status,
        startsAt: round.starts_at,
        crashMultiplier: round.status === 'crashed' ? Number(round.crash_multiplier) : null,
        multiplier: Number(multiplier.toFixed(2)),
        bettingMs: Math.max(0, new Date(round.starts_at).getTime() - now)
      },
      myBet: myBet || null
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/aviator/bets', auth, async (req, res) => {
  try {
    let round = await getOrCreateAviatorRound();
    round = await advanceAviatorRound(round);
    const amount = Math.floor(Number(req.body.amount));
    const { data, error } = await db.rpc('aviator_place_bet', {
      p_user_id: req.user.id,
      p_round_id: round.id,
      p_amount: amount
    });
    if (error) return res.status(400).json({ error: error.message });
    res.json({ ok: true, bet: data });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/aviator/cashout', auth, async (req, res) => {
  try {
    const betId = String(req.body.betId || '');
    if (!/^[0-9a-f-]{36}$/i.test(betId)) {
      return res.status(400).json({ error: 'Active bet not found' });
    }
    const { data, error } = await db.rpc('aviator_cashout', {
      p_user_id: req.user.id,
      p_bet_id: betId
    });
    if (error) return res.status(400).json({ error: error.message });
    res.json({ ok: true, result: data });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/aviator/history', auth, async (req, res) => {
  const { data, error } = await db.from('aviator_bets')
    .select('id,round_id,amount,status,cashout_multiplier,payout,created_at,settled_at')
    .eq('user_id', req.user.id)
    .order('created_at', { ascending: false }).limit(50);
  if (error) return res.status(400).json({ error: error.message });
  res.json({ bets: data || [] });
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
  
);
  const modeRows = (data || []).filter(round => modePattern.test(String(round.period)));

  const rounds = modeRows.map(round => ({
    period: round.period,
    startsAt: round.starts_at,
    endsAt: round.ends_at,
    completed: round.completed,
    result: round.completed ? round.result_number : null,
    remainingMs: Math.max(
      0,
      new Date(round.ends_at).getTime() - now
    )
  }));

  const current = rounds.find(round =>
    new Date(round.startsAt).getTime() <= now &&
    new Date(round.endsAt).getTime() > now
  ) || null;

  if (!current) {
    return res.json({ current: null, rounds, myBets: [], bettingLocked: wingoBettingLocked });
  }

  const { data: myBets, error: betsError } = await db
    .from('wingo_bets')
    .select('id,period,bet_type,selection,amount,status,payout')
    .eq('user_id', req.user.id)
    .eq('period', current.period)
    .order('created_at', { ascending: true });

  if (betsError) return res.status(400).json({ error: betsError.message });

  res.json({ current, rounds, myBets: myBets || [], bettingLocked: wingoBettingLocked });
});

app.get('/api/wingo/history', auth, async (req, res) => {
  const { data, error } = await db
    .from('wingo_bets')
    .select('id,period,bet_type,selection,amount,status,payout,created_at,settled_at')
    .eq('user_id', req.user.id)
    .order('created_at', { ascending: false })
    .limit(100);
  if (error) return res.status(400).json({ error: error.message });
  res.json({ bets: data || [] });
});

app.post('/api/admin/wingo/lock', auth, adminOnly, (req, res) => {
  wingoBettingLocked = !wingoBettingLocked;
  res.json({ ok: true, bettingLocked: wingoBettingLocked });
});

// Admin-only preview for a small subset of future non-cash points rounds.
app.get('/api/admin/wingo/preview', auth, adminOnly, async (req, res) => {
  const { data, error } = await db
    .from('wingo_rounds')
    .select('period,starts_at,ends_at,result_number')
    .eq('completed', false)
    .eq('result_mode', 'scheduled')
    .not('period', 'like', 'WG%_%')
    .gt('starts_at', new Date().toISOString())
    .order('starts_at', { ascending: true })
    .limit(10);

  if (error) return res.status(400).json({ error: error.message });
  res.json({ rounds: (data || []).map(round => ({
    period: round.period,
    startsAt: round.starts_at,
    endsAt: round.ends_at,
    result: round.result_number
  })) });
});

app.post('/api/admin/wingo/schedule-preview', auth, adminOnly, async (req, res) => {
  await ensureWingoPeriods();
  const nowIso = new Date().toISOString();
  const { data: upcoming, error } = await db
    .from('wingo_rounds')
    .select('period,starts_at,ends_at,result_mode,result_number,completed')
    .eq('completed', false)
    .not('period', 'like', 'WG%_%')
    .gt('starts_at', nowIso)
    .gt('ends_at', nowIso)
    .order('starts_at', { ascending: true })
    .limit(10);

  if (error) return res.status(400).json({ error: error.message });
  if (!upcoming || upcoming.length < 10) {
    return res.status(409).json({ error: 'Next 10 Wingo rounds are not ready yet. Try again shortly.' });
  }

  const existing = upcoming.filter(round =>
    round.result_mode === 'scheduled' && Number.isInteger(round.result_number)
  );
  if (existing.length) {
    return res.json({
      rounds: existing.map(round => ({
        period: round.period, startsAt: round.starts_at,
        endsAt: round.ends_at, result: round.result_number
      })),
      message: 'Existing upcoming preview loaded.'
    });
  }

  const count = crypto.randomInt(2, 4);
  const shuffled = [...upcoming];
  for (let index = shuffled.length - 1; index > 0; index--) {
    const swap = crypto.randomInt(0, index + 1);
    [shuffled[index], shuffled[swap]] = [shuffled[swap], shuffled[index]];
  }

  const scheduled = [];
  for (const round of shuffled.slice(0, count)) {
    const result = crypto.randomInt(0, 10);
    const { data: updated, error: updateError } = await db
      .from('wingo_rounds')
      .update({ result_mode: 'scheduled', result_number: result })
      .eq('period', round.period)
      .eq('completed', false)
      .eq('result_mode', 'automatic')
      .is('result_number', null)
      .select('period,starts_at,ends_at,result_number')
      .maybeSingle();

    if (updateError) return res.status(400).json({ error: updateError.message });
    if (updated) scheduled.push({
      period: updated.period, startsAt: updated.starts_at,
      endsAt: updated.ends_at, result: updated.result_number
    });
  }

  res.json({
    rounds: scheduled.sort((a, b) => new Date(a.startsAt) - new Date(b.startsAt)),
    message: 'A random 2–3 of the next 10 demo-point rounds has been scheduled.'
  });
});

/* PLACE WINGO POINTS BET */
app.post('/api/wingo/bets', auth, async (req, res) => {
  if (wingoBettingLocked) {
    return res.status(423).json({ error: 'Wingo bets are currently locked by admin' });
  }
  const period = String(req.body.period || '');
  const betType = String(req.body.betType || '');
  const selection = req.body.selection;
  const amount = Math.floor(Number(req.body.amount));

  if (!/^WG(?:\d{12}|(?:30s|3m|5m)_\d{14})$/.test(period) ||
      !['color', 'number', 'size'].includes(betType) ||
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
  if (betType === 'size' && !['big', 'small'].includes(String(selection))) {
    return res.status(400).json({ error: 'Choose Big or Small' });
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


/* AVIATOR — shared server-authoritative points game */
function aviatorMultiplierAt(round, nowMs = Date.now()) {
  const elapsed = Math.max(0, (nowMs - new Date(round.starts_at).getTime()) / 1000);
  return Math.min(
    Number(round.crash_multiplier),
    Math.max(1, 1 + 0.42 * elapsed + 0.055 * elapsed * elapsed)
  );
}

async function getOrCreateAviatorRound() {
  const { data: latest, error } = await db
    .from('aviator_rounds')
    .select('*')
    .order('created_at', { ascending: false })
    .limit(1)
    .maybeSingle();
  if (error) throw error;

  if (latest && latest.status !== 'crashed') return latest;
  if (latest?.status === 'crashed' &&
      Date.now() - new Date(latest.crashed_at || latest.created_at).getTime() < 5000) {
    return latest;
  }

  const startsAt = Date.now() + 8000;
  const crashMultiplier = crypto.randomInt(110, 601) / 100;
  const seconds = (-0.42 + Math.sqrt(0.42 * 0.42 + 4 * 0.055 * (crashMultiplier - 1))) / (2 * 0.055);
  const crashAt = startsAt + Math.max(100, seconds * 1000);
  const { data: created, error: insertError } = await db
    .from('aviator_rounds')
    .insert({
      status: 'betting',
      starts_at: new Date(startsAt).toISOString(),
      crash_at: new Date(crashAt).toISOString(),
      crash_multiplier: crashMultiplier
    })
    .select('*')
    .single();

  if (insertError) {
    // A concurrent request may have created the next shared round.
    const { data: active } = await db.from('aviator_rounds')
      .select('*').in('status', ['betting', 'flying'])
      .order('created_at', { ascending: false }).limit(1).maybeSingle();
    if (active) return active;
    throw insertError;
  }
  return created;
}

async function advanceAviatorRound(round) {
  const now = Date.now();
  if (round.status === 'betting' && now >= new Date(round.starts_at).getTime()) {
    const { error } = await db.from('aviator_rounds')
      .update({ status: 'flying' }).eq('id', round.id).eq('status', 'betting');
    if (error) throw error;
  }
  if (round.status !== 'crashed' && now >= new Date(round.crash_at).getTime()) {
    const { error } = await db.rpc('aviator_crash_round', { p_round_id: round.id });
    if (error) throw error;
  }
  const { data, error } = await db.from('aviator_rounds')
    .select('*').eq('id', round.id).single();
  if (error) throw error;
  return data;
}

app.get('/api/aviator', auth, async (req, res) => {
  try {
    let round = await getOrCreateAviatorRound();
    round = await advanceAviatorRound(round);
    const now = Date.now();
    const multiplier = round.status === 'crashed'
      ? Number(round.crash_multiplier)
      : round.status === 'flying' ? aviatorMultiplierAt(round, now) : 1;

    const { data: myBet, error: betError } = await db.from('aviator_bets')
      .select('id,amount,status,cashout_multiplier,payout')
      .eq('round_id', round.id).eq('user_id', req.user.id)
      .order('created_at', { ascending: false }).limit(1).maybeSingle();
    if (betError) throw betError;

    res.json({
      round: {
        id: round.id,
        status: round.status,
        startsAt: round.starts_at,
        crashMultiplier: round.status === 'crashed' ? Number(round.crash_multiplier) : null,
        multiplier: Number(multiplier.toFixed(2)),
        bettingMs: Math.max(0, new Date(round.starts_at).getTime() - now)
      },
      myBet: myBet || null
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/aviator/bets', auth, async (req, res) => {
  try {
    let round = await getOrCreateAviatorRound();
    round = await advanceAviatorRound(round);
    const amount = Math.floor(Number(req.body.amount));
    const { data, error } = await db.rpc('aviator_place_bet', {
      p_user_id: req.user.id,
      p_round_id: round.id,
      p_amount: amount
    });
    if (error) return res.status(400).json({ error: error.message });
    res.json({ ok: true, bet: data });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/aviator/cashout', auth, async (req, res) => {
  try {
    const betId = String(req.body.betId || '');
    if (!/^[0-9a-f-]{36}$/i.test(betId)) {
      return res.status(400).json({ error: 'Active bet not found' });
    }
    const { data, error } = await db.rpc('aviator_cashout', {
      p_user_id: req.user.id,
      p_bet_id: betId
    });
    if (error) return res.status(400).json({ error: error.message });
    res.json({ ok: true, result: data });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/aviator/history', auth, async (req, res) => {
  const { data, error } = await db.from('aviator_bets')
    .select('id,round_id,amount,status,cashout_multiplier,payout,created_at,settled_at')
    .eq('user_id', req.user.id)
    .order('created_at', { ascending: false }).limit(50);
  if (error) return res.status(400).json({ error: error.message });
  res.json({ bets: data || [] });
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
  
