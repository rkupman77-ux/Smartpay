import express from "express";
import multer from "multer";
import crypto from "node:crypto";
import { createClient } from "@supabase/supabase-js";

const app = express();
app.use(express.json({ limit: "2mb" }));

const {
  SUPABASE_URL,
  SUPABASE_SERVICE_ROLE_KEY,
  ADMIN_PHONE,
  ADMIN_PASSWORD,
  SESSION_SECRET,
  PORT = 10000
} = process.env;

if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY || !ADMIN_PHONE || !ADMIN_PASSWORD || !SESSION_SECRET) {
  throw new Error("Missing required environment variables. Check Render Environment.");
}

const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
  auth: { persistSession: false, autoRefreshToken: false }
});

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 8 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    const allowed = ["image/jpeg", "image/png", "image/webp"];
    cb(allowed.includes(file.mimetype) ? null : new Error("Only JPG, PNG or WEBP images are allowed."), allowed.includes(file.mimetype));
  }
});

const PACKAGES = [500, 1000, 2000, 4000, 5000];

function cleanPhone(value) {
  return String(value || "").replace(/\D/g, "").slice(-10);
}

function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const hash = crypto.scryptSync(String(password), salt, 64).toString("hex");
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, expected] = String(stored || "").split(":");
  if (!salt || !expected) return false;
  const actual = crypto.scryptSync(String(password), salt, 64);
  const expectedBuffer = Buffer.from(expected, "hex");
  return actual.length === expectedBuffer.length && crypto.timingSafeEqual(actual, expectedBuffer);
}

function signToken(user) {
  const payload = Buffer.from(JSON.stringify({
    id: user.id,
    phone: user.phone,
    role: user.role,
    exp: Date.now() + 7 * 24 * 60 * 60 * 1000
  })).toString("base64url");

  const signature = crypto.createHmac("sha256", SESSION_SECRET).update(payload).digest("base64url");
  return `${payload}.${signature}`;
}

function auth(req, res, next) {
  try {
    const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
    const [payload, signature] = token.split(".");

    if (!payload || !signature) {
      return res.status(401).json({ error: "Please login." });
    }

    const expected = crypto.createHmac("sha256", SESSION_SECRET).update(payload).digest();
    const actual = Buffer.from(signature, "base64url");

    if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) {
      return res.status(401).json({ error: "Invalid session. Please login again." });
    }

    const data = JSON.parse(Buffer.from(payload, "base64url").toString());

    if (!data.exp || data.exp < Date.now()) {
      return res.status(401).json({ error: "Session expired. Please login again." });
    }

    req.user = data;
    next();
  } catch {
    return res.status(401).json({ error: "Invalid session." });
  }
}

function adminOnly(req, res, next) {
  if (req.user?.role !== "admin") {
    return res.status(403).json({ error: "Admin access required." });
  }
  next();
}

async function getUser(id) {
  const { data, error } = await supabase
    .from("game_users")
    .select("id,phone,uid,role,points,created_at")
    .eq("id", id)
    .single();

  if (error) throw error;
  return data;
}

async function addTransaction(userId, delta, type, description) {
  const { error } = await supabase.from("point_transactions").insert({
    user_id: userId,
    delta,
    type,
    description
  });

  if (error) throw error;
}

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, app: "RAJA GAME API" });
});

app.post("/api/auth/register", async (req, res) => {
  try {
    const phone = cleanPhone(req.body.phone);
    const password = String(req.body.password || "");
    const confirmPassword = String(req.body.confirmPassword || "");

    if (phone.length !== 10) {
      return res.status(400).json({ error: "Enter a valid 10-digit mobile number." });
    }

    if (password.length < 6) {
      return res.status(400).json({ error: "Password must be at least 6 characters." });
    }

    if (password !== confirmPassword) {
      return res.status(400).json({ error: "Passwords do not match." });
    }

    const isAdmin = phone === cleanPhone(ADMIN_PHONE) && password === ADMIN_PASSWORD;

    const uid = `RJ${Date.now().toString().slice(-7)}${crypto.randomInt(100, 999)}`;

    const { data, error } = await supabase.from("game_users").insert({
      phone,
      uid,
      password_hash: hashPassword(password),
      role: isAdmin ? "admin" : "user"
    }).select("id,phone,uid,role,points,created_at").single();

    if (error) {
      if (error.code === "23505") {
        return res.status(409).json({ error: "This mobile number is already registered. Please login." });
      }
      throw error;
    }

    return res.json({ token: signToken(data), user: data });

  } catch (error) {
    console.error("register:", error);
    return res.status(500).json({ error: "Registration failed. Check server logs." });
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const phone = cleanPhone(req.body.phone);
    const password = String(req.body.password || "");

    const { data, error } = await supabase
      .from("game_users")
      .select("*")
      .eq("phone", phone)
      .single();

    if (error || !data || !verifyPassword(password, data.password_hash)) {
      return res.status(401).json({ error: "Mobile number or password is incorrect." });
    }

    if (phone === cleanPhone(ADMIN_PHONE) && password === ADMIN_PASSWORD && data.role !== "admin") {
      await supabase.from("game_users").update({ role: "admin" }).eq("id", data.id);
      data.role = "admin";
    }

    const user = {
      id: data.id,
      phone: data.phone,
      uid: data.uid,
      role: data.role,
      points: data.points
    };

    return res.json({ token: signToken(user), user });

  } catch (error) {
    console.error("login:", error);
    return res.status(500).json({ error: "Login failed." });
  }
});

app.get("/api/me", auth, async (req, res) => {
  try {
    res.json({ user: await getUser(req.user.id) });
  } catch {
    res.status(404).json({ error: "Profile not found." });
  }
});

app.get("/api/packages", (_req, res) => {
  res.json({
    packages: PACKAGES.map(amount => ({ amount, points: amount }))
  });
});

app.post("/api/purchases", auth, upload.single("screenshot"), async (req, res) => {
  try {
    const amount = Number(req.body.amount);
    const utr = String(req.body.utr || "").trim().slice(0, 80);

    if (!PACKAGES.includes(amount)) {
      return res.status(400).json({ error: "Choose a valid points package." });
    }

    if (utr.length < 6) {
      return res.status(400).json({ error: "Enter a valid UTR/reference number." });
    }

    if (!req.file) {
      return res.status(400).json({ error: "Upload your payment screenshot." });
    }

    const ext = req.file.mimetype === "image/png"
      ? "png"
      : req.file.mimetype === "image/webp" ? "webp" : "jpg";

    const path = `${req.user.id}/${Date.now()}-${crypto.randomBytes(5).toString("hex")}.${ext}`;

    const { error: storageError } = await supabase.storage
      .from("payment-screenshots")
      .upload(path, req.file.buffer, {
        contentType: req.file.mimetype,
        upsert: false
      });

    if (storageError) throw storageError;

    const { data, error } = await supabase.from("point_purchases").insert({
      user_id: req.user.id,
      amount_inr: amount,
      points: amount,
      utr,
      screenshot_path: path
    }).select("id,amount_inr,points,utr,status,created_at").single();

    if (error) throw error;

    res.json({
      purchase: data,
      message: "Payment proof submitted. Points will be added after admin verification."
    });

  } catch (error) {
    console.error("purchase:", error);
    res.status(500).json({
      error: "Could not submit payment proof. Check bucket and server logs."
    });
  }
});

app.get("/api/purchases/mine", auth, async (req, res) => {
  const { data, error } = await supabase
    .from("point_purchases")
    .select("id,amount_inr,points,utr,status,created_at")
    .eq("user_id", req.user.id)
    .order("created_at", { ascending: false });

  if (error) {
    return res.status(500).json({ error: "Could not load purchase history." });
  }

  res.json({ purchases: data });
});

app.get("/api/transactions", auth, async (req, res) => {
  const { data, error } = await supabase
    .from("point_transactions")
    .select("id,delta,type,description,created_at")
    .eq("user_id", req.user.id)
    .order("created_at", { ascending: false })
    .limit(100);

  if (error) {
    return res.status(500).json({ error: "Could not load history." });
  }

  res.json({ transactions: data });
});

app.get("/api/admin/purchases", auth, adminOnly, async (_req, res) => {
  const { data, error } = await supabase
    .from("point_purchases")
    .select("id,user_id,amount_inr,points,utr,screenshot_path,status,created_at,game_users(phone,uid)")
    .eq("status", "PENDING")
    .order("created_at", { ascending: true });

  if (error) {
    return res.status(500).json({ error: "Could not load pending requests." });
  }

  const rows = await Promise.all((data || []).map(async row => {
    const { data: signed } = await supabase.storage
      .from("payment-screenshots")
      .createSignedUrl(row.screenshot_path, 300);

    return { ...row, screenshot_url: signed?.signedUrl || null };
  }));

  res.json({ purchases: rows });
});

app.post("/api/admin/purchases/:id/review", auth, adminOnly, async (req, res) => {
  try {
    const decision = String(req.body.decision || "").toUpperCase();

    if (!["APPROVED", "REJECTED"].includes(decision)) {
      return res.status(400).json({ error: "Invalid decision." });
    }

    const { data: purchase, error: readError } = await supabase
      .from("point_purchases")
      .select("*")
      .eq("id", req.params.id)
      .single();

    if (readError || !purchase) {
      return res.status(404).json({ error: "Purchase not found." });
    }

    if (purchase.status !== "PENDING") {
      return res.status(409).json({ error: "This request has already been reviewed." });
    }

    const { data: changed, error: updateError } = await supabase
      .from("point_purchases")
      .update({
        status: decision,
        reviewed_at: new Date().toISOString(),
        reviewed_by: req.user.id
      })
      .eq("id", purchase.id)
      .eq("status", "PENDING")
      .select("id")
      .maybeSingle();

    if (updateError) throw updateError;

    if (!changed) {
      return res.status(409).json({ error: "This request was already reviewed." });
    }

    if (decision === "APPROVED") {
      const { data: user, error: userError } = await supabase
        .from("game_users")
        .select("points")
        .eq("id", purchase.user_id)
        .single();

      if (userError) throw userError;

      const { error: creditError } = await supabase
        .from("game_users")
        .update({ points: Number(user.points) + Number(purchase.points) })
        .eq("id", purchase.user_id);

      if (creditError) throw creditError;

      await addTransaction(
        purchase.user_id,
        Number(purchase.points),
        "PURCHASE",
        `Approved points package ₹${purchase.amount_inr}`
      );
    }

    res.json({ ok: true, message: `Request ${decision.toLowerCase()}.` });

  } catch (error) {
    console.error("review:", error);
    res.status(500).json({ error: "Review failed. Check server logs." });
  }
});

app.post("/api/arcade/score", auth, async (req, res) => {
  try {
    const game = String(req.body.game || "").toUpperCase();
    const score = Number(req.body.score);

    if (!["WINGO", "AVIATOR"].includes(game) ||
        !Number.isSafeInteger(score) ||
        score < 0 ||
        score > 1000000) {
      return res.status(400).json({ error: "Invalid arcade score." });
    }

    const { data, error } = await supabase
      .from("arcade_scores")
      .insert({ user_id: req.user.id, game, score })
      .select("id,game,score,created_at")
      .single();

    if (error) throw error;

    res.json({ score: data });

  } catch (error) {
    console.error("arcade score:", error);
    res.status(500).json({ error: "Could not save score." });
  }
});

app.get("/api/arcade/scores", auth, async (req, res) => {
  const { data, error } = await supabase
    .from("arcade_scores")
    .select("id,game,score,created_at")
    .eq("user_id", req.user.id)
    .order("created_at", { ascending: false })
    .limit(50);

  if (error) {
    return res.status(500).json({ error: "Could not load scores." });
  }

  res.json({ scores: data });
});

app.use(express.static("public"));

app.get("*", (_req, res) => {
  res.send("RAJA GAME API is running. Frontend setup is required.");
});

app.use((error, _req, res, _next) => {
  console.error(error);
  res.status(400).json({ error: error.message || "Request failed." });
});

app.listen(PORT, () => {
  console.log(`RAJA GAME API listening on ${PORT}`);
});
