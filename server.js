require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const nodemailer = require('nodemailer');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

// Upstash Redis REST API (auto-injected by Vercel Marketplace)
const REDIS_URL = (process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL || '').replace(/\/$/, '');
const REDIS_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN || '';
const USE_REDIS = Boolean(REDIS_URL && REDIS_TOKEN);
const DB_REDIS_KEY = 'aurora_creative_db_v1';

// Local fallback paths (used only when Upstash Redis is not configured)
const BASE_WRITABLE_DIR = process.env.VERCEL ? '/tmp/aurora-creative' : __dirname;
const DATA_DIR = path.join(BASE_WRITABLE_DIR, 'data');
const DB_PATH = path.join(DATA_DIR, 'db.json');
const UPLOAD_DIR = path.join(BASE_WRITABLE_DIR, 'uploads');

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use('/uploads', express.static(UPLOAD_DIR));
app.use(express.static(path.join(__dirname, 'public')));

// Known temporary / disposable email domains blocked server-side
const DISPOSABLE_DOMAINS = new Set([
  'mailinator.com', 'tempmail.com', '10minutemail.com', 'guerrillamail.com',
  'yopmail.com', 'trashmail.com', 'throwawaymail.com', 'fakeinbox.com',
  'temp-mail.org', 'getnada.com', 'sharklasers.com', 'dispostable.com',
  'mohmal.com', 'emailondeck.com', 'mintemail.com', 'maildrop.cc'
]);

function hashSecret(value, salt = crypto.randomBytes(16).toString('hex')) {
  const derived = crypto.scryptSync(String(value), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifySecret(value, storedHash) {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, keyHex] = storedHash.split(':');
  const derived = crypto.scryptSync(String(value), salt, 64);
  const stored = Buffer.from(keyHex, 'hex');
  if (derived.length !== stored.length) return false;
  return crypto.timingSafeEqual(derived, stored);
}

function createToken(payload) {
  const body = Buffer.from(JSON.stringify({
    ...payload,
    exp: Date.now() + 24 * 60 * 60 * 1000
  })).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  return `${body}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [body, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const data = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!data.exp || data.exp < Date.now()) return null;
    return data;
  } catch {
    return null;
  }
}

function requireAdmin(req, res, next) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  const payload = verifyToken(token);
  if (!payload || payload.role !== 'admin') {
    return res.status(401).json({ error: 'Unauthorized. Please log in as Admin.' });
  }
  req.admin = payload;
  next();
}

// ==================== STORAGE LAYER (UPSTASH REDIS + LOCAL FALLBACK) ====================

function createFreshDB() {
  const initialEmail = (process.env.INITIAL_ADMIN_EMAIL || 'admin@auroracreative.in').trim().toLowerCase();
  const initialPassword = process.env.INITIAL_ADMIN_PASSWORD || 'Aurora@2026';
  return {
    admin: {
      email: initialEmail,
      emailVerified: true,
      passwordHash: hashSecret(initialPassword),
      pendingOtp: null
    },
    editors: [],
    projects: []
  };
}

async function redisCommand(commandArgs) {
  const res = await fetch(REDIS_URL, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${REDIS_TOKEN}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(commandArgs)
  });
  const data = await res.json();
  if (!res.ok || data.error) {
    throw new Error(data.error || `Upstash Redis error (${res.status})`);
  }
  return data.result;
}

async function loadDB() {
  if (USE_REDIS) {
    const raw = await redisCommand(['GET', DB_REDIS_KEY]);
    if (!raw) {
      const fresh = createFreshDB();
      await saveDB(fresh);
      return fresh;
    }
    return typeof raw === 'string' ? JSON.parse(raw) : raw;
  }
  if (!fs.existsSync(DB_PATH)) {
    const fresh = createFreshDB();
    fs.writeFileSync(DB_PATH, JSON.stringify(fresh, null, 2));
    return fresh;
  }
  return JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
}

async function saveDB(db) {
  if (USE_REDIS) {
    await redisCommand(['SET', DB_REDIS_KEY, JSON.stringify(db)]);
    return;
  }
  fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2));
}

async function saveProofDataUrl(dataUrl, originalName) {
  if (!dataUrl || typeof dataUrl !== 'string' || !dataUrl.startsWith('data:')) return '';
  const match = dataUrl.match(/^data:([a-zA-Z0-9+/.-]+);base64,(.+)$/);
  if (!match) return '';
  const mime = match[1];
  const base64 = match[2];

  if (USE_REDIS) {
    const proofId = `${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
    await redisCommand(['SET', `aurora_proof:${proofId}`, JSON.stringify({ mime, base64, originalName })]);
    return `/api/proofs/${proofId}`;
  }

  const extMap = {
    'image/png': '.png',
    'image/jpeg': '.jpg',
    'image/webp': '.webp',
    'image/gif': '.gif',
    'application/pdf': '.pdf'
  };
  const ext = extMap[mime] || path.extname(originalName || '') || '.bin';
  const safeName = `proof-${Date.now()}-${crypto.randomBytes(4).toString('hex')}${ext}`;
  fs.writeFileSync(path.join(UPLOAD_DIR, safeName), Buffer.from(base64, 'base64'));
  return `/uploads/${safeName}`;
}

function createTransporter() {
  const { SMTP_HOST, SMTP_PORT, SMTP_SECURE, SMTP_USER, SMTP_PASS } = process.env;
  if (!SMTP_HOST || !SMTP_USER || !SMTP_PASS) return null;
  return nodemailer.createTransport({
    host: SMTP_HOST,
    port: Number(SMTP_PORT) || 465,
    secure: String(SMTP_SECURE || 'true') === 'true',
    auth: { user: SMTP_USER, pass: SMTP_PASS }
  });
}

function isDisposableEmail(email) {
  const parts = String(email || '').trim().toLowerCase().split('@');
  if (parts.length !== 2) return true;
  return DISPOSABLE_DOMAINS.has(parts[1]);
}

// Serve payment proofs stored in Upstash Redis
app.get('/api/proofs/:id', async (req, res) => {
  try {
    if (!USE_REDIS) return res.status(404).send('Not found');
    const raw = await redisCommand(['GET', `aurora_proof:${req.params.id}`]);
    if (!raw) return res.status(404).send('Proof not found');
    const { mime, base64 } = typeof raw === 'string' ? JSON.parse(raw) : raw;
    res.setHeader('Content-Type', mime || 'application/octet-stream');
    res.send(Buffer.from(base64, 'base64'));
  } catch (err) {
    console.error('Proof load error:', err.message);
    res.status(500).send('Failed to load proof');
  }
});

// ==================== PUBLIC ROUTES (CLIENT FORM) ====================

app.get('/api/editors', async (req, res) => {
  try {
    const db = await loadDB();
    const publicEditors = db.editors.map(e => ({
      id: e.id,
      name: e.name,
      specialty: e.specialty || 'Video / Design Editor',
      recommended: Boolean(e.recommended)
    }));
    res.json({ editors: publicEditors, storage: USE_REDIS ? 'redis' : 'local' });
  } catch (err) {
    console.error('GET /api/editors error:', err.message);
    res.status(500).json({ error: 'Database read failed.' });
  }
});

app.post('/api/projects', async (req, res) => {
  try {
    const db = await loadDB();
    const {
      clientName,
      editorId,
      newEditorName,
      newEditorPhone,
      title,
      details,
      amount,
      proofName,
      proofDataUrl
    } = req.body || {};

    const numAmount = Number(amount);
    if (!clientName || !title || !details || !Number.isFinite(numAmount) || numAmount <= 0) {
      return res.status(400).json({ error: 'Client name, project title, details, and valid amount are required.' });
    }

    let finalEditorId = editorId;
    if (newEditorName && String(newEditorName).trim()) {
      const cleanName = String(newEditorName).trim();
      const cleanPhone = String(newEditorPhone || '').replace(/\D/g, '');
      const existing = db.editors.find(e => e.name.toLowerCase() === cleanName.toLowerCase());
      if (existing) {
        finalEditorId = existing.id;
        if (cleanPhone && !existing.phone) existing.phone = cleanPhone;
      } else {
        const created = {
          id: 'ed-' + Date.now(),
          name: cleanName,
          phone: cleanPhone,
          specialty: 'Client-Added Editor',
          recommended: false,
          source: 'Client Auto-Added'
        };
        db.editors.push(created);
        finalEditorId = created.id;
      }
    } else if (!db.editors.some(e => e.id === finalEditorId)) {
      return res.status(400).json({ error: 'Please select an editor or enter a new editor name.' });
    }

    const maxNum = db.projects.reduce((m, p) => {
      const n = parseInt(String(p.id).replace(/\D/g, ''), 10);
      return Number.isFinite(n) && n > m ? n : m;
    }, 100);

    const proofUrl = await saveProofDataUrl(proofDataUrl, proofName);
    const project = {
      id: `AC-${maxNum + 1}`,
      clientName: String(clientName).trim(),
      editorId: finalEditorId,
      title: String(title).trim(),
      details: String(details).trim(),
      amount: Math.round(numAmount),
      commission: Math.round(numAmount * 0.2),
      date: new Date().toISOString().slice(0, 10),
      status: 'Pending',
      proofName: String(proofName || '').trim(),
      proofUrl
    };

    db.projects.unshift(project);
    await saveDB(db);

    const editor = db.editors.find(e => e.id === finalEditorId);
    res.status(201).json({
      receipt: {
        id: project.id,
        clientName: project.clientName,
        editorName: editor ? editor.name : 'Editor',
        title: project.title,
        amount: project.amount,
        date: project.date,
        proofName: project.proofName
      }
    });
  } catch (err) {
    console.error('POST /api/projects error:', err.message);
    res.status(500).json({ error: 'Failed to save project.' });
  }
});

// ==================== ADMIN AUTH ROUTES ====================

app.post('/api/admin/login', async (req, res) => {
  try {
    const db = await loadDB();
    const email = String((req.body || {}).email || '').trim().toLowerCase();
    const password = String((req.body || {}).password || '');

    if (email !== db.admin.email.toLowerCase() || !verifySecret(password, db.admin.passwordHash)) {
      return res.status(401).json({ error: 'Invalid admin email or password.' });
    }

    const token = createToken({ role: 'admin', email: db.admin.email });
    res.json({
      token,
      admin: { email: db.admin.email, emailVerified: db.admin.emailVerified }
    });
  } catch (err) {
    console.error('POST /api/admin/login error:', err.message);
    res.status(500).json({ error: 'Login failed due to database error.' });
  }
});

app.get('/api/admin/me', requireAdmin, async (req, res) => {
  try {
    const db = await loadDB();
    res.json({ email: db.admin.email, emailVerified: db.admin.emailVerified });
  } catch (err) {
    res.status(500).json({ error: 'Database error.' });
  }
});

// ==================== ADMIN PROJECTS & EDITORS ROUTES ====================

app.get('/api/admin/projects', requireAdmin, async (req, res) => {
  try {
    const db = await loadDB();
    res.json({ projects: db.projects, editors: db.editors });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load projects.' });
  }
});

app.patch('/api/admin/projects/:id/status', requireAdmin, async (req, res) => {
  try {
    const db = await loadDB();
    const project = db.projects.find(p => p.id === req.params.id);
    if (!project) return res.status(404).json({ error: 'Project not found.' });
    project.status = req.body && req.body.status === 'Paid' ? 'Paid' : 'Pending';
    await saveDB(db);
    res.json({ project });
  } catch (err) {
    res.status(500).json({ error: 'Failed to update status.' });
  }
});

app.post('/api/admin/editors', requireAdmin, async (req, res) => {
  try {
    const db = await loadDB();
    const name = String((req.body || {}).name || '').trim();
    const phone = String((req.body || {}).phone || '').replace(/\D/g, '');
    const specialty = String((req.body || {}).specialty || 'Video / Design Editor').trim();
    const recommended = Boolean((req.body || {}).recommended);
    if (!name) return res.status(400).json({ error: 'Editor name is required.' });

    const editor = {
      id: 'ed-' + Date.now(),
      name,
      phone,
      specialty,
      recommended,
      source: 'Admin'
    };
    db.editors.push(editor);
    await saveDB(db);
    res.status(201).json({ editor });
  } catch (err) {
    res.status(500).json({ error: 'Failed to add editor.' });
  }
});

app.put('/api/admin/editors/:id', requireAdmin, async (req, res) => {
  try {
    const db = await loadDB();
    const editor = db.editors.find(e => e.id === req.params.id);
    if (!editor) return res.status(404).json({ error: 'Editor not found.' });
    const { name, phone, specialty, recommended } = req.body || {};
    if (name !== undefined && String(name).trim()) editor.name = String(name).trim();
    if (phone !== undefined) editor.phone = String(phone).replace(/\D/g, '');
    if (specialty !== undefined) editor.specialty = String(specialty).trim();
    if (recommended !== undefined) editor.recommended = Boolean(recommended);
    await saveDB(db);
    res.json({ editor });
  } catch (err) {
    res.status(500).json({ error: 'Failed to update editor.' });
  }
});

app.delete('/api/admin/editors/:id', requireAdmin, async (req, res) => {
  try {
    const db = await loadDB();
    const before = db.editors.length;
    db.editors = db.editors.filter(e => e.id !== req.params.id);
    if (db.editors.length === before) return res.status(404).json({ error: 'Editor not found.' });
    await saveDB(db);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: 'Failed to delete editor.' });
  }
});

// ==================== REAL EMAIL OTP VERIFICATION ROUTES ====================

app.post('/api/admin/email/send-otp', requireAdmin, async (req, res) => {
  try {
    const db = await loadDB();
    const newEmail = String((req.body || {}).email || '').trim().toLowerCase();

    if (!newEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(newEmail)) {
      return res.status(400).json({ error: 'Please enter a valid email address.' });
    }
    if (isDisposableEmail(newEmail)) {
      return res.status(400).json({ error: 'Temporary or disposable email addresses are not allowed.' });
    }

    const transporter = createTransporter();
    if (!transporter) {
      return res.status(503).json({
        error: 'SMTP is not configured on the server yet. Please set SMTP_HOST, SMTP_USER, and SMTP_PASS.'
      });
    }

    const otp = String(crypto.randomInt(100000, 999999));
    db.admin.pendingOtp = {
      email: newEmail,
      otpHash: hashSecret(otp),
      expiresAt: Date.now() + 10 * 60 * 1000,
      attempts: 0
    };
    await saveDB(db);

    await transporter.sendMail({
      from: process.env.SMTP_FROM || process.env.SMTP_USER,
      to: newEmail,
      subject: 'Aurora Creative — Admin Email Verification OTP',
      text: `Your Aurora Creative Admin verification OTP is: ${otp}\n\nThis code expires in 10 minutes. If you did not request this, please ignore this email.`,
      html: `
        <div style="font-family: Arial, sans-serif; max-width: 460px; margin: 0 auto; padding: 24px; background: #FCF8F0; border: 1px solid #E5D7B9; border-radius: 16px;">
          <h2 style="color: #1F1B16; margin: 0 0 8px;">Aurora Creative</h2>
          <p style="color: #6D6353; font-size: 14px; margin: 0 0 18px;">Use the verification code below to verify your new Admin email address:</p>
          <div style="font-size: 28px; font-weight: 800; letter-spacing: 6px; color: #1F1B16; background: #F5ECDA; border: 1px solid #DFD2B5; border-radius: 12px; padding: 14px; text-align: center;">
            ${otp}
          </div>
          <p style="color: #7A6F5D; font-size: 12px; margin: 18px 0 0;">This OTP expires in 10 minutes and can only be used once.</p>
        </div>
      `
    });
    res.json({ ok: true, message: `OTP sent to ${newEmail}. Please check your inbox (and spam folder).` });
  } catch (err) {
    console.error('SMTP Error:', err.message);
    res.status(500).json({ error: 'Failed to send OTP email. Check your SMTP credentials.' });
  }
});

app.post('/api/admin/email/verify-otp', requireAdmin, async (req, res) => {
  try {
    const db = await loadDB();
    const code = String((req.body || {}).otp || '').trim();
    const pending = db.admin.pendingOtp;

    if (!pending) return res.status(400).json({ error: 'No pending OTP request. Please request a new OTP.' });
    if (Date.now() > pending.expiresAt) {
      db.admin.pendingOtp = null;
      await saveDB(db);
      return res.status(400).json({ error: 'OTP expired. Please request a new code.' });
    }
    if (pending.attempts >= 5) {
      db.admin.pendingOtp = null;
      await saveDB(db);
      return res.status(429).json({ error: 'Too many invalid attempts. Request a new OTP.' });
    }
    if (!verifySecret(code, pending.otpHash)) {
      pending.attempts += 1;
      await saveDB(db);
      return res.status(400).json({ error: 'Incorrect OTP code.' });
    }

    db.admin.email = pending.email;
    db.admin.emailVerified = true;
    db.admin.pendingOtp = null;
    await saveDB(db);

    const newToken = createToken({ role: 'admin', email: db.admin.email });
    res.json({
      ok: true,
      email: db.admin.email,
      token: newToken,
      message: 'Admin email verified and updated successfully!'
    });
  } catch (err) {
    res.status(500).json({ error: 'OTP verification failed.' });
  }
});

app.post('/api/admin/password/change', requireAdmin, async (req, res) => {
  try {
    const db = await loadDB();
    const { currentPassword, newPassword } = req.body || {};

    if (!verifySecret(currentPassword, db.admin.passwordHash)) {
      return res.status(400).json({ error: 'Current password is incorrect.' });
    }
    if (!newPassword || String(newPassword).length < 8) {
      return res.status(400).json({ error: 'New password must be at least 8 characters long.' });
    }

    db.admin.passwordHash = hashSecret(newPassword);
    await saveDB(db);
    res.json({ ok: true, message: 'Admin password updated securely!' });
  } catch (err) {
    res.status(500).json({ error: 'Password update failed.' });
  }
});

if (!process.env.VERCEL) {
  app.listen(PORT, () => {
    console.log(`Aurora Creative server running on http://localhost:${PORT} (storage: ${USE_REDIS ? 'Upstash Redis' : 'local JSON'})`);
  });
}

module.exports = app;
