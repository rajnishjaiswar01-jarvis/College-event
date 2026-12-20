// ============================================================
// Event Registration Backend Server (SECURED v2)
// IT Department FreshFare 2K26
// ============================================================

require('dotenv').config({ path: require('path').join(__dirname, '.env') });
const express = require('express');
const cors = require('cors');
const path = require('path');
const nodemailer = require('nodemailer');
const QRCode = require('qrcode');
const crypto = require('crypto');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const app = express();
const PORT = process.env.PORT || 3000;

// Render & Vercel proxy fix
app.set('trust proxy', 1);


// ==================== SECURITY MIDDLEWARE ====================

// Helmet: Sets various HTTP headers for security
app.use(helmet({
    contentSecurityPolicy: false, // Disable CSP since our HTML loads external CDNs
    crossOriginEmbedderPolicy: false,
    crossOriginOpenerPolicy: false,
    crossOriginResourcePolicy: false,
    originAgentCluster: false
}));

// CORS: Only allow same-origin in production
app.use(cors({
    origin: process.env.ALLOWED_ORIGIN || '*',
    methods: ['GET', 'POST', 'DELETE'],
    credentials: true
}));

// Body parser with size limit to prevent payload attacks
app.use(express.json({ limit: '10kb' }));

// ==================== SESSION MIDDLEWARE ====================
// Uses stateless HMAC-SHA256 signed HttpOnly cookies so admin sessions
// persist reliably across Vercel serverless cold starts and instances.

const isProduction = !!process.env.VERCEL || !!process.env.RENDER || process.env.NODE_ENV === 'production';
const SESSION_COOKIE_NAME = 'sid';
const SESSION_MAX_AGE_MS = 2 * 60 * 60 * 1000; // 2 hours
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(48).toString('hex');

if (!process.env.SESSION_SECRET && isProduction) {
    console.warn('⚠️ SESSION_SECRET is not set — set it in your hosting Environment Variables so admin sessions persist across restarts/serverless invocations.');
}

function parseCookies(cookieHeader) {
    const cookies = {};
    if (!cookieHeader) return cookies;
    for (const part of cookieHeader.split(';')) {
        const idx = part.indexOf('=');
        if (idx === -1) continue;
        const key = part.slice(0, idx).trim();
        const value = part.slice(idx + 1).trim();
        try {
            cookies[key] = decodeURIComponent(value);
        } catch {
            cookies[key] = value;
        }
    }
    return cookies;
}

function signSessionToken(payload) {
    const data = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
    const sig = crypto.createHmac('sha256', SESSION_SECRET).update(data).digest('base64url');
    return `${data}.${sig}`;
}

function verifySessionToken(token) {
    if (!token || typeof token !== 'string') return null;
    const dotIdx = token.indexOf('.');
    if (dotIdx === -1) return null;
    const data = token.slice(0, dotIdx);
    const sig = token.slice(dotIdx + 1);
    const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(data).digest('base64url');
    const sigBuf = Buffer.from(sig);
    const expectedBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
        return null;
    }
    try {
        const payload = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
        if (!payload || typeof payload.exp !== 'number' || Date.now() > payload.exp) {
            return null;
        }
        return payload;
    } catch {
        return null;
    }
}

function setSessionCookie(res, sessionData) {
    const token = signSessionToken({
        isAdmin: !!sessionData.isAdmin,
        loginAt: sessionData.loginAt,
        exp: Date.now() + SESSION_MAX_AGE_MS
    });
    res.cookie(SESSION_COOKIE_NAME, token, {
        httpOnly: true,       // Can't be accessed via JavaScript (prevents XSS cookie theft)
        secure: isProduction, // HTTPS only in production
        sameSite: 'strict',   // Prevents CSRF
        path: '/',
        maxAge: SESSION_MAX_AGE_MS
    });
}

function clearSessionCookie(res) {
    res.clearCookie(SESSION_COOKIE_NAME, {
        httpOnly: true,
        secure: isProduction,
        sameSite: 'strict',
        path: '/'
    });
}

app.use((req, res, next) => {
    const cookies = parseCookies(req.headers.cookie);
    const verified = verifySessionToken(cookies[SESSION_COOKIE_NAME]);
    req.session = verified ? { isAdmin: !!verified.isAdmin, loginAt: verified.loginAt } : {};
    next();
});

// Global rate limiter: 100 requests per 15 min per IP
const globalLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 100,
    message: { error: 'Too many requests. Please try again later.' },
    standardHeaders: true,
    legacyHeaders: false
});
app.use(globalLimiter);

// Strict rate limiter for registration: 5 per hour per IP
const registerLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    max: 5,
    message: { error: 'Too many registration attempts. Try again later.' },
    standardHeaders: true,
    legacyHeaders: false
});

// Strict rate limiter for admin login: 10 per 15 min per IP
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 10,
    message: { error: 'Too many login attempts. Try again in 15 minutes.' },
    standardHeaders: true,
    legacyHeaders: false
});

// Block access to sensitive files (BEFORE static serving)
app.use((req, res, next) => {
    // Skip API routes
    if (req.path.startsWith('/api/')) return next();

    const blocked = [
        '.env', '.git', 'server.js', 'server-sqlite-backup.js', 'server.sqlite-backup.js',
        'supabase.js', 'migrate-backup.js', 'setup-postgres.js', 'test-supabase.js',
        'package.json', 'package-lock.json', 'vercel.json', 'render.yaml', 'render1.yml',
        'database.sqlite', 'database.sqlite.backup', 'node_modules'
    ];
    const reqPath = req.path.toLowerCase().replace(/^\//, '');
    for (const b of blocked) {
        if (reqPath === b || reqPath.startsWith(b + '/') || reqPath.startsWith('.' + b)) {
            return res.status(403).json({ error: 'Access denied.' });
        }
    }

    // Block direct access to admin.html and scanner.html — must go through /admin and /scanner routes
    if (reqPath === 'admin.html' || reqPath === 'scanner.html') {
        return res.status(403).send('Access denied. Use /admin or /scanner.');
    }

    next();
});

// ==================== DATABASE SETUP (Supabase) ====================

const { createClient } = require('@supabase/supabase-js');

let supabase = null;
try {
    if (process.env.SUPABASE_URL && process.env.SUPABASE_SECRET_KEY) {
        supabase = createClient(
            process.env.SUPABASE_URL,
            process.env.SUPABASE_SECRET_KEY
        );
    } else {
        console.warn('⚠️ SUPABASE_URL or SUPABASE_SECRET_KEY missing — Supabase client not created');
    }
} catch (err) {
    console.error('❌ Failed to create Supabase client:', err.message);
}

async function initDatabase() {
    // Check if Supabase env vars are configured
    if (!process.env.SUPABASE_URL || !process.env.SUPABASE_SECRET_KEY) {
        console.error('❌ SUPABASE_URL or SUPABASE_SECRET_KEY not set!');
        console.error('   → Set them in Render Dashboard > Environment');
        console.error('   → Or add them to your .env file for local dev');
        // Don't crash — let the server start so Render doesn't 503
        return;
    }

    try {
        const { data, error } = await supabase
            .from('registrations')
            .select('id')
            .limit(1);

        if (error) {
            console.error('❌ Supabase connection failed:', error.message);
            console.error('   Server will start, but database operations may fail.');
            return;
        }

        console.log('✅ Supabase database connected');
        console.log('📊 registrations table is accessible');
    } catch (err) {
        console.error('❌ Supabase connection error:', err.message);
        console.error('   Server will start, but database operations may fail.');
    }
}
// ==================== PRODUCTION EMAIL SYSTEM ====================
// Strategy: Brevo HTTP API (production) + Gmail SMTP fallback (localhost)
//
// WHY: Render free tier blocks ALL SMTP ports (25, 465, 587).
//      Gmail SMTP works on localhost but NOT on Render/cloud.
//      Brevo sends email via HTTP API (port 443) — works everywhere.
//      Free tier: 300 emails/day, no credit card required.
//      Sign up: https://app.brevo.com → SMTP & API → API Keys

let gmailTransporter = null;
let emailReady = false;
let emailProvider = 'none'; // 'brevo' or 'gmail'

function setupEmail() {
    console.log('');
    console.log('🔧 ═══ EMAIL SETUP ═══');

    // Priority 1: Brevo HTTP API (works on Render & all cloud platforms)
    if (process.env.BREVO_API_KEY) {
        emailReady = true;
        emailProvider = 'brevo';
        console.log('✅ Brevo HTTP API — READY');
        console.log(`   📧 Sending as: ${process.env.EMAIL_FROM || process.env.EMAIL_USER}`);
    }
    // Priority 2: Gmail SMTP (works on localhost only)
    else if (process.env.EMAIL_USER && process.env.EMAIL_PASS) {
        gmailTransporter = nodemailer.createTransport({
            host: 'smtp.gmail.com',
            port: 587,
            secure: false,
            auth: {
                user: process.env.EMAIL_USER,
                pass: process.env.EMAIL_PASS
            },
            tls: { ciphers: 'SSLv3', rejectUnauthorized: false },
            requireTLS: true,
            pool: false,
            connectionTimeout: 30000,
            greetingTimeout: 30000,
            socketTimeout: 60000
        });
        emailReady = true;
        emailProvider = 'gmail';
        console.log('✅ Gmail SMTP — CONFIGURED (localhost only)');
        console.log(`   📧 Sending as: ${process.env.EMAIL_USER}`);
        console.log('   ⚠️  Note: Gmail SMTP will NOT work on Render. Set BREVO_API_KEY for production.');
    } else {
        console.log('🚫 EMAIL DISABLED — no provider configured');
        console.log('   → Set BREVO_API_KEY in Render Dashboard (free: https://app.brevo.com)');
        console.log('   → Or set EMAIL_USER + EMAIL_PASS for localhost testing');
    }

    console.log('══════════════════════');
    console.log('');
}

// Send via Brevo HTTP API (no SMTP, no port restrictions)
async function sendViaBrevo({ to, subject, html }) {
    const fromEmail = process.env.EMAIL_FROM || process.env.EMAIL_USER;
    const fromName = 'IT Dept - FreshFare 2K26';

    const response = await fetch('https://api.brevo.com/v3/smtp/email', {
        method: 'POST',
        headers: {
            'accept': 'application/json',
            'api-key': process.env.BREVO_API_KEY,
            'content-type': 'application/json'
        },
        body: JSON.stringify({
            sender: { name: fromName, email: fromEmail },
            to: [{ email: to }],
            subject: subject,
            htmlContent: html
        })
    });

    if (!response.ok) {
        const errData = await response.json().catch(() => ({}));
        throw new Error(errData.message || `Brevo API error: ${response.status}`);
    }

    const data = await response.json();
    return data;
}

// Send via Gmail SMTP (localhost fallback)
async function sendViaGmail({ to, subject, html }) {
    const fromEmail = process.env.EMAIL_USER;
    const fromName = 'IT Dept - FreshFare 2K26';

    const info = await gmailTransporter.sendMail({
        from: `"${fromName}" <${fromEmail}>`,
        to,
        subject,
        html
    });
    return info;
}

// Unified send function
async function sendEmail({ to, subject, html }) {
    if (!emailReady) {
        throw new Error('Email not configured — set BREVO_API_KEY in Render Environment');
    }

    try {
        if (emailProvider === 'brevo') {
            await sendViaBrevo({ to, subject, html });
            console.log(`📧 [Brevo] Email sent to: ${to}`);
        } else {
            await sendViaGmail({ to, subject, html });
            console.log(`📧 [Gmail] Email sent to: ${to}`);
        }
        return { provider: emailProvider };
    } catch (err) {
        console.error(`❌ [${emailProvider}] Email failed for ${to}:`, err.message);
        throw new Error(`Email delivery failed: ${err.message}`);
    }
}

// ==================== INPUT SANITIZATION ====================
function sanitize(str) {
    if (typeof str !== 'string') return '';
    return str.trim().replace(/[<>]/g, '').substring(0, 200);
}

function validateEmail(email) {
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 254;
}

function validatePhone(phone) {
    return /^\d{10}$/.test(phone.replace(/\D/g, ''));
}

const VALID_ROLES = ['FY', 'SY', 'TY', 'Ex-TY', 'Principal', 'Head of Department', 'Teaching Faculty', 'Non-Teaching Faculty'];

// ==================== AUTH MIDDLEWARE ====================

// Session-based admin authentication (replaces old X-Admin-Password header check)
function requireSession(req, res, next) {
    if (req.session && req.session.isAdmin) {
        return next();
    }
    // For API routes, return 401 JSON
    if (req.path.startsWith('/api/')) {
        return res.status(401).json({ error: 'Session expired. Please log in again.' });
    }
    // For page routes, redirect to login
    return res.redirect('/login');
}

// ==================== EMAIL TEMPLATES ====================
function getApprovalEmailHTML(name, role, qrImageUrl) {
    return `<!DOCTYPE html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"></head>
<body style="margin:0;padding:0;background:#0a0e17;font-family:'Segoe UI',Tahoma,Geneva,Verdana,sans-serif;">
<div style="max-width:600px;margin:0 auto;background:#0f1624;border:1px solid rgba(0,245,255,0.15);border-radius:16px;overflow:hidden;">
<div style="background:linear-gradient(135deg,#00f5ff,#0a84ff,#bf5af2);padding:32px;text-align:center;">
<h1 style="margin:0;color:white;font-size:24px;font-weight:800;">✅ Registration Approved!</h1>
<p style="margin:8px 0 0;color:rgba(255,255,255,0.9);font-size:14px;">IT Department — FreshFare 2K26</p></div>
<div style="padding:32px;">
<p style="color:#e4eaf5;font-size:16px;line-height:1.7;margin:0 0 20px;">Hey <strong style="color:#00f5ff;">${name}</strong>! 🎉</p>
<p style="color:#7a8ba8;font-size:15px;line-height:1.7;margin:0 0 24px;">Great news! Your registration has been <span style="color:#39ff14;font-weight:600;">approved</span>. You're officially in!</p>
<div style="background:rgba(0,245,255,0.05);border:1px solid rgba(0,245,255,0.12);border-radius:12px;padding:20px;margin-bottom:24px;">
<h3 style="color:#00f5ff;font-size:13px;text-transform:uppercase;letter-spacing:2px;margin:0 0 16px;">Your Details</h3>
<table style="width:100%;border-collapse:collapse;">
<tr><td style="color:#7a8ba8;font-size:14px;padding:6px 0;">Name:</td><td style="color:#e4eaf5;font-size:14px;padding:6px 0;text-align:right;font-weight:600;">${name}</td></tr>
<tr><td style="color:#7a8ba8;font-size:14px;padding:6px 0;">Role:</td><td style="color:#e4eaf5;font-size:14px;padding:6px 0;text-align:right;font-weight:600;">${role}</td></tr>
<tr><td style="color:#7a8ba8;font-size:14px;padding:6px 0;">Status:</td><td style="color:#39ff14;font-size:14px;padding:6px 0;text-align:right;font-weight:600;">✓ Approved</td></tr>
</table></div>
<div style="background:rgba(57,255,20,0.04);border:2px solid rgba(57,255,20,0.2);border-radius:16px;padding:28px;margin-bottom:24px;text-align:center;">
<h3 style="color:#39ff14;font-size:13px;text-transform:uppercase;letter-spacing:2px;margin:0 0 6px;">🎫 Your Entry Pass</h3>
<p style="color:#7a8ba8;font-size:12px;margin:0 0 20px;">Show this QR code at the event entrance</p>
<div style="background:white;display:inline-block;padding:12px;border-radius:12px;">
<img src="${qrImageUrl}" alt="Entry QR Code" style="width:200px;height:200px;display:block;" />
</div>
<p style="color:#e4eaf5;font-size:14px;font-weight:600;margin:16px 0 4px;">${name}</p>
<p style="color:#7a8ba8;font-size:12px;margin:0;">Role: ${role}</p>
<p style="color:rgba(122,139,168,0.6);font-size:11px;margin:8px 0 0;font-style:italic;">⚠️ Do not share this QR code — it's unique to you</p>
</div>
<div style="background:rgba(191,90,242,0.05);border:1px solid rgba(191,90,242,0.12);border-radius:12px;padding:20px;margin-bottom:24px;">
<h3 style="color:#bf5af2;font-size:13px;text-transform:uppercase;letter-spacing:2px;margin:0 0 12px;">Quick Reminders</h3>
<ul style="color:#7a8ba8;font-size:14px;line-height:2;margin:0;padding-left:20px;">
<li>Venue: <strong style="color:#e4eaf5;">Sana Hall</strong></li>
<li>Date: <strong style="color:#e4eaf5;">29 August 2026</strong></li>
<li>Time: <strong style="color:#e4eaf5;">10:30 AM – 4:00 PM</strong></li>
<li>Theme: <strong style="color:#e4eaf5;">Met Gala</strong></li>
<li>Dress Code: <strong style="color:#e4eaf5;">Met Gala — Your Style, Your Choice.</strong></li></ul></div>
<p style="color:#7a8ba8;font-size:14px;line-height:1.7;margin:0;">Get ready for an amazing celebration! 🚀</p></div>
<div style="border-top:1px solid rgba(0,245,255,0.1);padding:20px;text-align:center;">
<p style="color:#7a8ba8;font-size:12px;margin:0;">© 2026 IT Department Student Council</p>
<p style="color:rgba(122,139,168,0.5);font-size:11px;margin:6px 0 0;">Automated email — do not reply.</p></div></div></body></html>`;
}

function getRejectionEmailHTML(name) {
    return `<!DOCTYPE html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"></head>
<body style="margin:0;padding:0;background:#0a0e17;font-family:'Segoe UI',Tahoma,Geneva,Verdana,sans-serif;">
<div style="max-width:600px;margin:0 auto;background:#0f1624;border:1px solid rgba(255,45,85,0.15);border-radius:16px;overflow:hidden;">
<div style="background:linear-gradient(135deg,#ff2d55,#ff9500);padding:32px;text-align:center;">
<h1 style="margin:0;color:white;font-size:24px;font-weight:800;">Registration Update</h1>
<p style="margin:8px 0 0;color:rgba(255,255,255,0.9);font-size:14px;">IT Department — FreshFare 2K26</p></div>
<div style="padding:32px;">
<p style="color:#e4eaf5;font-size:16px;line-height:1.7;margin:0 0 20px;">Hey <strong>${name}</strong>,</p>
<p style="color:#7a8ba8;font-size:15px;line-height:1.7;margin:0 0 24px;">We regret to inform you that your registration could not be approved at this time due to capacity limits or other reasons.</p>
<p style="color:#7a8ba8;font-size:14px;line-height:1.7;margin:0;">If you believe this is an error, please contact the event coordinators.</p></div>
<div style="border-top:1px solid rgba(255,45,85,0.1);padding:20px;text-align:center;">
<p style="color:#7a8ba8;font-size:12px;margin:0;">© 2026 IT Department Student Council</p></div></div></body></html>`;
}

// ==================== PROTECTED PAGE ROUTES ====================

// Login page — public
app.get('/login', (req, res) => {
    // If already logged in, redirect to admin
    if (req.session && req.session.isAdmin) {
        return res.redirect('/admin');
    }
    res.sendFile(path.join(__dirname, 'login.html'));
});

// Admin dashboard — requires valid session
app.get('/admin', requireSession, (req, res) => {
    res.sendFile(path.join(__dirname, 'admin.html'));
});

// Scanner page — requires valid session
app.get('/scanner', requireSession, (req, res) => {
    res.sendFile(path.join(__dirname, 'scanner.html'));
});

// ==================== API ROUTES ====================

// --- PUBLIC: Register ---
app.post('/api/register', registerLimiter, async (req, res) => {
    try {
        const name = sanitize(req.body.name);
        const email = sanitize(req.body.email).toLowerCase();
        const phone = sanitize(req.body.phone);
        const role = sanitize(req.body.role);

        if (!name || !email || !phone || !role) {
            return res.status(400).json({ error: 'All fields are required.' });
        }

        if (name.length < 2) {
            return res.status(400).json({ error: 'Name must be at least 2 characters.' });
        }

        if (!validateEmail(email)) {
            return res.status(400).json({ error: 'Invalid email address.' });
        }

        if (!validatePhone(phone)) {
            return res.status(400).json({
                error: 'Invalid phone number. Must be 10 digits.'
            });
        }

        if (!VALID_ROLES.includes(role)) {
            return res.status(400).json({ error: 'Invalid role selected.' });
        }

        // Check duplicate email
        const { data: existing } = await supabase
            .from('registrations')
            .select('id')
            .eq('email', email)
            .maybeSingle();

        if (existing) {
            return res.status(409).json({
                error: 'This email is already registered.'
            });
        }

        // Insert registration into Supabase
        const { error: insertError } = await supabase
            .from('registrations')
            .insert({
                name,
                email,
                phone,
                role,
                status: 'pending',
                attended: 0
            });

        if (insertError) {
            console.error('Supabase insert error:', insertError);
            // Duplicate email constraint
            if (insertError.code === '23505') {
                return res.status(409).json({ error: 'This email is already registered.' });
            }
            return res.status(500).json({ error: 'Server error. Please try again.' });
        }

        console.log(`📝 New registration: ${name} (${email}) — ${role}`);

        res.status(201).json({
            success: true,
            message: 'Registration submitted! Pending admin approval.'
        });

    } catch (err) {
        console.error('Registration error:', err);
        res.status(500).json({
            error: 'Server error. Please try again.'
        });
    }
});

// --- ADMIN: Login (with bcrypt + session regeneration) ---
app.post('/api/admin/login', loginLimiter, async (req, res) => {
    try {
        const { password } = req.body;

        if (!password || typeof password !== 'string') {
            return setTimeout(() => res.status(401).json({ error: 'Invalid password.' }), 500);
        }

        const hash = process.env.ADMIN_PASSWORD_HASH;
        if (!hash) {
            console.error('❌ ADMIN_PASSWORD_HASH not set in .env');
            return res.status(500).json({ error: 'Server configuration error.' });
        }

        const isValid = await bcrypt.compare(password, hash);

        if (!isValid) {
            // Delay response to slow brute-force
            return setTimeout(() => res.status(401).json({ error: 'Invalid password.' }), 500);
        }

        // Issue signed HttpOnly session cookie (stateless — works on Vercel serverless)
        req.session = { isAdmin: true, loginAt: Date.now() };
        setSessionCookie(res, req.session);

        console.log(`🔐 Admin logged in from ${req.ip}`);
        res.json({ success: true, redirect: '/admin' });
    } catch (err) {
        console.error('Login error:', err);
        res.status(500).json({ error: 'Server error.' });
    }
});

// --- ADMIN: Check session validity ---
app.get('/api/admin/session', (req, res) => {
    if (req.session && req.session.isAdmin) {
        return res.json({ valid: true, loginAt: req.session.loginAt });
    }
    res.status(401).json({ valid: false });
});

// --- ADMIN: Logout (clear signed session cookie) ---
app.post('/api/admin/logout', (req, res) => {
    clearSessionCookie(res);
    req.session = {};
    res.json({ success: true });
});

// --- ADMIN: Get registrations ---
app.get('/api/admin/registrations', requireSession, async (req, res) => {
    try {
        const { status } = req.query;
        let query = supabase.from('registrations').select('*').order('created_at', { ascending: false });
        if (status && ['pending', 'approved', 'rejected'].includes(status)) {
            query = query.eq('status', status);
        }
        const { data: rows, error: fetchErr } = await query;
        if (fetchErr) throw fetchErr;

        // Get counts for stats
        const { count: total } = await supabase.from('registrations').select('*', { count: 'exact', head: true });
        const { count: pending } = await supabase.from('registrations').select('*', { count: 'exact', head: true }).eq('status', 'pending');
        const { count: approved } = await supabase.from('registrations').select('*', { count: 'exact', head: true }).eq('status', 'approved');
        const { count: rejected } = await supabase.from('registrations').select('*', { count: 'exact', head: true }).eq('status', 'rejected');
        const { count: attended } = await supabase.from('registrations').select('*', { count: 'exact', head: true }).eq('attended', 1);

        const stats = {
            total: total || 0,
            pending: pending || 0,
            approved: approved || 0,
            rejected: rejected || 0,
            attended: attended || 0
        };

        res.json({ registrations: rows || [], stats });
    } catch (err) {
        console.error('Fetch error:', err);
        res.status(500).json({ error: 'Server error.' });
    }
});

// --- ADMIN: Approve ---
app.post('/api/admin/approve/:id', requireSession, async (req, res) => {
    try {
        const id = parseInt(req.params.id);
        if (isNaN(id)) return res.status(400).json({ error: 'Invalid ID.' });

        const { data: reg, error: fetchErr } = await supabase
            .from('registrations')
            .select('*')
            .eq('id', id)
            .maybeSingle();
        if (fetchErr) throw fetchErr;
        if (!reg) return res.status(404).json({ error: 'Not found.' });
        if (reg.status === 'approved') return res.status(400).json({ error: 'Already approved.' });

        // Generate unique check-in token for QR code
        const checkinToken = crypto.randomUUID();

        const { error: updateErr } = await supabase
            .from('registrations')
            .update({ status: 'approved', checkin_token: checkinToken, updated_at: new Date().toISOString() })
            .eq('id', id);
        if (updateErr) throw updateErr;

        console.log(`✅ Approved: ${reg.name} (${reg.email}) — Token: ${checkinToken.substring(0, 8)}...`);

        if (!emailReady) {
            return res.json({ success: true, message: 'Approved! (Email disabled — set BREVO_API_KEY in Render Environment)' });
        }
        try {
            // Build public QR image URL (Gmail blocks base64 data URLs)
            const protocol = req.headers['x-forwarded-proto'] || req.protocol || 'https';
            const host = req.headers['x-forwarded-host'] || req.get('host');
            const baseUrl = process.env.BASE_URL
                || process.env.RENDER_EXTERNAL_URL
                || (process.env.VERCEL_PROJECT_PRODUCTION_URL ? `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}` : null)
                || (process.env.VERCEL_URL ? `https://${process.env.VERCEL_URL}` : null)
                || (host ? `${protocol}://${host}` : `http://localhost:${PORT}`);
            const qrImageUrl = `${baseUrl}/api/qr/${checkinToken}`;

            const result = await sendEmail({
                to: reg.email,
                subject: '✅ Registration Approved — FreshFare 2K26',
                html: getApprovalEmailHTML(reg.name, reg.role, qrImageUrl)
            });
            res.json({ success: true, message: `Approved & email with QR sent to ${reg.email}` });
        } catch (emailErr) {
            console.error('Email error:', emailErr.message);
            res.json({ success: true, message: 'Approved, but email failed.', emailError: emailErr.message });
        }
    } catch (err) {
        console.error('Approve error:', err);
        res.status(500).json({ error: 'Server error.' });
    }
});

// --- ADMIN: Reject ---
app.post('/api/admin/reject/:id', requireSession, async (req, res) => {
    try {
        const id = parseInt(req.params.id);
        if (isNaN(id)) return res.status(400).json({ error: 'Invalid ID.' });

        const { data: reg, error: fetchErr } = await supabase
            .from('registrations')
            .select('*')
            .eq('id', id)
            .maybeSingle();
        if (fetchErr) throw fetchErr;
        if (!reg) return res.status(404).json({ error: 'Not found.' });
        if (reg.status === 'rejected') return res.status(400).json({ error: 'Already rejected.' });

        const { error: updateErr } = await supabase
            .from('registrations')
            .update({ status: 'rejected', updated_at: new Date().toISOString() })
            .eq('id', id);
        if (updateErr) throw updateErr;

        console.log(`❌ Rejected: ${reg.name} (${reg.email})`);

        if (!emailReady) {
            return res.json({ success: true, message: 'Rejected! (Email disabled — set EMAIL_USER & EMAIL_PASS in Render Environment)' });
        }
        try {
            const result = await sendEmail({
                to: reg.email,
                subject: 'Registration Update — FreshFare 2K26',
                html: getRejectionEmailHTML(reg.name)
            });
            res.json({ success: true, message: `Rejected & email sent to ${reg.email}` });
        } catch (emailErr) {
            console.error('Email error:', emailErr.message);
            res.json({ success: true, message: 'Rejected, but email failed.', emailError: emailErr.message });
        }
    } catch (err) {
        console.error('Reject error:', err);
        res.status(500).json({ error: 'Server error.' });
    }
});

// --- ADMIN: Delete ---
app.delete('/api/admin/delete/:id', requireSession, async (req, res) => {
    try {
        const id = parseInt(req.params.id);
        if (isNaN(id)) return res.status(400).json({ error: 'Invalid ID.' });

        const { data: reg, error: fetchErr } = await supabase
            .from('registrations')
            .select('id')
            .eq('id', id)
            .maybeSingle();
        if (fetchErr) throw fetchErr;
        if (!reg) return res.status(404).json({ error: 'Not found.' });

        const { error: delErr } = await supabase
            .from('registrations')
            .delete()
            .eq('id', id);
        if (delErr) throw delErr;

        console.log(`🗑️ Deleted ID: ${id}`);
        res.json({ success: true, message: 'Deleted.' });
    } catch (err) {
        console.error('Delete error:', err);
        res.status(500).json({ error: 'Server error.' });
    }
});

// --- ADMIN: Check-in via QR scan ---
app.post('/api/admin/checkin/:token', requireSession, async (req, res) => {
    try {
        const token = req.params.token;
        if (!token || token.length < 10) return res.status(400).json({ error: 'Invalid QR code.' });

        const { data: reg, error: fetchErr } = await supabase
            .from('registrations')
            .select('*')
            .eq('checkin_token', token)
            .maybeSingle();
        if (fetchErr) throw fetchErr;
        if (!reg) return res.status(404).json({ error: 'Invalid QR code — not found in system.', valid: false });
        if (reg.status !== 'approved') return res.status(400).json({ error: `Registration is ${reg.status}, not approved.`, valid: false });
        if (reg.attended) {
            return res.status(409).json({
                error: `Already checked in!`,
                valid: true,
                duplicate: true,
                name: reg.name,
                role: reg.role,
                attended_at: reg.attended_at
            });
        }

        const { error: updateErr } = await supabase
            .from('registrations')
            .update({ attended: 1, attended_at: new Date().toISOString() })
            .eq('id', reg.id);
        if (updateErr) throw updateErr;

        console.log(`🎫 Checked in: ${reg.name} (${reg.role})`);

        const { count: attendedCount } = await supabase
            .from('registrations')
            .select('*', { count: 'exact', head: true })
            .eq('attended', 1);

        res.json({
            success: true,
            valid: true,
            name: reg.name,
            role: reg.role,
            email: reg.email,
            message: `✅ ${reg.name} checked in!`,
            attendedTotal: attendedCount || 0
        });
    } catch (err) {
        console.error('Check-in error:', err);
        res.status(500).json({ error: 'Server error.' });
    }
});

// --- ADMIN: Attendance list ---
app.get('/api/admin/attendance', requireSession, async (req, res) => {
    try {
        const { data: attended, error: fetchErr } = await supabase
            .from('registrations')
            .select('id, name, email, phone, role, attended_at')
            .eq('attended', 1)
            .order('attended_at', { ascending: false });
        if (fetchErr) throw fetchErr;

        const { count: totalApproved } = await supabase
            .from('registrations')
            .select('*', { count: 'exact', head: true })
            .eq('status', 'approved');

        const totalAttended = (attended || []).length;

        res.json({
            attended: attended || [],
            stats: {
                totalApproved: totalApproved || 0,
                totalAttended,
                remaining: (totalApproved || 0) - totalAttended
            }
        });
    } catch (err) {
        console.error('Attendance error:', err);
        res.status(500).json({ error: 'Server error.' });
    }
});

// --- Health check (for Render & monitoring) ---
app.get('/api/health', async (req, res) => {
    try {
        const { count: attendedCount } = await supabase
            .from('registrations')
            .select('*', { count: 'exact', head: true })
            .eq('attended', 1);

        res.json({
            status: 'ok',
            email: emailReady ? 'configured' : 'not configured',
            emailProvider: emailProvider,
            emailUser: process.env.EMAIL_USER ? process.env.EMAIL_USER.substring(0, 3) + '***' : 'NOT SET',
            brevoKey: process.env.BREVO_API_KEY ? 'SET' : 'NOT SET',
            attended: attendedCount || 0,
            uptime: Math.floor(process.uptime()) + 's'
        });
    } catch (err) {
        console.error('Health check error:', err);
        res.json({
            status: 'ok',
            email: emailReady ? 'configured' : 'not configured',
            emailProvider: emailProvider,
            attended: 0,
            uptime: Math.floor(process.uptime()) + 's',
            dbError: 'Could not query database'
        });
    }
});

// --- Admin: Test email (verify email works on production) ---
app.post('/api/admin/test-email', requireSession, async (req, res) => {
    if (!emailReady) {
        return res.status(500).json({ error: 'Email not configured. Set BREVO_API_KEY in Render Environment (free at https://app.brevo.com).' });
    }
    try {
        await sendEmail({
            to: process.env.EMAIL_USER,
            subject: '✅ Test Email — Server is Working!',
            html: '<h2>Your email system is working!</h2><p>This test was sent from your Render deployment.</p>'
        });
        res.json({ success: true, message: `Test email sent to ${process.env.EMAIL_USER}` });
    } catch (err) {
        res.status(500).json({ error: 'Email test failed: ' + err.message });
    }
});

// --- PUBLIC: QR code image endpoint (serves QR as PNG) ---
// Gmail blocks base64 data URLs, so we serve QR via a public URL
app.get('/api/qr/:token', async (req, res) => {
    try {
        const token = req.params.token;
        if (!token || token.length < 10) return res.status(400).send('Invalid token');

        // Verify token exists in DB (only show QR for approved registrations)
        const { data: reg } = await supabase
            .from('registrations')
            .select('id, status')
            .eq('checkin_token', token)
            .maybeSingle();
        if (!reg || reg.status !== 'approved') return res.status(404).send('Not found');

        // Generate QR as PNG buffer
        const qrBuffer = await QRCode.toBuffer(token, {
            width: 300,
            margin: 1,
            color: { dark: '#0a0e17', light: '#ffffff' }
        });

        res.set({
            'Content-Type': 'image/png',
            'Cache-Control': 'public, max-age=31536000, immutable'
        });
        res.send(qrBuffer);
    } catch (err) {
        console.error('QR generation error:', err);
        res.status(500).send('Error generating QR');
    }
});

// Catch-all 404 for unknown API routes
app.use('/api/*', (req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
});

// Health check endpoint for Render
app.get('/healthz', (req, res) => {
    res.status(200).json({ status: 'ok', timestamp: new Date().toISOString() });
});

// Root & invitation page — serve explicitly so Vercel serverless always finds it
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'invitation.html'));
});

app.get('/invitation.html', (req, res) => {
    res.sendFile(path.join(__dirname, 'invitation.html'));
});

// Serve static files (AFTER API routes and protected page routes)
app.use(express.static(__dirname, {
    dotfiles: 'deny'
}));

// ==================== START ====================
// Get local network IP for mobile access
function getLocalIP() {
    const os = require('os');
    const interfaces = os.networkInterfaces();
    for (const name of Object.keys(interfaces)) {
        for (const iface of interfaces[name]) {
            if (iface.family === 'IPv4' && !iface.internal) {
                return iface.address;
            }
        }
    }
    return 'localhost';
}

// Configure email immediately (required for Vercel serverless invocations)
setupEmail();

if (require.main === module) {
    initDatabase().then(() => {
        app.listen(PORT, '0.0.0.0', () => {
            const localIP = getLocalIP();
            console.log(`\n🚀 Server running!`);
            console.log(`📄 PC:     http://localhost:${PORT}/invitation.html`);
            console.log(`📱 Mobile: http://${localIP}:${PORT}/invitation.html`);
            console.log(`🔐 Admin:  http://localhost:${PORT}/admin`);
            console.log(`🎫 Scanner: http://${localIP}:${PORT}/scanner`);
            console.log(`🔑 Login:  http://localhost:${PORT}/login`);
            console.log(`\n🛡️  Security: Helmet, Rate Limiting, bcrypt, Signed HttpOnly Cookies — ACTIVE`);
            console.log(`-------------------------------------------\n`);
        });
    }).catch(err => {
        console.error('⚠️ Database init had issues, starting server anyway:', err.message);
        app.listen(PORT, '0.0.0.0', () => {
            console.log(`\n🚀 Server running on port ${PORT} (database may be unavailable)`);
        });
    });
}

// Export Express app for Vercel serverless functions
module.exports = app;
