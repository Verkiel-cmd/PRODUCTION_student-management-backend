import express from 'express';
import mysql from 'mysql2';
import cors from 'cors';
import bcrypt from 'bcrypt';
import rateLimit from 'express-rate-limit';
import session from 'express-session';
import MySQLSession from 'express-mysql-session';
import { OAuth2Client } from 'google-auth-library';
import nodemailer from 'nodemailer';
import { randomUUID } from 'crypto';
import dotenv from 'dotenv';
import { randomBytes, timingSafeEqual } from 'crypto';
import xss from 'xss';
import helmet from 'helmet';
//import config from './config.js';
import { fileURLToPath } from 'url';
import path from 'path';
//import multer from 'multer';
import { upload } from './cloudinary.js';
import { requireAdmin, requireSuperAdmin, requireLogin } from './filerole-middleware.js';
import fs from 'fs';
//import { attempt } from 'lodash';
// import { body, validationResult } from 'express-validator';  // ← uncomment when adding validation to CRUD routes

// ─── express-validator ────────────────────────────────────────────
// body()        → Defines validation rules for each request field
//                   e.g. body('email').isEmail() checks if email is valid
//                   Internally uses StandardValidation (don't import it directly)
//
// validationResult() → Collects all errors after body() checks run
//                       Returns an object with .isEmpty() and .array()
//
// USAGE FLOW (example for POST /students):
//   app.post('/students',
//       body('name').notEmpty().withMessage('Name is required'),
//       body('email').isEmail().withMessage('Invalid email'),
//       (req, res) => {
//           const errors = validationResult(req);
//           if (!errors.isEmpty()) {
//               return res.status(400).json({ errors: errors.array() });
//           }
//           // All valid — proceed to save to DB
//       }
//   );
//
// NOTE: Do NOT import StandardValidation — it is an internal class
//       used by body() behind the scenes. Importing it directly
//       may break when express-validator updates.
// ──────────────────────────────────────────────────────────────────
// import { body, validationResult } from 'express-validator';



// ─────────────────────────────────────────────────────────────────────
// ─── Security Headers & CORS Preflight Middleware ────────────────────
// ─────────────────────────────────────────────────────────────────────
// This middleware runs on EVERY incoming request (before routes) and
// attaches security-related HTTP response headers. It acts as the
// first line of defense against common web vulnerabilities.
//
// 1. CONTENT SECURITY POLICY (CSP)
//    Restricts which resources the browser is allowed to load/execute.
//    Prevents XSS (Cross-Site Scripting) and data-injection attacks.
//
//    • default-src 'self'
//      Fallback: only allow resources from this server's own origin.
//
//    • script-src 'self' https://accounts.google.com https://apis.google.com
//      Allow JavaScript from:
//        - 'self'               → your own backend/static files
//        - accounts.google.com  → Google Sign-In popup/redirect scripts
//        - apis.google.com      → Google API client library (gapi)
//
//    • frame-src https://accounts.google.com
//      Allow the Google OAuth consent screen to be embedded in an iframe
//      (Google uses this during the sign-in flow).
//
//    • connect-src 'self' https://accounts.google.com https://oauth2.googleapis.com
//      Allow XHR/fetch/WebSocket connections to:
//        - 'self'                   → your own API endpoints
//        - accounts.google.com      → token info / OpenID Connect
//        - oauth2.googleapis.com    → OAuth2 token exchange endpoint
//          (used when exchanging authorization code for access token)
//
// 2. ACCESS-CONTROL (CORS) HEADERS
//    • Access-Control-Allow-Origin → only the deployed Netlify frontend
//      can make credentialed (cookie-bearing) requests to this API.
//    • Access-Control-Allow-Credentials → tells the browser it's OK to
//      include cookies/auth headers in cross-origin requests from the
//      allowed origin above.
//
//    NOTE: The full CORS configuration (preflight handling, allowed
//    methods, allowed headers) is handled by the `cors` middleware
//    below (line 67). These headers here serve as an additional
//    explicit safeguard.
//
// 3. X-CONTENT-TYPE-OPTIONS: nosniff
//    Prevents the browser from MIME-sniffing a response away from the
//    declared Content-Type. Stops the browser from treating a
//    text/html response as an executable script, for example.
//
// 4. X-FRAME-OPTIONS: SAMEORIGIN
//    Prevents the page from being embedded in an <iframe> on a
//    different origin, blocking clickjacking attacks. Same-origin
//    iframes are allowed (needed for Google OAuth popup flow).
//
// 5. X-XSS-PROTECTION: 1; mode=block
//    Enables the browser's legacy XSS auditor (Chrome, Edge, Safari).
//    When a suspected reflected XSS attack is detected, the browser
//    will block the entire page instead of just sanitizing the payload.
//    Note: Modern browsers are phasing this out in favor of CSP, but
//    it still provides a defense-in-depth layer for older browsers.
//
// 6. COOP / COEP (commented out)
//    Cross-Origin-Opener-Policy and Cross-Origin-Embedder-Policy are
//    disabled because they break Google OAuth popups (the popup opens
//    a cross-origin window, and COOP 'same-origin' would sever the
//    reference). Enable these only if you don't use cross-origin
//    popups or if you can set COOP to 'unsafe-allow-outgoing' instead.
//
// ─────────────────────────────────────────────────────────────────────

dotenv.config();

const app = express();

app.use((req, res, next) => {
  res.setHeader('Content-Security-Policy', 
    "default-src 'self'; " +
    "script-src 'self' https://accounts.google.com https://apis.google.com; " +
    "frame-src https://accounts.google.com; " +
    "connect-src 'self' https://accounts.google.com https://oauth2.googleapis.com;" 
  );
  
  res.setHeader('Access-Control-Allow-Origin', 'https://student-management-st.netlify.app');
  res.setHeader('Access-Control-Allow-Credentials', 'true');

  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN'); // Allow iframes from same origin
  res.setHeader('X-XSS-Protection', '1; mode=block');

  // res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  // res.setHeader('Cross-Origin-Embedder-Policy', 'require-corp'); 

  next();
});

// CORS Configuration
app.use(cors({
    origin: (origin, callback) => {
        const allowedOrigins = [
            'https://student-management-st.netlify.app',
        ];
        console.log('Allowed Origins:', allowedOrigins); // Debug log
        console.log('Request Origin:', origin); // Debug log
        if (!origin || allowedOrigins.includes(origin)) {
            callback(null, true);
        } else {
            console.error(`CORS blocked for origin: ${origin}`);
            callback(new Error('Not allowed by CORS'));
        }
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-API-Key', 'X-CSRF-Token', 'Idempotency-Key'],
    optionsSuccessStatus: 204 // Handle preflight OPTIONS requests
}));

app.use(express.json());


/* ─── Basic XSS input sanitation ─────────────────────────────────────── */
// Strips HTML tags/control characters from all incoming string values.
// React still escapes on output; this is defense-in-depth for stored data.

function stripHtml(value) {
    return typeof value === 'string' ? xss(value) : value;
}

function sanitizeDeep(input) {
    if (Array.isArray(input)) return input.map(sanitizeDeep);
    if (input && typeof input === 'object') {
        for (const key of Object.keys(input)) {
            input[key] = sanitizeDeep(input[key]);
        }
    }
    return stripHtml(input);
}

app.use((req, _res, next) => {
    req.body = sanitizeDeep(req.body);

    if (req.params && typeof req.params === 'object') {
        for (const k of Object.keys(req.params)) req.params[k] = sanitizeDeep(req.params[k]);
    }
    // req.query is read-only in Express 5 — mutate it, don't reassign it
    if (req.query && typeof req.query === 'object') {
        for (const k of Object.keys(req.query)) req.query[k] = sanitizeDeep(req.query[k]);
    }
    next();
});

// --- Multer config for profile picture uploads ---
//const __filename = fileURLToPath(import.meta.url);
//const __dirname = path.dirname(__filename);

//const storage = multer.diskStorage({
    //destination: (req, file, cb) => cb(null, path.join(__dirname, 'uploads')),
    //filename: (req, file, cb) => {
        //const ext = path.extname(file.originalname);
        //cb(null, `user-${req.session.userId}-${Date.now()}${ext}`);
    //}
//});

//UNUSED ELEMENTS

//const upload = multer({
    //storage,
    //limits: { fileSize: 3 * 1024 * 1024 },
    //fileFilter: (req, file, cb) => {
        //const allowed = ['image/jpeg', 'image/png', 'image/webp'];
        //cb(null, allowed.includes(file.mimetype));
    //}
//});

//app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// --- Middleware ---
app.use(helmet({
    contentSecurityPolicy: false,      // keep your custom CSP from line 127
    crossOriginOpenerPolicy: false,    // keep Google OAuth popup working
    crossOriginResourcePolicy: false   // avoid blocking cross-origin assets
}));

app.use(helmet());























// --- TiDB startup create the application database before opening app connections
const dbName = process.env.DB_NAME;

if (!dbName || !/^[A-Za-z0-9_]+$/.test(dbName)) {
    throw new Error('DB_NAME must contain only letters, numbers, and underscores');
}

const connectionOptions = {
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    port: Number(process.env.MYSQLPORT),
    ssl: { 
        minVersion: 'TLSv1.2'
    }
};

// Connect without selecting a database, then create it if needed.
const bootstrapDb = mysql.createConnection(connectionOptions).promise();
try {
    await bootstrapDb.query(`CREATE DATABASE IF NOT EXISTS \`${dbName}\``);
} finally {
    await bootstrapDb.end();
}


// --- MySQL Connection ---
const db = mysql.createPool({
    ...connectionOptions,
    database: dbName,
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});
const dbPromise = db.promise();

// --- Session Store ---
const MySQLStore = MySQLSession(session);
const sessionStore = new MySQLStore({
    clearExpired: true,
    checkExpirationInterval: 900000,
    expiration: 86400000
}, db);

// Add this line BEFORE app.use(session(...))
app.set('trust proxy', 1);

app.use(session({
    name: 'user_sid',
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    store: sessionStore,
    cookie: {
        secure: process.env.NODE_ENV === 'production',
        httpOnly: true,
        sameSite: 'none',
        maxAge: 1000 * 60 * 60 * 24
    }
}));

const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 50,
    message: { error: 'Too many requests, please try again later.'},
    standardHeaders: true,
    legacyHeaders: false,
});


/* ─── CSRF protection (session-bound double-submit token) ─────────────── */

// Issues a token tied to the current session and stores it server-side.
// The frontend helper src/Security/csrf.js already calls this endpoint.
app.get('/csrf-token', (req, res) => {
    if (!req.session.csrfToken) {
        req.session.csrfToken = randomBytes(32).toString('hex');
    }
    res.json({ csrfToken: req.session.csrfToken });
});

// These public/auth endpoints are called with plain axios (no CSRF header)
// and run before a session exists, so they are exempt.
const CSRF_EXEMPT = new Set([
    '/', '/register', '/login', '/google-login', '/logout',
    '/session', '/check-username', '/auth/validate',
    '/send-otp', '/verify-otp', '/reset-password',
    '/csrf-token', '/notification', '/api/user-details'
]);

function verifyCsrf(req, res, next) {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
    if (CSRF_EXEMPT.has(req.path)) return next();

    const supplied = req.get('X-CSRF-Token');
    const expected = req.session?.csrfToken;

    if (!supplied || !expected) {
        return res.status(403).json({ success: false, message: 'CSRF token missing' });
    }

    const a = Buffer.from(supplied);
    const b = Buffer.from(expected);
    if (a.length !== b.length || !timingSafeEqual(a, b)) {
        return res.status(403).json({ success: false, message: 'Invalid CSRF token' });
    }

    next();
}

app.use(verifyCsrf);


/* ------------------------------------------------
   ⚠️  CORE SYSTEM LOGIC ⚠️
   This block handles critical state management.
   Unauthorized changes will cause immediate system failure.
   ------------------------------------------------ */

// Create users table if not exists "Frontlog"
const createUserTableQuery = `
CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(50) UNIQUE NOT NULL,
  email VARCHAR(100) UNIQUE NOT NULL,
  password VARCHAR(255) NOT NULL,
  profile_picture VARCHAR(500) DEFAULT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)`;

await dbPromise.query(createUserTableQuery);

const configuredSuperAdminEmail =
    process.env.INITIAL_ADMIN_EMAIL?.trim().toLowerCase();

async function promoteConfiguredSuperAdmin(userId, email) {
    if (
        !configuredSuperAdminEmail ||
        !email ||
        email.trim().toLowerCase() !== configuredSuperAdminEmail
    ) {
        return false;
    }

    await dbPromise.query(
        'UPDATE users SET role = \'admin\', invited_by = NULL WHERE id = ?',
        [userId]
    );

    return true;
}


//profile_picture column if it doesn't exist
// AFTER:
db.query('ALTER TABLE users ADD COLUMN profile_picture VARCHAR(500) DEFAULT NULL', (err) => {
    if (err && err.code !== 'ER_DUP_FIELDNAME') console.error('Error adding profile_picture column:', err);
});




// Create studentawt table if not exists "ListStud"
const createStudentawtTableQuery = `
CREATE TABLE IF NOT EXISTS studentawt (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(100) NOT NULL,
  email VARCHAR(100) NOT NULL,
  phone VARCHAR(20) NOT NULL,
  address VARCHAR(255) NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)`;


db.query(createStudentawtTableQuery, (err) => {
    if (err) console.error('Error creating studentawt table:', err);
});

// Create classkern table if not exists "Classes"
const createClasskernTableQuery = `
CREATE TABLE IF NOT EXISTS classkern (
  classid INT AUTO_INCREMENT PRIMARY KEY,
  classname VARCHAR(100) NOT NULL,
  classteacher VARCHAR(100) NOT NULL,
  studentlimit INT NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)`;


db.query(createClasskernTableQuery, (err) => {
    if (err) console.error('Error creating classkern table:', err);
});



// ──────────────── PERMANENT: Ensure first admin exists ────────────────
async function ensureFirstAdmin() {
    if (!configuredSuperAdminEmail) {
        console.error('INITIAL_ADMIN_EMAIL is not set');
        return;
    }

    const [users] = await dbPromise.query(
        'SELECT id, email FROM users WHERE LOWER(email) = ? LIMIT 1',
        [configuredSuperAdminEmail]
    );

    if (users.length === 0) {
        console.log(`No user found with email: ${configuredSuperAdminEmail}`);
        return;
    }

    await promoteConfiguredSuperAdmin(users[0].id, users[0].email);
    console.log(`Configured superadmin ensured: ${users[0].email}`);
}

async function ensureRoleSchema() {
    const columnMigrations = [
        'ALTER TABLE users ADD COLUMN role ENUM(\'user\',\'admin\') NOT NULL DEFAULT \'user\'',
        'ALTER TABLE users ADD COLUMN invited_by INT NULL DEFAULT NULL'
    ];

    for (const migration of columnMigrations) {
        try {
            await dbPromise.query(migration);
        } catch (error) {
            if (error.code !== 'ER_DUP_FIELDNAME') {
                throw error;
            }
        }
    }

    try {
        await dbPromise.query(
            'ALTER TABLE users ADD CONSTRAINT fk_invited_by FOREIGN KEY (invited_by) REFERENCES users(id) ON DELETE SET NULL'
        );
    } catch (error) {
        if (
            error.code === 'ER_FK_DUP_NAME' ||
            error.code === 'ER_DUP_KEYNAME'
        ) {
            return;
        }

        if (error.code === 'ER_CANNOT_ADD_FOREIGN') {
            console.error('Could not add fk_invited_by:', error.message);
            return;
        }

        throw error;
    }
}

await ensureRoleSchema();
await ensureFirstAdmin();




// ──────────────── SUPER ADMIN PANEL ENDPOINTS ────────────────

// GET /super-admin/admins - List all admins with inviter info
app.get('/super-admin/admins', requireSuperAdmin, async (req, res) => {
    const requesterId = req.session.userId;
    
    // Verify super admin
    const [requester] = await dbPromise.query('SELECT invited_by FROM users WHERE id = ?', [requesterId]);
    if (requester[0]?.invited_by) {
        return res.status(403).json({ success: false, message: 'Super admin only' });
    }
    
    try {
        const [admins] = await dbPromise.query(`
            SELECT 
                u.id, u.username, u.email, u.role, u.created_at,
                inviter.username as invited_by_username,
                inviter.email as invited_by_email
            FROM users u
            LEFT JOIN users inviter ON u.invited_by = inviter.id
            WHERE u.role = 'admin'
            ORDER BY u.created_at DESC
        `);
        
        res.json({ success: true, admins });
    } catch (e) {
        console.error('List admins error:', e);
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// POST /super-admin/revoke/:id - Revoke admin status (super admin only)
app.post('/super-admin/revoke/:id', requireSuperAdmin, async (req, res) => {
    const requesterId = req.session.userId;
    const targetId = parseInt(req.params.id);
    
    // Verify super admin
    const [requester] = await dbPromise.query('SELECT invited_by FROM users WHERE id = ?', [requesterId]);
    if (requester[0]?.invited_by) {
        return res.status(403).json({ success: false, message: 'Super admin only' });
    }
    
    // Prevent self-revoke
    if (targetId === requesterId) {
        return res.status(400).json({ success: false, message: 'Cannot revoke yourself' });
    }
    
    // Verify target is sub-admin (invited by requester)
    const [target] = await dbPromise.query('SELECT invited_by FROM users WHERE id = ? AND role = \'admin\'', [targetId]);
    if (!target.length) {
        return res.status(404).json({ 
            success: false, 
            message: 'Admin not found' 
        });
    }
    if (target[0].invited_by !== requesterId) {
        return res.status(403).json({ 
            success: false, 
            message: 'Can only revoke admins you invited' 
        });
    }
    
    try {
        await dbPromise.query('UPDATE users SET role = "user", invited_by = NULL WHERE id = ?', [targetId]);
        res.json({ 
            success: true, 
            message: 'Admin revoked successfully' 
        });
    } catch (e) {
        console.error('Revoke admin error:', e);
        res.status(500).json({ 
            success: false, 
            message: 'Server error' 
        });
    }
});

// ────────────────────────────────────────────────────────────





/* ------------------------------------------------
   ⚠️  CORE SYSTEM LOGIC ⚠️
   This block handles critical state management.
   Unauthorized changes will cause immediate system failure.
   ================================================ */

app.post('/admin/invite', requireSuperAdmin, authLimiter, async (req, res) => {
    const { username, email, password } = req.body;
    const inviterId = req.session.userId; // Current admin's ID
    
    // Check if inviter is SUPER ADMIN (first admin or has no inviter)
    const [inviter] = await dbPromise.query('SELECT invited_by FROM users WHERE id = ?', [inviterId]);
    const isSuperAdmin = !inviter[0]?.invited_by; // No inviter = super admin
    
    if (!isSuperAdmin) {
        return res.status(403).json({ 
            success: false, 
            message: 'Only super admin can invite new admins' 
        });
    }

    
    
    // ... rest of validation (same as before)
    if (!username?.trim() || !email?.trim() || !password) {
    
        return res.status(400).json({ 
            success: false, 
            message: 'All fields required' 
        });
    }

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
        return res.status(400).json({ 
            success:false, 
            message:'Invalid email' 
    });

    if (password.length < 8) {

        return res.status(400).json({ 
            success: false, 
            message: 'Password must be at least 8 characters' 
        });
    }

    if (!/[A-Z]/.test(password) || !/[a-z]/.test(password) ||
        !/[0-9]/.test(password) || !/[^A-Za-z0-9]/.test(password))
        return res.status(400).json({ 
            success:false, 
            message:'Password must contain upper, lower, number, and symbol' 
        });
    
    try {
        const [existing] = await dbPromise.query(
            'SELECT * FROM users WHERE LOWER(email) = LOWER(?) OR LOWER(username) = LOWER(?)',
            [email, username]
        );
        if (existing.length) {
            const emailExists = existing.some(u => u.email.toLowerCase() === email.toLowerCase());
            return res.status(400).json({ 
                success: false, 
                message: emailExists ? 'Email already in use' : 'Username already taken' 
            });
        }
        
        const hashedPassword = await bcrypt.hash(password, 10);
        const [result] = await dbPromise.query(
            'INSERT INTO users (username, email, password, role, invited_by) VALUES (?, ?, ?, \'admin\', ?)',
            [username.trim(), email.trim().toLowerCase(), hashedPassword, inviterId]
        );
        
        res.status(201).json({
            success: true,
            message: 'Sub-admin invited successfully',
            admin: { 
                id: result.insertId, 
                username: username.trim(), 
                email: email.trim().toLowerCase(), 
                role: 'admin',
                invited_by: inviterId
            }
        });
    } catch (e) {
        console.error('Admin invite error:', e);
        res.status(500).json({ success: false, message: 'Server error' });
    }
});


//PROMOTION SUB ADMIN EXISTING USERS
app.post('/admin/promote', requireSuperAdmin, async (req, res) => {
    const {email} = req.body;
    const inviterId = req.session.userId;

    try {
        const [rows] = await dbPromise.query(
            'SELECT id, username, role FROM users WHERE LOWER(email) = LOWER(?)',
            [email]
        );
        if (rows.length === 0)
            return res.status(404).json({
        success:false, 
        message: 'No user with that email'
    });
    
    const user = rows[0];

    if (user.role !== 'user')
        return res.status(409).json({
        
        success:false,
        message: 'Already an admin or higher'
    });

    await dbPromise.query(
        'UPDATE users SET role=?, invited_by=? WHERE id=?',
        ['admin', inviterId, user.id]
    );

    res.status(200).json({
        success:true,
        message: 'Promoted Successfully',
        admin: {
            id: user.id,
            username: user.username,
            email,
            role: 'admin',
            invited_by:inviterId
        }
    });
} catch (e) {
    console.error(e);
    res.status(500).json({
        success:false,
        message:'Server error'
    });
}
});











/* ------------------------------------------------
   ⚠️  CORE SYSTEM LOGIC ⚠️
   This block handles critical state management.
   Unauthorized changes will cause immediate system failure.
   ================================================ */

// --- Root Route ---
app.get('/', (req, res) => {
    res.send('Welcome to the Student Management API!');
});















// Registration
app.post('/register', authLimiter, async (req, res) => {
    const { username, email, password } = req.body;
    try {
        const [existingUsers] = await dbPromise.query(
            'SELECT * FROM users WHERE LOWER(email) = LOWER(?) OR LOWER(username) = LOWER(?)',
            [email, username]
        );
        
if (existingUsers.length > 0) {
    const emailExists = existingUsers.some(u => u.email.toLowerCase() === email.toLowerCase());
    const usernameExists = existingUsers.some(u => u.username.toLowerCase() === username.toLowerCase());

    if (emailExists) return res.status(400).json({ 
        success: false, 
        message: 'Email already in use' 
    });
    
    if (usernameExists) return res.status(400).json({ 
        success: false, 
        message: 'Username already exists' 
    });
}
        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(password, salt);
        const [result] = await dbPromise.query(
            'INSERT INTO users (username, email, password) VALUES (?, ?, ?)',
            [username, email, hashedPassword]
        );

        await promoteConfiguredSuperAdmin(result.insertId, email);

        req.session.userId = result.insertId;
        req.session.username = username;
        req.session.email = email;
        console.log('Before save:', req.session);
        // Change: Use a Promise to wait for the session to save
        await new Promise((resolve, reject) => {
            req.session.save(err => {
                if (err) {
                    console.error('Session save error:', err);
                    return reject(err);
                }
                console.log('After save:', req.session);
                resolve();
            });
        });
        const [users] = await dbPromise.query('SELECT * FROM users WHERE id = ?', [result.insertId]);
        const newUser = users[0];
        res.status(201).json({
            success: true,
            message: 'User registered successfully',
            userId: newUser.id,
            username: newUser.username,
            email: newUser.email,
            role: newUser.role,
            redirectUrl: '/Student_lists/ListStud'
});
    } catch (error) {
        console.error('Registration error:', error);
        res.status(500).json({ success: false, message: 'Server error. Please try again later.' });
    }
});



// Login
app.post('/login', authLimiter, async (req, res) => {
    const { email, password } = req.body;
    try {
        const [users] = await dbPromise.query('SELECT * FROM users WHERE email = ?', [email]);
        if (users.length === 0) {
            return res.status(400).json({
                success: false,
                messageEmail: 'Invalid email',
                field: 'email'
            });
        }
        const user = users[0];

        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return res.status(400).json({
                success: false,
                messagePassword: 'Invalid password',
                field: 'password'
            });
        }

        const promoted = await promoteConfiguredSuperAdmin(user.id, user.email);

        req.session.userId = user.id;
        req.session.username = user.username;
        req.session.email = email;
        console.log('Before save:', req.session);
        // Change: Use a Promise to wait for the session to save
        await new Promise((resolve, reject) => {
            req.session.save(err => {
                if (err) {
                    console.error('Session save error:', err);
                    return reject(err);
                }
                console.log('After save:', req.session);
                resolve();
            });
        });
        res.json({
            success: true,
            message: 'Login successful',
            userId: user.id,
            username: user.username,
            role: promoted ? 'admin' : user.role,
            redirectUrl: '/Student_lists/ListStud'
        });
    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ success: false, message: 'Server error. Please try again later.' });
    }
});
/* ------------------------------------------------
   ⚠️  CORE SYSTEM LOGIC ⚠️
   This block handles authenticated state management.
   Unauthorized changes will cause immediate system failure.
   ------------------------------------------------ */

/*app.get('/auth/validate', (req, res) => {
    console.log('Session in /auth/validate:', req.session);
    if (req.session && req.session.userId) {
        return res.status(200).json({
            authenticated: true,
            user: {
                id: req.session.userId,
                username: req.session.username,
                email: req.session.email
            }
        });
    } else {
        return res.status(200).json({ authenticated: false });
    }
});*/

app.get('/auth/validate', async (req, res) => {
    if (!req.session?.userId) return res.json({ 
        authenticated: false, 
        user: null 
    });
    const [rows] = await dbPromise.query(
        'SELECT id, username, email, role FROM users WHERE id = ?', [req.session.userId]);
    if (!rows.length) return res.json({ 
        authenticated: false, 
        user: null 
    });

    const promoted = await promoteConfiguredSuperAdmin(
    rows[0].id,
    rows[0].email
    );

    if (promoted) {
    rows[0].role = 'admin';

    }

    res.json({ 
        authenticated: true, user: rows[0] 
    });
});

/* ------------------------------------------------
   ⚠️  CORE SYSTEM LOGIC ⚠️
   This block handles authenticated state management.
   Unauthorized changes will cause immediate system failure.
   ------------------------------------------------ */

// Logout
app.post('/logout', (req, res) => {
    req.session.destroy((err) => {
        if (err) return res.status(500).json({ error: "Logout failed" });
        res.clearCookie('user_sid', {
            sameSite: 'none',
            secure: process.env.NODE_ENV === 'production'
        });
        res.json({ message: "Logout successful" });
    });
});

// Google Sign-In
app.post('/google-login', async (req, res) => {
    console.log('Handling /google-login POST');
    const { token } = req.body;
    
    if (!token) {
        return res.status(400).json({
            success: false,
            message: 'No token provided'
        });
    }

    try {
        const client = new OAuth2Client(process.env.GOOGLE_CLIENT_ID);
        const ticket = await client.verifyIdToken({
            idToken: token,
            audience: process.env.GOOGLE_CLIENT_ID,
        });
        const payload = ticket.getPayload();
        
        if (!payload.email) {
            return res.status(400).json({
                success: false,
                message: 'Email not provided by Google'
            });
        }

        const email = payload.email;
        const name = payload.name || email.split('@')[0];
        const picture = payload.picture || null;

        try {
            // Check if user exists
            const [users] = await dbPromise.query('SELECT * FROM users WHERE email = ?', [email]);
            
            if (users.length === 0) {
                // Create new user with a generated username
                const username = name.replace(/[^a-zA-Z0-9]/g, '').toLowerCase();
                const [result] = await dbPromise.query(
                    'INSERT INTO users (username, email, password) VALUES (?, ?, ?)',
                    [username, email, '']
                );

                const promoted = await promoteConfiguredSuperAdmin(result.insertId, email);

                // Set up session
                req.session.userId = result.insertId;
                req.session.username = username;
                req.session.email = email;
                
                await new Promise((resolve, reject) => {
                    req.session.save(err => {
                        if (err) reject(err);
                        else resolve();
                    });
                });

                return res.status(200).json({
                    success: true,
                    message: 'Google login successful',
                    userId: result.insertId,
                    username: username,
                    email: email,
                    role: promoted ? 'admin' : 'user',
                    picture: picture,
                    redirectUrl: '/Student_lists/ListStud'
                });

            } else {
                // Existing user - set up session
                const user = users[0];
                const promoted = await promoteConfiguredSuperAdmin(user.id, user.email);
                req.session.userId = user.id;
                req.session.username = user.username;
                
                await new Promise((resolve, reject) => {
                    req.session.save(err => {
                        if (err) reject(err);
                        else resolve();
                    });
                });

                return res.status(200).json({
                    success: true,
                    message: 'Google login successful',
                    userId: user.id,
                    username: user.username,
                    email: user.email,
                    role: promoted ? 'admin' : user.role,
                    picture: picture,
                    redirectUrl: '/Student_lists/ListStud'
                });
            }
        } catch (dbError) {
            console.error('Database error during Google login:', dbError);
            return res.status(500).json({ 
                success: false, 
                message: 'Database error during login',
                error: process.env.NODE_ENV === 'development' ? dbError.message : undefined
            });
        }
    } catch (error) {
        console.error('Google token verification error:', error);
        return res.status(401).json({ 
            success: false,
            message: 'Invalid Google token',
            error: process.env.NODE_ENV === 'development' ? error.message : undefined
        });
    }
});




// Session info
app.get('/session', (req, res) => {
    if (req.session.username) {
        res.json({ username: req.session.username });
    } else {
        res.status(401).json({ message: 'Not logged in' });
    }
});







// Check username
app.post('/check-username', async (req, res) => {
    const { username } = req.body;
    try {
        const [existingUsers] = await dbPromise.query(
            'SELECT * FROM users WHERE username = ?',
            [username]
        );
        if (existingUsers.length > 0) {
            return res.json({ exists: true });
        } else {
            return res.json({ exists: false });
        }
    } catch (error) {
        res.status(500).json({ exists: false, message: 'Server error' });
    }
});








// PUT /update-username
app.put('/update-username', async (req, res) => {
    if (!req.session || !req.session.userId) {
        return res.status(401).json({ 
            success: false, 
            message: 'Unauthorized' 
        });
    }
    const { username } = req.body;
    if (!username || username.trim().length < 3) {
        return res.status(400).json({ 
            success: false, 
            message: 'Username must be at least 3 characters' 
        });
    }
    try {
        const [existing] = await dbPromise.query(
            'SELECT id FROM users WHERE username = ? AND id != ?',
            [username.trim(), req.session.userId]
        );
        if (existing.length > 0) {
            return res.status(409).json({ 
                success: false, 
                message: 'Username already taken' 
            });
        }
        await dbPromise.query('UPDATE users SET username = ? WHERE id = ?', [username.trim(), req.session.userId]);

        req.session.username = username.trim();
        await new Promise((resolve, reject) => {
            req.session.save(err => (err ? reject(err) : resolve ()));
        })
        res.json({ 
            success: true, 
            message: 'Username updated' 
        });

    } catch (error) {
        console.error('Username update error:', error);
        res.status(500).json({ 
            success: false, 
            message: 'Server error' 
        });
    }
});

// POST /upload-profile-picture
app.post('/upload-profile-picture', upload.single('profilePicture'), async (req, res) => {
    if (!req.session || !req.session.userId) {
        return res.status(401).json({ 
            success: false, 
            message: 'Unauthorized' });
    }
    if (!req.file) {
        return res.status(400).json({ 
            success: false, 
            message: 'No file uploaded' 
        });
    }
    try {
        const pictureUrl = req.file.path;
        await dbPromise.query('UPDATE users SET profile_picture = ? WHERE id = ?', [pictureUrl, req.session.userId]);
        res.json({ success: true, message: 'Profile picture updated', pictureUrl });
    } catch (error) {
        console.error('Picture upload error:', error);
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// ===================
// FORGOT PASSWORD / OTP ROUTES
// ===================

// ─── OTP STORAGE ──────────────────────────────────────────────────
// try {
    //
    // ─── VARIABLES USED IN THIS BLOCK ──────────────────────────────
    // otpStorage   → in-memory Map (line 495), stores OTPs and reset tokens
    //                populated by /send-otp, modified by /verify-otp
    // email        → req.body.email, the user's email from the frontend form
    // resetToken   → req.body.resetToken, UUID string returned by /verify-otp
    // stored       → the object inside otpStorage[email], contains { resetToken, expires }
    // dbPromise    → mysql2 promise wrapper (line 83), lets us use async/await with MySQL
    // users        → array of matching rows from the "users" table in MySQL
    // bcrypt       → password hashing library (line 4), same one used in /register (line ~144)
    // newPassword  → req.body.newPassword, the plaintext password from the frontend form
    // hashedPassword → bcrypt-hashed version of newPassword (never stored as plain text)
    // ────────────────────────────────────────────────────────────────

    // Get the stored object for this email from the Map
    // otpStorage is: Map { "alice@mail.com" → { resetToken: "uuid", expires: timestamp } }
    //const stored = otpStorage.get(email);

    // CHECK 1: Does resetToken exist?
    // /verify-otp only puts resetToken in after OTP passes
    // No resetToken = user skipped OTP verification = block
    //if (stored?.resetToken) {

        // CHECK 2: Does the resetToken match?
        // /verify-otp generated it with crypto.randomUUID()
        // Frontend received it, is sending it back in req.body.resetToken
        // Mismatch = forged request = block
        //if (stored.resetToken !== resetToken) {
            //return res.status(403).json({ success: false, message: 'Invalid reset token' });
        //}

        // CHECK 3: Has it expired? (5 min window set by /verify-otp)
        // stored.expires = timestamp set in /verify-otp
        // Date.now() = current time in milliseconds
        // If current time > expiry → too late → delete and block
        //if (stored.expires < Date.now()) {
            //otpStorage.delete(email); // wipe { resetToken, expires } from the Map
            //return res.status(403).json({ success: false, message: 'Reset token expired. Please try again, were sorry.' });
        //}

        // ALL PASSED — now actually reset the password

        // Query MySQL: find the user in the "users" table (created at line ~130)
        // dbPromise.query() returns [rows, fields] — we only need rows
        //const [users] = await dbPromise.query('SELECT * FROM users WHERE email = ?', [email]);
        //if (users.length === 0) {
            //return res.status(404).json({ success: false, message: 'User not found' });
        //}

        // Hash the new password with bcrypt (10 salt rounds)
        // This is the same bcrypt.hash() used during /register (line ~144)
        //const hashedPassword = await bcrypt.hash(newPassword, 10);

        // Update MySQL: overwrite the old password hash with the new one
        // "users" table → password column → for the row matching this email
        //await dbPromise.query('UPDATE users SET password = ? WHERE email = ?', [hashedPassword, email]);

        // Cleanup: remove the entire entry from otpStorage
        // { resetToken, expires } deleted — can't reuse this token
        //otpStorage.delete(email);

        //res.json({ success: true, message: 'Password reset successfully', email: email });

    //} else {
        // No resetToken stored → user called /reset-password without doing /verify-otp
        //return res.status(403).json({ success: false, message: 'OTP verification required first' });
    //}
    // } catch (error) {
    //     console.error('Password reset error:', error);
    //     res.status(500).json({ success: false, message: 'Error resetting password. Please try again.' });
    // }
const otpStorage = new Map();

const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASS
    },
    tls: {
        rejectUnauthorized: true
    }
});

// Test email configuration on startup
transporter.verify(function(error, success) {
    if (error) {
        console.error('Email configuration error:', error);
       
    } else {
        console.log('Email server is ready to send messages');
    }
});

const generateOTP = () => Math.floor(100000 + Math.random() * 900000).toString();

//SENDER-OTP
app.post('/send-otp', async (req, res) => {
    const { email } = req.body;
    
    // Input validation
    if (!email) {
        return res.status(400).json({ 
            success: false, 
            message: 'Email is required' 
        });
    }

    const isValidEmail = (email) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
    if (!isValidEmail(email)) {
        return res.status(400).json({ 
            success: false, 
            message: 'Invalid email address' 
        });
    }

    try {
        // Check if user exists
        const [users] = await dbPromise.query('SELECT * FROM users WHERE email = ?', [email]);
        if (users.length === 0) {
            return res.status(404).json({ 
                success: false, 
                message: 'Email not found in our records' 
            });
        }

        // Generate and store OTP
        const otp = generateOTP();
        otpStorage.set(email, { 
            otp, 
            expires: Date.now() + 10 * 60 * 1000,
            attempts: 0
        });

        // Send email
        try {
            const apiResponse = await fetch('https://api.brevo.com/v3/smtp/email', {
                method: 'POST',
                headers: {
                    'accept': 'application/json',
                    'api-key': process.env.BREVO_API_KEY,
                    'content-type': 'application/json',
                },
                body: JSON.stringify({
                    sender: {
                        name: "Student Management System",
                        email: process.env.SENDER_EMAIL
                },
                to: [{email: email}],
                subject: 'Password Reset OTP',
                textContent: `Your OTP for password reset is: ${otp}. It will expire in 10 minutes.`,
                htmlContent: `
                    <div style="font-family: Arial, sans-serif; padding: 20px; max-width: 600px; margin: 0 auto;">
                        <h2 style="color: #333;">Password Reset Request</h2>
                        <p>Your OTP for password reset is:</p>
                        <h1 style="color: #007bff; font-size: 32px; letter-spacing: 5px;">${otp}</h1>
                        <p>This OTP will expire in 10 minutes.</p>
                        <p>If you didn't request this, please ignore this email.</p>
                    </div>
                `
            })
        });
            
            const responseData = await apiResponse.json();

            if (!apiResponse.ok) {
                throw new Error(responseData.message || 'Brevo API rejected the delivery payload.');
            }

            console.log('Email sent successfully via Brevo API:', responseData.messageId);

            res.json({ 
                success: true, 
                message: 'OTP sent successfully',
                email: email
            });
        } catch (emailError) {
            console.error('Email sending error details:', {
                error: emailError,
                code: emailError.code,
                command: emailError.command,
                response: emailError.response,
                responseCode: emailError.responseCode
            });
            
            // Remove the OTP if email sending fails
            otpStorage.delete(email);
            
            return res.status(500).json({ 
                success: false, 
                message: 'Failed to send OTP email. Please try again later.',
                error: process.env.NODE_ENV === 'development' ? emailError.message : undefined
            });
        }
    } catch (error) {
        console.error('OTP generation error:', error);
        res.status(500).json({ 
            success: false, 
            message: 'Failed to process OTP request. Please try again later.',
            error: process.env.NODE_ENV === 'development' ? error.message : undefined
        });
    }
});

// try {
    //
    // ─── VARIABLES USED IN THIS BLOCK ──────────────────────────────
    // otpStorage   → in-memory Map (line 495), stores OTPs and reset tokens
    //                populated by /send-otp, modified by /verify-otp
    // email        → req.body.email, the user's email from the frontend form
    // resetToken   → req.body.resetToken, UUID string returned by /verify-otp
    // stored       → the object inside otpStorage[email], contains { resetToken, expires }
    // dbPromise    → mysql2 promise wrapper (line 83), lets us use async/await with MySQL
    // users        → array of matching rows from the "users" table in MySQL
    // bcrypt       → password hashing library (line 4), same one used in /register (line ~144)
    // newPassword  → req.body.newPassword, the plaintext password from the frontend form
    // hashedPassword → bcrypt-hashed version of newPassword (never stored as plain text)
    // ────────────────────────────────────────────────────────────────

    // Get the stored object for this email from the Map
    // otpStorage is: Map { "alice@mail.com" → { resetToken: "uuid", expires: timestamp } }
    //const stored = otpStorage.get(email);

    // CHECK 1: Does resetToken exist?
    // /verify-otp only puts resetToken in after OTP passes
    // No resetToken = user skipped OTP verification = block
    //if (stored?.resetToken) {

        // CHECK 2: Does the resetToken match?
        // /verify-otp generated it with crypto.randomUUID()
        // Frontend received it, is sending it back in req.body.resetToken
        // Mismatch = forged request = block
        //if (stored.resetToken !== resetToken) {
            //return res.status(403).json({ success: false, message: 'Invalid reset token' });
        //}

        // CHECK 3: Has it expired? (5 min window set by /verify-otp)
        // stored.expires = timestamp set in /verify-otp
        // Date.now() = current time in milliseconds
        // If current time > expiry → too late → delete and block
        //if (stored.expires < Date.now()) {
            //otpStorage.delete(email); // wipe { resetToken, expires } from the Map
            //return res.status(403).json({ success: false, message: 'Reset token expired. Please try again, were sorry.' });
        //}

        // ALL PASSED — now actually reset the password

        // Query MySQL: find the user in the "users" table (created at line ~130)
        // dbPromise.query() returns [rows, fields] — we only need rows
        //const [users] = await dbPromise.query('SELECT * FROM users WHERE email = ?', [email]);
        //if (users.length === 0) {
            //return res.status(404).json({ success: false, message: 'User not found' });
        //}

        // Hash the new password with bcrypt (10 salt rounds)
        // This is the same bcrypt.hash() used during /register (line ~144)
        //const hashedPassword = await bcrypt.hash(newPassword, 10);

        // Update MySQL: overwrite the old password hash with the new one
        // "users" table → password column → for the row matching this email
        //await dbPromise.query('UPDATE users SET password = ? WHERE email = ?', [hashedPassword, email]);

        // Cleanup: remove the entire entry from otpStorage
        // { resetToken, expires } deleted — can't reuse this token
        //otpStorage.delete(email);

        //res.json({ success: true, message: 'Password reset successfully', email: email });

    //} else {
        // No resetToken stored → user called /reset-password without doing /verify-otp
        //return res.status(403).json({ success: false, message: 'OTP verification required first' });
    //}
    // } catch (error) {
    //     console.error('Password reset error:', error);
    //     res.status(500).json({ success: false, message: 'Error resetting password. Please try again.' });
    // }

app.post('/verify-otp', async (req, res) => {
    const { email, otp } = req.body;
    
    if (!email || !otp) {
        return res.status(400).json({ 
            success: false, 
            message: 'Email and OTP are required' 
        });
    }

    try {

        const storedOTP = otpStorage.get(email);
        if (!storedOTP) {
            return res.status(400).json({ 
                success: false, 
                message: 'No OTP found for this email. Please request a new OTP.' 
            });
        }

        if (storedOTP.expires < Date.now()) {
            otpStorage.delete(email);
            return res.status(400).json({ 
                success: false, 
                message: 'OTP has expired. Please request a new one.' 
            });
        }

        if (storedOTP.otp !== otp) {
            storedOTP.attempts = (storedOTP.attempts || 0) + 1;
            otpStorage.set(email, storedOTP);

            if (storedOTP.attempts >= 3) {
                otpStorage.delete(email);
                return res.status(400).json({ 
                    success: false, 
                    message: 'Too many failed attempts. Please request a new OTP.' 
                });
            }

            return res.status(400).json({ 
                success: false, 
                message: 'Invalid OTP. Please try again.' 
            });
        }

        const resetToken = randomUUID();
        otpStorage.set(email, {
            resetToken,
            expires: Date.now() + 5 * 60 * 1000,
            attempts: 0
        });
        res.json({
            success: true,
            message: 'OTP verified successfully',
            email: email,
            resetToken: resetToken
        });
    } catch (error) {
         console.error('OTP verification error:', error);
            res.status(500).json({ 
                success: false, 
                message: 'Error verifying OTP. Please try again.',
                error: process.env.NODE_ENV === 'development' ? error.message : undefined
            });
        }
    });

 /**/     /*try {

        //CHECKING THE OTP FIRST
        const stored = otpStorage.get(email);
        if (!stored?.resetToken) {
            return res.status(403).json({
                success: false,
                message: 'OTP verification required first'
            });
        }
        if(stored.resetToken !== resetToken) {
            return res.status(403).json({
                success: false,
                message: 'Invalid reset token'
            });
        }
        if (stored.expires < Date.now()) {
            otpStorage.delete(email);
            return res.status(403).json({
                success: false,
                message: 'Reset token expired. Please try again, were sorry.'
            });
        }*/

        // First check if user exists
   /*  const [users] = await dbPromise.query('SELECT * FROM users WHERE email = ?', [email]);
        if (users.length === 0) {
            return res.status(404).json({ 
                success: false, 
                message: 'User not found' 
            });
        }

        const storedOTP = otpStorage.get(email);
        if (!storedOTP) {
            return res.status(400).json({ 
                success: false, 
                message: 'No OTP found for this email. Please request a new OTP.' 
            });
        }

        if (storedOTP.expires < Date.now()) {
            otpStorage.delete(email);
            return res.status(400).json({ 
                success: false, 
                message: 'OTP has expired. Please request a new one.' 
            });
        }

        if (storedOTP.otp !== otp) {
            // Increment attempts
            storedOTP.attempts = (storedOTP.attempts || 0) + 1;
            otpStorage.set(email, storedOTP);

            if (storedOTP.attempts >= 3) {
                otpStorage.delete(email);
                return res.status(400).json({ 
                    success: false, 
                    message: 'Too many failed attempts. Please request a new OTP.' 
                });
            }

            return res.status(400).json({ 
                success: false, 
                message: 'Invalid OTP. Please try again.' 
            });
        }
        

        // OTP is valid - phase down ( no security risk )
        //otpStorage.delete(email);
        //res.json({ 
            //success: true, 
            //message: 'OTP verified successfully',
            //email: email
        //});

        //Using "randomUUID", it secures the OTP sender and only allowed whoc an send it
        const resetToken = randomUUID();
        otpStorage.set(email, {
            resetToken,
            expires: Date.now() + 5 * 60 * 1000,
            attempt: 0
        });
        res.json({
            success: true,
            message: 'OTP verified successfully',
            email: email,
            resetToken: resetToken
        });

       */
    

app.post('/reset-password', async (req, res) => {
    const { email, newPassword, resetToken } = req.body;
    
    if (!email || !newPassword || !resetToken) {
        return res.status(400).json({ 
            success: false, 
            message: 'Email and new password are required' 
        });
    }

    try {
        // Check if user exists
        const [users] = await dbPromise.query('SELECT * FROM users WHERE email = ?', [email]);
        if (users.length === 0) {
            return res.status(404).json({ 
                success: false, 
                message: 'User not found' 
            });
        }

        const stored = otpStorage.get(email);
        if (!stored?.resetToken || stored.resetToken !== resetToken) {
            return res.status(403).json({ success: false, message: 'Invalid reset token' });
        }
        if (stored.expires < Date.now()) {
            otpStorage.delete(email);
            return res.status(403).json({ success: false, message: 'Reset token expired' });
        }

        // Hash the new password
        const hashedPassword = await bcrypt.hash(newPassword, 10);

        // Update the password
        await dbPromise.query(
            'UPDATE users SET password = ? WHERE email = ?',
            [hashedPassword, email]
        );

        otpStorage.delete(email);
        res.json({ 
            success: true, 
            message: 'Password reset successfully',
            email: email
        });
    } catch (error) {
        console.error('Password reset error:', error);
        res.status(500).json({ 
            success: false, 
            message: 'Error resetting password. Please try again.',
            error: process.env.NODE_ENV === 'development' ? error.message : undefined
        });
    }
});

// ===================
// GLOBAL DB ERROR HANDLER
// ===================
db.on('error', (err) => {
    console.error('Database error:', err);
    if (err.code === 'PROTOCOL_CONNECTION_LOST') {
        db.connect((connectErr) => {
            if (connectErr) {
                console.error('Reconnection failed:', connectErr);
            } else {
                console.log('Successfully reconnected to database');
            }
        });
    }
});

// ===================
// CLASS ROUTES
// ===================

// Get total students in classkern
app.get('/class-students', requireLogin, (_req, res) => {
    db.query('SELECT COUNT(*) AS total FROM classkern', (error, results) => {
        if (error) return res.status(500).json({ error: 'Database query failed' });
        res.json({ total: results[0].total });
    });
});

// Get all classes
app.get('/get-classes', requireLogin, (req, res) => {
    db.query('SELECT * FROM classkern', (err, results) => {
        if (err) return res.status(500).json({ error: 'Failed to fetch classes', details: err.message });
        res.json(results);
    });
});

// Create a class
app.post('/add-class', requireAdmin, (req, res) => {
    const { classname, classteacher, studentlimit } = req.body;
    if (!classname?.trim() || !classteacher?.trim() || !studentlimit) {
        return res.status(400).json({ error: 'All fields are required' });
    }
    const parsedStudentLimit = Number(studentlimit);
    const checkDuplicateQuery = 'SELECT * FROM classkern WHERE classname = ? AND classteacher = ?';
    db.query(checkDuplicateQuery, [classname.trim(), classteacher.trim()], (checkErr, checkResults) => {
        if (checkErr) return res.status(500).json({ error: 'Database error during duplicate check' });
        if (checkResults.length > 0) return res.status(409).json({ error: 'A class with this name and teacher already exists' });
        const query = 'INSERT INTO classkern (classname, classteacher, studentlimit) VALUES (?, ?, ?)';
        db.query(query, [classname.trim(), classteacher.trim(), parsedStudentLimit], (err, result) => {
            if (err) return res.status(500).json({ error: 'Database error during insert' });
            res.json({
                message: 'Class created successfully!',
                updatedClass: {
                    id: result.insertId,
                    classname,
                    classteacher,
                    studentlimit: parsedStudentLimit,
                }
            });
        });
    });
});

// Edit class
app.put('/edit-class/:id', requireAdmin, (req, res) => {
    const { id } = req.params;
    const { 
        classname, 
        classteacher, 
        studentlimit 
    } = req.body;

    if (!id || isNaN(parseInt(id))) 
        return res.status(400).json({ 
          error: 'Invalid class ID' 
    });

    const trimmedClassName = classname ? classname.trim() : '';

    if (!trimmedClassName) return res.status(400).json({ 
        error: 'Class name is required' 
    });

    if (trimmedClassName.length > 100) return res.status(400).json({ 
        error: 'Class name is too long (max 100 characters)' 
    });

    const trimmedClassTeacher = classteacher ? classteacher.trim() : '';

    if (!trimmedClassTeacher) return res.status(400).json({ 
        error: 'Class teacher is required' 
    });

    if (trimmedClassTeacher.length > 100) return res.status(400).json({ 
        error: 'Teacher name is too long (max 100 characters)' 
    });

    const parsedStudentLimit = parseInt(studentlimit);
    if (isNaN(parsedStudentLimit) || parsedStudentLimit < 1 || parsedStudentLimit > 1000) {
        return res.status(400).json({ 
            error: 'Student limit must be a number between 1 and 1000' 
        });
    }

    const duplicateCheckQuery = `
      SELECT classid FROM classkern 
      WHERE classname = ? AND classteacher = ? AND classid != ?`;

    db.query(duplicateCheckQuery, [trimmedClassName, trimmedClassTeacher, id], (dupErr, dupResults) => {

        if (dupErr) return res.status(500).json({ 
            error: 'Error checking for duplicate classes', 
            details: dupErr.message 
        });

        if (dupResults.length > 0) return res.status(409).json({ 
            error: 'A class with the same name and teacher already exists', 
            duplicateClassId: dupResults[0].classid 
        });

        const checkExistQuery = 'SELECT * FROM classkern WHERE classid = ?';

        db.query(checkExistQuery, [id], (checkErr, checkResults) => {
            if (checkErr) return res.status(500).json({ 
                error: 'Error checking class existence', 
                details: checkErr.message 
            });

            if (checkResults.length === 0) return res.status(404).json({ 
                error: 'Class not found' 
            });

            const updateQuery = 'UPDATE classkern SET classname = ?, classteacher = ?, studentlimit = ? WHERE classid = ?';

            db.query(updateQuery, [trimmedClassName, trimmedClassTeacher, parsedStudentLimit, id], (err, result) => {
                if (err) return res.status(500).json({ 
                    error: 'Error updating data in the database', 
                    details: err.message 
                });

                if (result.affectedRows === 0) return res.status(500).json({ error: 'Failed to update class' });
                res.json({
                    message: 'Class updated successfully!',
                    updatedClass: {
                        id,
                        classname: trimmedClassName,
                        classteacher: trimmedClassTeacher,
                        studentlimit: parsedStudentLimit
                    }
                });
            });
        });
    });
});

// Delete class
app.delete('/delete-class/:id', requireAdmin, (req, res) => {
    const { id } = req.params;
    if (!id || isNaN(id)) return res.status(400).json({ error: 'Invalid class ID' });
    const query = 'DELETE FROM classkern WHERE classid = ?';
    db.query(query, [id], (err, result) => {
        if (err) return res.status(500).json({ 
            error: 'Error deleting data from the database', 
            details: err.message 
        });

        if (result.affectedRows === 0) return res.status(404).json({ 
            error: 'Class not found' 
        });

        res.json({ 
            message: 'Class deleted successfully!', 
            deletedClassId: id 
        });
    });
});

// ===================
// STUDENT ROUTES
// ===================

// Get total students in studentawt
app.get('/total-students', requireLogin, (_req, res) => {
    db.query('SELECT COUNT(*) AS total FROM studentawt', (error, results) => {
        if (error) return res.status(500).json({ error: 'Database query failed' });
        res.json({ total: results[0].total });
    });
});

// Get all students (with search)
app.get('/students', requireLogin, (req, res) => {
    const searchTerm = req.query.search ? `%${req.query.search}%` : '%';
    const sql = 'SELECT * FROM studentawt WHERE name LIKE ? OR email LIKE ?';
    db.query(sql, [searchTerm, searchTerm], (err, results) => {
        if (err) return res.status(500).json({ message: 'Invalid query: ' + err.message });
        res.json(results);
    });
});

// Get student by ID
app.get('/students/:id', requireLogin, (req, res) => {
    const id = req.params.id;
    const sql = 'SELECT * FROM studentawt WHERE id = ?';
    db.query(sql, [id], (error, results) => {
        if (error) return res.status(500).json({ message: 'Error fetching student' });
        if (results.length === 0) return res.status(404).json({ message: 'Student not found' });
        res.json(results[0]);
    });
});

// Create student
app.post('/students', requireAdmin, (req, res) => {
    const { name, email, phone, address } = req.body;
    if (!name || !email || !phone || !address) {
        return res.status(400).json({ message: 'All fields are required' });
    }
    const sql = 'INSERT INTO studentawt (name, email, phone, address) VALUES (?, ?, ?, ?)';
    db.query(sql, [name, email, phone, address], (err, result) => {
        if (err) {
            if (err.code === 'ER_DUP_ENTRY') return res.status(409).json({ error: 'The data already exists' });
            return res.status(500).json({ error: 'Error creating student' });
        }
        res.json({ message: 'Student created successfully', id: result.insertId });
    });
});

// Update student
app.put('/students/:id', requireAdmin, (req, res) => {
    const id = req.params.id;
    const { name, email, phone, address } = req.body;
    if (!name || !email || !phone || !address) {
        return res.status(400).json({ message: 'All fields are required' });
    }
    const trimmedName = name.trim();
    const trimmedEmail = email.trim().toLowerCase();
    const trimmedPhone = phone.trim();
    const trimmedAddress = address.trim();
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(trimmedEmail)) {
        return res.status(400).json({ message: 'Invalid email format' });
    }
    const checkStudentQuery = 'SELECT * FROM studentawt WHERE id = ?';
    db.query(checkStudentQuery, [id], (checkErr, checkResults) => {
        if (checkErr) return res.status(500).json({ message: 'Error checking student existence' });
        if (checkResults.length === 0) return res.status(404).json({ message: 'Student not found' });
        const duplicateCheckQuery = `
          SELECT id, name, email, phone 
          FROM studentawt 
          WHERE (email = ? OR phone = ?) AND id != ?`;
        db.query(duplicateCheckQuery, [trimmedEmail, trimmedPhone, id], (dupErr, dupResults) => {
            if (dupErr) return res.status(500).json({ 
                message: 'Error checking for duplicate students' 
            });

            if (dupResults.length > 0) {
                const duplicateEntries = dupResults.map(entry => ({
                    id: entry.id,
                    name: entry.name,
                    conflictField: entry.email === trimmedEmail ? 'email' : 'phone'
                }));
                return res.status(409).json({
                    message: 'Duplicate student entry found',
                    duplicates: duplicateEntries
                });
            }
            const updateSql = 'UPDATE studentawt SET name = ?, email = ?, phone = ?, address = ? WHERE id = ?';
            db.query(updateSql, [trimmedName, trimmedEmail, trimmedPhone, trimmedAddress, id], (err, result) => {
                if (err) return res.status(500).json({ 
                    message: 'Error updating student' 
                });

                if (result.affectedRows === 0) return res.status(404).json({ 
                    message: 'Student not found or no changes made' 
                });

                res.json({
                    message: 'Student updated successfully',
                    updatedStudent: {
                        id,
                        name: trimmedName,
                        email: trimmedEmail,
                        phone: trimmedPhone,
                        address: trimmedAddress
                    }
                });
            });
        });
    });
});

// Delete student
app.delete('/students/:id', requireAdmin, (req, res) => {
    const id = req.params.id;
    const sql = 'DELETE FROM studentawt WHERE id = ?';
    db.query(sql, [id], (err) => {
        if (err) return res.status(500).json({ message: 'Error deleting student' });
        res.json({ message: 'Student deleted successfully' });
    });
});

// ===================
// AUTH & USER ROUTES
// ===================

// Get user details
app.get('/api/user-details', async (req, res) => {
    if (!req.session || !req.session.userId) {
        return res.status(401).json({ success: false, message: 'Unauthorized - Please log in' });
    }
    try {
        const userId = req.session.userId;
        if (!Number.isInteger(userId) || userId <= 0) {
            return res.status(400).json({ success: false, message: 'Invalid session data' });
        }
        //const [rows] = await dbPromise.query('SELECT username FROM users WHERE id = ?', [userId]);
        //FOR PROFILE PICTURE FUNCTION
        const [rows] = await dbPromise.query('SELECT username, profile_picture, role FROM users WHERE id = ?', [userId]);
        if (rows.length === 0) {
            return res.status(404).json({ success: false, message: 'User not found' });
        }
        //WITH PROFILE PICTURE FUNCTION
        res.json({ success: true, user: { username: rows[0].username, profile_picture: rows[0].profile_picture, role: rows[0].role } });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Internal server error' });
    }
});


app.get('/notification', requireLogin, async (req, res) => {
  try {
    const limit = Math.min(100, parseInt(req.query.limit) || 20);
    const sql = `
      SELECT 'student' AS type, name AS title, created_at AS createdAt FROM studentawt
      UNION ALL
      SELECT 'class' AS type, classname AS title, created_at AS createdAt FROM classkern
      ORDER BY createdAt DESC
      LIMIT ?
    `;
    const [rows] = await dbPromise.query(sql, [limit]);
    const notifications = rows.map((r) => ({
      type: r.type,
      message: r.type === 'student' ? `New student added: ${r.title}` : `New class created: ${r.title}`,
      createdAt: r.createdAt,
    }));
    res.json({ success: true, count: notifications.length, data: notifications });
  } catch (e) {
    console.error('Notification fetch error:', e);
    res.status(500).json({ success: false, error: 'Failed to load notifications.' });
  }
});

// ===================
// START SERVER
// ===================
const PORT = process.env.PORT || 5000;
app.listen(PORT, (err) => {
    if (err) {
        console.error('Failed to start server:', err.message);
    } else {
        console.log(`Server running on port ${PORT}`);
    }
});