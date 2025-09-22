// server.js (Corrected and Complete)

// Import required packages
require('dotenv').config();
const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const path = require('path');
const multer = require('multer');
const fs = require('fs');
const fsp = fs.promises; // Using fs.promises for async operations
const session = require('express-session');
const passport = require('passport');
const GoogleStrategy = require('passport-google-oauth20').Strategy;
const crypto = require('crypto');
const os = require('os');
const { createWorker } = require('tesseract.js');
const { getThreatScore, calculateLinkAuthenticity } = require('./analysisEngine');

// --- Environment Variable Check ---
const requiredEnvVars = ['DB_HOST', 'DB_USER', 'DB_PASSWORD', 'DB_NAME', 'JWT_SECRET', 'SESSION_SECRET', 'GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_SECRET'];
for (const varName of requiredEnvVars) {
    if (!process.env[varName]) {
        console.error(`\x1b[31mFATAL ERROR: Environment variable ${varName} is not defined. Please check your .env file.\x1b[0m`);
        process.exit(1);
    }
}
if(process.env.JWT_SECRET && process.env.JWT_SECRET.length < 32) {
    console.warn(`\x1b[33mWARNING: Your JWT_SECRET is less than 32 characters long. This is insecure for production environments.\x1b[0m`);
}

// --- ENCRYPTION SETUP ---
const algorithm = 'aes-256-cbc';
const key = crypto.scryptSync(process.env.SESSION_SECRET, 'salt', 32);

const encrypt = (text) => {
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv(algorithm, key, iv);
    let encrypted = cipher.update(text, 'utf8', 'hex');
    encrypted += cipher.final('hex');
    return `${iv.toString('hex')}:${encrypted}`;
};

const decrypt = (hash) => {
    try {
        const [ivHex, encryptedText] = hash.split(':');
        if (!ivHex || !encryptedText) {
            throw new Error('Invalid encrypted hash format');
        }
        const decipher = crypto.createDecipheriv(algorithm, key, Buffer.from(ivHex, 'hex'));
        let decrypted = decipher.update(encryptedText, 'hex', 'utf8');
        decrypted += decipher.final('utf8');
        return decrypted;
    } catch (error) {
        console.error("Decryption failed:", error);
        return null;
    }
};

// Create an Express application
const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
const SESSION_SECRET = process.env.SESSION_SECRET;

// --- MIDDLEWARE ---
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));
app.use('/uploads', express.static(path.join(__dirname, 'public/uploads')));

// --- SESSION SETUP ---
app.use(session({
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
        secure: process.env.NODE_ENV === 'production'
    }
}));

// --- PASSPORT.JS INITIALIZATION ---
app.use(passport.initialize());
app.use(passport.session());

// --- DATABASE CONNECTION POOL ---
const dbPool = mysql.createPool({
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME,
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});

// --- PASSPORT.JS GOOGLE STRATEGY ---
passport.use(new GoogleStrategy({
    clientID: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    callbackURL: "/auth/google/callback"
},
    async (accessToken, refreshToken, profile, done) => {
        const email = profile.emails[0].value;
        const fullName = profile.displayName;
        const avatarUrl = profile.photos[0].value;

        let connection;
        try {
            connection = await dbPool.getConnection();
            const [rows] = await connection.query('SELECT * FROM users WHERE email = ?', [email]);

            let user = rows[0];

            if (!user) {
                await connection.beginTransaction();
                const [result] = await connection.query('INSERT INTO users (full_name, email, avatar_url, is_verified) VALUES (?, ?, ?, ?)', [fullName, email, avatarUrl, 1]);
                const newUserId = result.insertId;
                const placeholderPassword = await bcrypt.hash(crypto.randomBytes(16).toString('hex'), 10);
                await connection.query('INSERT INTO user_credentials (user_id, password_hash) VALUES (?, ?)', [newUserId, placeholderPassword]);
                await connection.commit();
                const [newUserRows] = await connection.query('SELECT * FROM users WHERE id = ?', [newUserId]);
                user = newUserRows[0];
            }

            if (refreshToken) {
                const encryptedToken = encrypt(refreshToken);
                await connection.query(
                    'INSERT INTO user_integrations (user_id, provider, refresh_token_encrypted) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE refresh_token_encrypted = ?',
                    [user.id, 'google', encryptedToken, encryptedToken]
                );
            }

            return done(null, user);
        } catch (err) {
            if (connection) await connection.rollback();
            console.error('\x1b[31m[Google Strategy Error]:\x1b[0m', err.message);
            return done(err, null);
        } finally {
            if (connection) connection.release();
        }
    }
));

// --- PASSPORT.JS SESSION MANAGEMENT ---
passport.serializeUser((user, done) => {
    done(null, user.id);
});

passport.deserializeUser(async (id, done) => {
    try {
        const [rows] = await dbPool.query('SELECT id, full_name, email FROM users WHERE id = ?', [id]);
        done(null, rows[0] || null);
    } catch (err) {
        done(err, null);
    }
});

// --- AUTHENTICATION MIDDLEWARE for JWT-protected API routes ---
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (token == null) return res.status(401).json({ message: 'No token provided.' });

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) {
            console.error('\x1b[31m[JWT Error]:\x1b[0m', err.name, '-', err.message);
            if (err.name === 'TokenExpiredError') {
                return res.status(401).json({ message: 'Token expired. Please log in again.' });
            }
            return res.status(403).json({ message: 'Forbidden: Invalid Token.' });
        }
        req.user = user;
        next();
    });
};

// --- MULTER FILE UPLOAD CONFIGURATION ---
const imageFileFilter = (req, file, cb) => {
    if (file.mimetype.startsWith('image/')) {
        cb(null, true);
    } else {
        cb(new Error('Only image files are allowed!'), false);
    }
};

const avatarStorage = multer.diskStorage({
    destination: (req, file, cb) => {
        const uploadPath = path.join(__dirname, 'public/uploads/avatars');
        fs.mkdir(uploadPath, { recursive: true }, (err) => cb(err, uploadPath));
    },
    filename: (req, file, cb) => {
        const uniqueSuffix = `user-${req.user.id}-${Date.now()}`;
        cb(null, uniqueSuffix + path.extname(file.originalname));
    }
});

const screenshotStorage = multer.diskStorage({
    destination: (req, file, cb) => {
        const uploadPath = path.join(__dirname, 'uploads/screenshots');
        fs.mkdir(uploadPath, { recursive: true }, (err) => cb(err, uploadPath));
    },
    filename: (req, file, cb) => {
        const uniqueSuffix = `analysis-${req.user.id}-${Date.now()}`;
        cb(null, uniqueSuffix + path.extname(file.originalname));
    }
});

const uploadAvatarInstance = multer({ storage: avatarStorage, limits: { fileSize: 2 * 1024 * 1024 }, fileFilter: imageFileFilter });
const uploadScreenshotInstance = multer({ storage: screenshotStorage, limits: { fileSize: 5 * 1024 * 1024 }, fileFilter: imageFileFilter });

// =================================================================
// --- API ROUTES ---
// =================================================================

// --- GOOGLE AUTHENTICATION ROUTES ---
app.get('/auth/google',
    passport.authenticate('google', {
        scope: ['profile', 'email', 'https://www.googleapis.com/auth/gmail.readonly'],
        accessType: 'offline',
        prompt: 'consent'
    })
);

app.get('/auth/google/callback',
    passport.authenticate('google', { failureRedirect: '/index.html?error=auth_failed' }),
    (req, res) => {
        const user = req.user;
        const token = jwt.sign({ id: user.id, name: user.full_name, email: user.email }, JWT_SECRET, { expiresIn: '1h' });
        res.redirect(`/dashboard.html?token=${token}`);
    }
);

// --- STANDARD AUTHENTICATION ROUTES ---
// ... (Your register and login routes are here, no changes needed)
app.post('/api/register', async (req, res) => {
    const { fullName, email, password } = req.body;
    if (!fullName || !email || !password) {
        return res.status(400).json({ message: 'All fields are required.' });
    }
    if (password.length < 6) {
        return res.status(400).json({ message: 'Password must be at least 6 characters long.' });
    }

    let connection;
    try {
        connection = await dbPool.getConnection();
        await connection.beginTransaction();

        const [existingUsers] = await connection.query('SELECT id FROM users WHERE email = ?', [email]);
        if (existingUsers.length > 0) {
            await connection.rollback();
            return res.status(409).json({ message: 'Email address is already registered.' });
        }

        const passwordHash = await bcrypt.hash(password, 10);
        const [userResult] = await connection.query('INSERT INTO users (full_name, email) VALUES (?, ?)', [fullName, email]);
        const newUserId = userResult.insertId;
        await connection.query('INSERT INTO user_credentials (user_id, password_hash) VALUES (?, ?)', [newUserId, passwordHash]);

        await connection.commit();
        res.status(201).json({ message: 'User registered successfully! Please log in.' });
    } catch (error) {
        if (connection) await connection.rollback();
        console.error('\x1b[31m[Registration Error]:\x1b[0m', error.message);
        res.status(500).json({ message: 'Server error during registration.' });
    } finally {
        if (connection) connection.release();
    }
});

app.post('/api/login', async (req, res) => {
    const { email, password } = req.body;
    if (!email || !password) {
        return res.status(400).json({ message: 'Email and password are required.' });
    }

    try {
        const query = `
            SELECT u.id, u.full_name, u.email, uc.password_hash
            FROM users u
            JOIN user_credentials uc ON u.id = uc.user_id
            WHERE u.email = ?
        `;
        const [rows] = await dbPool.query(query, [email]);
        if (rows.length === 0) {
            return res.status(401).json({ message: 'Invalid credentials.' });
        }

        const user = rows[0];
        const isPasswordCorrect = await bcrypt.compare(password, user.password_hash);

        if (!isPasswordCorrect) {
            return res.status(401).json({ message: 'Invalid credentials.' });
        }

        const token = jwt.sign({ id: user.id, name: user.full_name, email: user.email }, JWT_SECRET, { expiresIn: '1h' });
        res.status(200).json({ message: 'Login successful!', token: token, user: { name: user.full_name } });
    } catch (error) {
        console.error('\x1b[31m[Login Error]:\x1b[0m', error.message);
        res.status(500).json({ message: 'Server error during login.' });
    }
});


// --- USER PROFILE & MANAGEMENT ROUTES (JWT PROTECTED) ---

// ... (Your connections, profile GET, PUT, and change-password routes are here, no changes needed)
app.get('/api/user/connections', authenticateToken, async (req, res) => {
    try {
        const [rows] = await dbPool.query('SELECT provider FROM user_integrations WHERE user_id = ?', [req.user.id]);
        const connections = rows.map(row => row.provider);
        res.json({ connections });
    } catch (error) {
        console.error('\x1b[31m[Error fetching user connections]:\x1b[0m', error.message);
        res.status(500).json({ message: 'Server error fetching connections.' });
    }
});

app.get('/api/user/profile', authenticateToken, async (req, res) => {
    try {
        const userQuery = 'SELECT id, full_name, email, phone_number, created_at, avatar_url FROM users WHERE id = ?';
        const verificationQuery = 'SELECT verification_status FROM identity_verifications WHERE user_id = ? ORDER BY created_at DESC LIMIT 1';

        const [userRows] = await dbPool.query(userQuery, [req.user.id]);
        if (userRows.length === 0) {
            return res.status(404).json({ message: 'User not found.' });
        }

        const [verificationRows] = await dbPool.query(verificationQuery, [req.user.id]);

        const userProfile = userRows[0];
        userProfile.verification_status = verificationRows.length > 0 ? verificationRows[0].verification_status : 'Not Submitted';

        res.json(userProfile);
    } catch (error) {
        console.error('\x1b[31m[Error fetching profile]:\x1b[0m', error.message);
        res.status(500).json({ message: 'Server error fetching profile.' });
    }
});

app.put('/api/user/profile', authenticateToken, async (req, res) => {
    const { fullName, phone } = req.body;
    if (!fullName) {
        return res.status(400).json({ message: 'Full name is required.' });
    }
    try {
        await dbPool.query('UPDATE users SET full_name = ?, phone_number = ? WHERE id = ?', [fullName, phone || null, req.user.id]);
        res.json({ message: 'Profile updated successfully!' });
    } catch (error) {
        console.error('\x1b[31m[Error updating profile]:\x1b[0m', error.message);
        res.status(500).json({ message: 'Server error updating profile.' });
    }
});

app.post('/api/user/change-password', authenticateToken, async (req, res) => {
    const { currentPassword, newPassword } = req.body;
    if (!currentPassword || !newPassword) {
        return res.status(400).json({ message: 'All password fields are required.' });
    }
    if (newPassword.length < 6) {
        return res.status(400).json({ message: 'New password must be at least 6 characters.' });
    }

    try {
        const [rows] = await dbPool.query('SELECT password_hash FROM user_credentials WHERE user_id = ?', [req.user.id]);
        if (rows.length === 0) {
            return res.status(404).json({ message: 'Credentials not found.' });
        }
        const isMatch = await bcrypt.compare(currentPassword, rows[0].password_hash);
        if (!isMatch) {
            return res.status(401).json({ message: 'Incorrect current password.' });
        }
        const newPasswordHash = await bcrypt.hash(newPassword, 10);
        await dbPool.query('UPDATE user_credentials SET password_hash = ? WHERE user_id = ?', [newPasswordHash, req.user.id]);
        res.json({ message: 'Password changed successfully!' });
    } catch (error) {
        console.error('\x1b[31m[Password change error]:\x1b[0m', error.message);
        res.status(500).json({ message: 'Server error changing password.' });
    }
});


// ==================== MODIFICATION START ====================
// ADDED: New route to handle removing the profile picture
app.delete('/api/user/remove-picture', authenticateToken, async (req, res) => {
    const userId = req.user.id;

    let connection;
    try {
        connection = await dbPool.getConnection();
        
        const [rows] = await connection.query('SELECT avatar_url FROM users WHERE id = ?', [userId]);
        if (rows.length === 0) {
            return res.status(404).json({ message: 'User not found.' });
        }
        
        const currentAvatarUrl = rows[0].avatar_url;

        await connection.query('UPDATE users SET avatar_url = NULL WHERE id = ?', [userId]);

        if (currentAvatarUrl && currentAvatarUrl.startsWith('/uploads/avatars/')) {
            const filePath = path.join(__dirname, 'public', currentAvatarUrl);
            await fsp.unlink(filePath).catch(err => {
                console.error(`Failed to delete old avatar file: ${filePath}`, err);
            });
        }

        res.json({ message: 'Profile picture removed successfully.' });

    } catch (error) {
        console.error('\x1b[31m[Remove Picture Error]:\x1b[0m', error.message);
        res.status(500).json({ message: 'Server error while removing profile picture.' });
    } finally {
        if (connection) connection.release();
    }
});

// MODIFIED: This route now also deletes the old picture upon successful upload
app.post('/api/user/upload-picture', authenticateToken, uploadAvatarInstance.single('avatar'), async (req, res) => {
    if (!req.file) {
        return res.status(400).json({ message: 'Please upload a file.' });
    }
    const avatarUrl = `/uploads/avatars/${req.file.filename}`;
    
    let connection;
    try {
        connection = await dbPool.getConnection();

        const [rows] = await connection.query('SELECT avatar_url FROM users WHERE id = ?', [req.user.id]);
        const oldAvatarUrl = rows[0]?.avatar_url;

        await connection.query('UPDATE users SET avatar_url = ? WHERE id = ?', [avatarUrl, req.user.id]);

        if (oldAvatarUrl && oldAvatarUrl.startsWith('/uploads/avatars/')) {
            const oldFilePath = path.join(__dirname, 'public', oldAvatarUrl);
            await fsp.unlink(oldFilePath).catch(err => console.error(`Failed to delete old avatar: ${oldFilePath}`, err));
        }
        
        res.json({ message: 'Profile picture updated!', avatarUrl: avatarUrl });

    } catch (error) {
        console.error('\x1b[31m[File upload DB error]:\x1b[0m', error.message);
        res.status(500).json({ message: 'Error updating profile picture in database.' });
    } finally {
        if (connection) connection.release();
    }
});
// ===================== MODIFICATION END =====================


// ... (Your verify-identity, support, and analysis routes are here, no changes needed)
app.post('/api/user/verify-identity', authenticateToken, async (req, res) => {
    const { fullNameOnDoc, dob, docType, docNumber } = req.body;
    const userId = req.user.id;
    if (!fullNameOnDoc || !dob || !docType || !docNumber) {
        return res.status(400).json({ message: 'All verification fields are required.' });
    }

    try {
        const [existing] = await dbPool.query(
            "SELECT id FROM identity_verifications WHERE user_id = ? AND verification_status IN ('Pending', 'Approved')",
            [userId]
        );
        if (existing.length > 0) {
            return res.status(409).json({ message: 'You already have an active verification request.' });
        }

        const docNumberHash = await bcrypt.hash(docNumber, 10);
        const query = `INSERT INTO identity_verifications (user_id, document_type, document_number_hash, full_name_on_doc, dob_on_doc, verification_status) VALUES (?, ?, ?, ?, ?, ?)`;
        await dbPool.query(query, [userId, docType, docNumberHash, fullNameOnDoc, dob, 'Pending']);

        res.status(200).json({ message: 'Verification details submitted successfully. Please allow time for review.' });
    } catch (error) {
        console.error('\x1b[31m[Verification Submission DB Error]:\x1b[0m', error.message);
        res.status(500).json({ message: 'Server error while submitting verification.' });
    }
});

app.post('/api/support', async (req, res) => {
    const { name, email, phone, problem } = req.body;
    if (!name || !email || !problem) {
        return res.status(400).json({ message: 'Name, email, and problem description are required.' });
    }
    
    let userId = null;
    const authHeader = req.headers['authorization'];
    if (authHeader) {
        const token = authHeader.split(' ')[1];
        if (token) {
            try {
                const decoded = jwt.verify(token, JWT_SECRET);
                userId = decoded.id;
            } catch (e) { /* Invalid token, proceed as anonymous */ }
        }
    }

    try {
        const query = `INSERT INTO support_tickets (user_id, name, email, phone_number, issue_description) VALUES (?, ?, ?, ?, ?)`;
        await dbPool.query(query, [userId, name, email, phone || null, problem]);
        res.status(200).json({ message: 'Support ticket submitted successfully!' });
    } catch (error) {
        console.error('\x1b[31m[Support Ticket DB Error]:\x1b[0m', error.message);
        res.status(500).json({ message: 'Server error while submitting the ticket.' });
    }
});

app.post('/api/analyze/content', authenticateToken, (req, res) => {
    const { textContent } = req.body;
    if (!textContent) {
        return res.status(400).json({ message: 'textContent is required.' });
    }
    const result = getThreatScore(textContent);
    res.json(result);
});

app.post('/api/analyze/link', authenticateToken, (req, res) => {
    const { link } = req.body;
    if (!link) {
        return res.status(400).json({ message: 'link is required.' });
    }
    const result = calculateLinkAuthenticity(link);
    res.json({ score: 100 - result.score, details: { message: [], link: result.details } });
});

app.post('/api/analyze/screenshot', authenticateToken, uploadScreenshotInstance.single('screenshot'), async (req, res) => {
    if (!req.file) {
        return res.status(400).json({ message: 'Screenshot file is required.' });
    }

    let worker;
    try {
        worker = await createWorker('eng+hin');
        const { data: { text } } = await worker.recognize(req.file.path);
        
        if (!text) {
            return res.json({ score: 0, details: { message: [{ text: 'Could not read any text from the image.', type: 'warning' }], link: [] } });
        }
        
        const analysisResult = getThreatScore(text, true);
        res.json(analysisResult);

    } catch (error) {
        console.error('\x1b[31m[Screenshot Analysis Error]:\x1b[0m', error.message);
        res.status(500).json({ message: 'Error processing the screenshot.' });
    } finally {
        if (worker) {
            await worker.terminate();
        }
        await fsp.unlink(req.file.path).catch(err => console.error("Error deleting temp screenshot:", err.message));
    }
});


// --- ROOT AND WILDCARD ROUTES for serving the frontend ---
// ... (Your root and wildcard routes are here, no changes needed)
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.get('/:page.html', (req, res, next) => {
    const page = req.params.page;
    const filePath = path.join(__dirname, 'public', `${page}.html`);
    fs.access(filePath, fs.constants.F_OK, (err) => {
        if (err) {
            return res.status(404).sendFile(path.join(__dirname, 'public', '404.html'));
        }
        res.sendFile(filePath);
    });
});


// --- Dynamically find and list all local IPs ---
// ... (Your getLocalIpAddresses function is here, no changes needed)
const getLocalIpAddresses = () => {
    const interfaces = os.networkInterfaces();
    const addresses = [];
    for (const name of Object.keys(interfaces)) {
        for (const net of interfaces[name]) {
            if (net.family === 'IPv4' && !net.internal) {
                addresses.push(net.address);
            }
        }
    }
    return addresses;
};


// --- Start the server ---
// ... (Your startServer function is here, no changes needed)
const startServer = async () => {
    try {
        const connection = await dbPool.getConnection();
        console.log('\x1b[32mDatabase connected successfully!\x1b[0m');
        connection.release();

        const HOST = '0.0.0.0';
        const localIps = getLocalIpAddresses();

        app.listen(PORT, HOST, () => {
            console.log(`\n\x1b[36mFraudShield Server is running!\x1b[0m`);
            console.log(`- \x1b[1mAccess for you (on this computer):\x1b[0m \x1b[34mhttp://localhost:${PORT}\x1b[0m`);
            
            if (localIps.length > 0) {
                console.log(`- \x1b[1mAccess for others on the network:\x1b[0m`);
                localIps.forEach(ip => {
                    console.log(`  \x1b[34mhttp://${ip}:${PORT}\x1b[0m`);
                });
            }
            console.log('\n');
        });

    } catch (error) {
        console.error('\x1b[31m--- DATABASE CONNECTION FAILED --- \x1b[0m');
        console.error(`\x1b[31mError: ${error.message}\x1b[0m`);
        console.error('\x1b[33mPlease check your .env file and ensure the MySQL server is running.\x1b[0m');
        process.exit(1);
    }
}

startServer();