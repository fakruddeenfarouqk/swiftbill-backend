require('dotenv').config();

const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const { Pool } = require('pg');

const app = express();
const PORT = Number(process.env.PORT || 5000);
const JWT_SECRET = process.env.JWT_SECRET || 'dev-only-secret-change-in-production-min-32-chars';
const IS_PRODUCTION = process.env.NODE_ENV === 'production';

if (IS_PRODUCTION && (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32)) {
  throw new Error('A secure JWT_SECRET of at least 32 characters is required.');
}

if (IS_PRODUCTION && !process.env.DATABASE_URL) {
  throw new Error('DATABASE_URL is required.');
}

const allowedOrigins = (process.env.CORS_ORIGIN || '')
  .split(',')
  .map(origin => origin.trim())
  .filter(Boolean);

app.disable('x-powered-by');

app.use(cors({
  origin(origin, callback) {
    if (!origin || !allowedOrigins.length || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }
    return callback(new Error('Origin is not allowed.'));
  },
  methods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

app.use(express.json({
  limit: '10mb',
  verify(req, res, buffer) {
    req.rawBody = Buffer.from(buffer);
  }
}));

app.use(express.static(path.join(__dirname)));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: IS_PRODUCTION ? { rejectUnauthorized: false } : false,
  max: Number(process.env.DB_POOL_MAX || 10),
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

function rateLimit({ windowMs = 900000, max = 30 } = {}) {
  const requests = new Map();

  return (req, res, next) => {
    const key = `${req.ip}:${req.path}`;
    const now = Date.now();
    const current = requests.get(key);

    if (!current || now > current.resetAt) {
      requests.set(key, {
        count: 1,
        resetAt: now + windowMs
      });
      return next();
    }

    current.count += 1;

    if (current.count > max) {
      return res.status(429).json({
        error: 'Too many requests. Please try again later.'
      });
    }

    next();
  };
}

const publicUserFields = `
  id, email, biz_name, biz_address, biz_contact,
  biz_logo, currency, region, is_premium, premium_plan,
  trial_ends_at, created_at
`;

function cleanString(value, max = 255) {
  return typeof value === 'string'
    ? value.trim().slice(0, max)
    : '';
}

function validNumber(value, name, options = {}) {
  const min = options.min ?? 0;
  const max = options.max ?? 9999999999;
  const number = Number(value);

  if (
    !Number.isFinite(number) ||
    number < min ||
    number > max
  ) {
    throw new Error(`${name} is invalid.`);
  }

  return number;
}

function userFromRow(row) {
  return {
    id: row.id,
    email: row.email,
    biz_name: row.biz_name,
    biz_address: row.biz_address || '',
    biz_contact: row.biz_contact || '',
    biz_logo: row.biz_logo || '',
    currency: row.currency || '₦',
    region: row.region || 'NG',
    is_premium: Boolean(row.is_premium),
    premium_plan: row.premium_plan || null,
    trial_ends_at: row.trial_ends_at,
    created_at: row.created_at
  };
}

function authenticateToken(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ')
    ? header.slice(7)
    : '';

  if (!token) {
    return res.status(401).json({
      error: 'Please sign in to continue.'
    });
  }

  jwt.verify(token, JWT_SECRET, (error, user) => {
    if (error) {
      return res.status(401).json({
        error: 'Your session has expired. Please sign in again.'
      });
    }

    req.user = user;
    next();
  });
}

async function initDB() {
  const schemaPath = path.join(__dirname, 'schema.sql');
  const schema = fs.readFileSync(schemaPath, 'utf8');
  await pool.query(schema);
  console.log('SwiftBill database initialized.');
}

async function getDocument(client, userId, documentId) {
  const result = await client.query(
    `SELECT d.*, c.name AS customer_name,
     c.phone_or_email AS customer_contact
     FROM documents d
     LEFT JOIN customers c ON c.id = d.customer_id
     WHERE d.id = $1 AND d.user_id = $2`,
    [documentId, userId]
  );

  if (!result.rows.length) return null;

  const row = result.rows[0];

  const items = await client.query(
    `SELECT description AS desc, qty,
     unit_price AS price
     FROM document_items
     WHERE document_id = $1
     ORDER BY id`,
    [row.id]
  );

  return {
    id: row.id,
    number: row.doc_number,
    type: row.doc_type,
    customer: row.customer_name || 'Customer',
    contact: row.customer_contact || '',
    paymentMode: row.payment_mode,
    subtotal: Number(row.subtotal),
    discountAmt: Number(row.discount_amt),
    taxAmt: Number(row.tax_amt),
    total: Number(row.total),
    amountPaid: Number(row.amount_paid),
    balanceDue: Number(row.balance_due),
    notes: row.notes || '',
    date: row.doc_date,
    createdAt: row.created_at,
    business: row.business_snapshot || {},
    items: items.rows.map(item => ({
      desc: item.desc,
      qty: Number(item.qty),
      price: Number(item.price)
    }))
  };
}

app.get('/api/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');

    res.json({
      status: 'ok',
      database: 'connected',
      service: 'SwiftBill API'
    });
  } catch (error) {
    res.status(503).json({
      status: 'error',
      database: 'unavailable'
    });
  }
});

app.post(
  '/api/auth/register',
  rateLimit({ max: 8 }),
  async (req, res) => {
    const email = cleanString(req.body.email, 255).toLowerCase();
    const password = typeof req.body.password === 'string'
      ? req.body.password
      : '';
    const bizName = cleanString(req.body.bizName, 255);
    const currency = cleanString(req.body.currency || '₦', 10);
    const region = cleanString(req.body.region || 'NG', 10).toUpperCase() || 'NG';

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({
        error: 'Enter a valid email address.'
      });
    }

    if (password.length < 8) {
      return res.status(400).json({
        error: 'Password must contain at least 8 characters.'
      });
    }

    if (!bizName) {
      return res.status(400).json({
        error: 'Business name is required.'
      });
    }

    try {
      const passwordHash = await bcrypt.hash(password, 12);

      const trialEndsAt = new Date(
        Date.now() + 3 * 24 * 60 * 60 * 1000
      );

      const result = await pool.query(
        `INSERT INTO users
         (email, password_hash, biz_name, currency, region, trial_ends_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING ${publicUserFields}`,
        [email, passwordHash, bizName, currency, region, trialEndsAt]
      );

      const user = userFromRow(result.rows[0]);

      const token = jwt.sign(
        { userId: user.id, email: user.email },
        JWT_SECRET,
        { expiresIn: '7d' }
      );

      res.status(201).json({ token, user });
    } catch (error) {
      if (error.code === '23505') {
        return res.status(409).json({
          error: 'This email already has an account. Please sign in.'
        });
      }

      console.error('Registration error:', error);

      res.status(500).json({
        error: 'Account could not be created.'
      });
    }
  }
);

app.post(
  '/api/auth/login',
  rateLimit({ max: 12 }),
  async (req, res) => {
    const email = cleanString(req.body.email, 255).toLowerCase();
    const password = typeof req.body.password === 'string'
      ? req.body.password
      : '';

    if (!email || !password) {
      return res.status(400).json({
        error: 'Enter your email and password.'
      });
    }

    try {
      const result = await pool.query(
        `SELECT ${publicUserFields}, password_hash
         FROM users WHERE email = $1`,
        [email]
      );

      if (!result.rows.length) {
        return res.status(401).json({
          error: 'Incorrect email or password.'
        });
      }

      const row = result.rows[0];

      const passwordMatches = await bcrypt.compare(
        password,
        row.password_hash
      );

      if (!passwordMatches) {
        return res.status(401).json({
          error: 'Incorrect email or password.'
        });
      }

      const user = userFromRow(row);

      const token = jwt.sign(
        { userId: user.id, email: user.email },
        JWT_SECRET,
        { expiresIn: '7d' }
      );

      res.json({ token, user });
    } catch (error) {
      console.error('Login error:', error);

      res.status(500).json({
        error: 'Sign-in is temporarily unavailable.'
      });
    }
  }
);

app.post('/api/auth/change-password', authenticateToken, async (req, res) => {
  const currentPassword = typeof req.body.currentPassword === 'string'
    ? req.body.currentPassword
    : '';
  const newPassword = typeof req.body.newPassword === 'string'
    ? req.body.newPassword
    : '';

  if (newPassword.length < 8) {
    return res.status(400).json({
      error: 'New password must contain at least 8 characters.'
    });
  }

  try {
    const found = await pool.query(
      'SELECT id, password_hash FROM users WHERE id = $1',
      [req.user.userId]
    );

    if (!found.rows.length) {
      return res.status(404).json({ error: 'Account not found.' });
    }

    const row = found.rows[0];
    if (currentPassword) {
      const matches = await bcrypt.compare(currentPassword, row.password_hash);
      if (!matches) {
        return res.status(401).json({ error: 'Current password is incorrect.' });
      }
    }

    const newHash = await bcrypt.hash(newPassword, 12);
    await pool.query(
      'UPDATE users SET password_hash = $1 WHERE id = $2',
      [newHash, req.user.userId]
    );

    res.json({ success: true });
  } catch (error) {
    console.error('Password change error:', error);
    res.status(500).json({ error: 'Could not update password.' });
  }
});

app.get('/api/profile', authenticateToken, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT ${publicUserFields}
       FROM users WHERE id = $1`,
      [req.user.userId]
    );

    if (!result.rows.length) {
      return res.status(404).json({
        error: 'Account not found.'
      });
    }

    res.json({
      user: userFromRow(result.rows[0])
    });
  } catch (error) {
    console.error('Profile error:', error);

    res.status(500).json({
      error: 'Could not load business profile.'
    });
  }
});

app.patch('/api/profile', authenticateToken, async (req, res) => {
  const bizName = cleanString(req.body.bizName, 255);
  const bizAddress = cleanString(req.body.bizAddress, 2000);
  const bizContact = cleanString(req.body.bizContact, 255);
  const currency = cleanString(req.body.currency, 10) || '₦';
  const region = cleanString(req.body.region || 'NG', 10).toUpperCase() || 'NG';
  const bizLogo = typeof req.body.bizLogo === 'string'
    ? req.body.bizLogo.trim()
    : '';

  if (!bizName) {
    return res.status(400).json({
      error: 'Business name is required.'
    });
  }

  if (bizLogo.length > 6 * 1024 * 1024) {
    return res.status(413).json({
      error: 'Logo is too large.'
    });
  }

  if (
    bizLogo &&
    !/^data:image\/(png|jpeg|jpg|webp|gif);base64,/i.test(bizLogo)
  ) {
    return res.status(400).json({
      error: 'Invalid image format.'
    });
  }

  try {
    const result = await pool.query(
      `UPDATE users
       SET biz_name=$1, biz_address=$2, biz_contact=$3,
       biz_logo=$4, currency=$5, region=$6
       WHERE id=$7
       RETURNING ${publicUserFields}`,
      [
        bizName,
        bizAddress,
        bizContact,
        bizLogo,
        currency,
        region,
        req.user.userId
      ]
    );

    if (!result.rows.length) {
      return res.status(404).json({
        error: 'Account not found.'
      });
    }

    res.json({
      user: userFromRow(result.rows[0])
    });
  } catch (error) {
    console.error('Profile update error:', error);

    res.status(500).json({
      error: 'Business profile could not be saved.'
    });
  }
});

app.post('/api/subscription/upgrade', authenticateToken, async (req, res) => {
  const plan = cleanString(req.body.plan || 'monthly', 20).toLowerCase();
  const validPlan = plan === 'yearly' ? 'yearly' : 'monthly';

  try {
    const result = await pool.query(
      `UPDATE users
       SET is_premium = TRUE, premium_plan = $1
       WHERE id = $2
       RETURNING ${publicUserFields}`,
      [validPlan, req.user.userId]
    );

    if (!result.rows.length) {
      return res.status(404).json({ error: 'Account not found.' });
    }

    res.json({
      success: true,
      user: userFromRow(result.rows[0])
    });
  } catch (error) {
    console.error('Subscription upgrade error:', error);
    res.status(500).json({ error: 'Could not activate Premium plan.' });
  }
});

app.get('/api/customers', authenticateToken, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, name, phone_or_email AS phone, created_at
       FROM customers
       WHERE user_id=$1
       ORDER BY name ASC`,
      [req.user.userId]
    );

    res.json({ customers: result.rows });
  } catch (error) {
    console.error('Customer fetch error:', error);

    res.status(500).json({
      error: 'Could not load customers.'
    });
  }
});

app.post('/api/customers', authenticateToken, async (req, res) => {
  const name = cleanString(req.body.name, 255);
  const phone = cleanString(req.body.phone, 255);

  if (!name) {
    return res.status(400).json({
      error: 'Customer name is required.'
    });
  }

  try {
    const result = await pool.query(
      `INSERT INTO customers(user_id, name, phone_or_email)
       VALUES($1, $2, $3)
       RETURNING id, name, phone_or_email AS phone, created_at`,
      [req.user.userId, name, phone]
    );

    res.status(201).json({
      customer: result.rows[0]
    });
  } catch (error) {
    console.error('Customer save error:', error);

    res.status(500).json({
      error: 'Customer could not be saved.'
    });
  }
});

app.get('/api/documents', authenticateToken, async (req, res) => {
  const client = await pool.connect();

  try {
    const result = await client.query(
      `SELECT id FROM documents
       WHERE user_id=$1
       ORDER BY created_at DESC
       LIMIT 1000`,
      [req.user.userId]
    );

    const documents = [];

    for (const row of result.rows) {
      documents.push(
        await getDocument(client, req.user.userId, row.id)
      );
    }

    res.json({ documents });
  } catch (error) {
    console.error('History error:', error);

    res.status(500).json({
      error: 'Could not load document history.'
    });
  } finally {
    client.release();
  }
});

app.get('/api/documents/:id', authenticateToken, async (req, res) => {
  const client = await pool.connect();

  try {
    const document = await getDocument(
      client,
      req.user.userId,
      Number(req.params.id)
    );

    if (!document) {
      return res.status(404).json({
        error: 'Document not found.'
      });
    }

    res.json({ document });
  } catch (error) {
    console.error('Document fetch error:', error);

    res.status(500).json({
      error: 'Could not load document.'
    });
  } finally {
    client.release();
  }
});

app.post('/api/documents', authenticateToken, async (req, res) => {
  const client = await pool.connect();

  try {
    const body = req.body || {};

    const docNumber = cleanString(body.docNumber, 50);
    const docType = cleanString(body.docType, 20).toUpperCase();
    const customerName = cleanString(body.customerName, 255);
    const customerContact = cleanString(body.customerContact, 255);
    const paymentMode = cleanString(body.paymentMode, 20).toUpperCase();

    if (!docNumber || !customerName) {
      return res.status(400).json({
        error: 'Document number and customer name are required.'
      });
    }

    if (!['INVOICE', 'RECEIPT', 'QUOTATION'].includes(docType)) {
      return res.status(400).json({
        error: 'Invalid document type.'
      });
    }

    if (!['FULL', 'HALF', 'CREDIT', 'CUSTOM'].includes(paymentMode)) {
      return res.status(400).json({
        error: 'Invalid payment mode.'
      });
    }

    if (
      !Array.isArray(body.items) ||
      body.items.length < 1 ||
      body.items.length > 100
    ) {
      return res.status(400).json({
        error: 'Add between 1 and 100 items.'
      });
    }

    const items = body.items.map(item => {
      const description = cleanString(item.desc, 255);

      if (!description) {
        throw new Error('Every item needs a description.');
      }

      const qty = validNumber(item.qty, 'Quantity', {
        min: 0.0001,
        max: 10000000
      });

      const price = validNumber(item.price, 'Unit price');

      return {
        description,
        qty,
        price,
        lineTotal: Math.round(qty * price * 100) / 100
      };
    });

    const subtotal = Math.round(
      items.reduce((sum, item) => sum + item.lineTotal, 0) * 100
    ) / 100;

    const discountAmt = validNumber(
      body.discountAmt ?? 0,
      'Discount'
    );

    const taxAmt = validNumber(
      body.taxAmt ?? 0,
      'Tax'
    );

    const total = Math.round(
      Math.max(0, subtotal - discountAmt + taxAmt) * 100
    ) / 100;

    const amountPaid = validNumber(
      body.amountPaid ?? 0,
      'Amount paid',
      { max: total }
    );

    const balanceDue = Math.round(
      (total - amountPaid) * 100
    ) / 100;

    if (discountAmt > subtotal) {
      return res.status(400).json({
        error: 'Discount cannot exceed subtotal.'
      });
    }

    if (Math.abs(Number(body.total) - total) > 0.02) {
      return res.status(400).json({
        error: 'Invoice totals do not match.'
      });
    }

    await client.query('BEGIN');

    const existing = await client.query(
      `SELECT id FROM customers
       WHERE user_id=$1 AND lower(name)=lower($2)
       ORDER BY id LIMIT 1`,
      [req.user.userId, customerName]
    );

    let customerId = existing.rows[0]?.id;

    if (!customerId) {
      const customer = await client.query(
        `INSERT INTO customers(user_id,name,phone_or_email)
         VALUES($1,$2,$3) RETURNING id`,
        [req.user.userId, customerName, customerContact]
      );

      customerId = customer.rows[0].id;
    }

    const profileResult = await client.query(
      `SELECT ${publicUserFields}
       FROM users WHERE id=$1`,
      [req.user.userId]
    );

    const profile = userFromRow(profileResult.rows[0]);

    const businessSnapshot = {
      name: profile.biz_name,
      address: profile.biz_address,
      contact: profile.biz_contact || profile.email,
      logo: profile.biz_logo,
      currency: profile.currency
    };

    const inserted = await client.query(
      `INSERT INTO documents(
        user_id, customer_id, doc_number, doc_type,
        payment_mode, subtotal, discount_amt, tax_amt,
        total, amount_paid, balance_due, notes,
        business_snapshot
      )
      VALUES(
        $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13
      )
      RETURNING id`,
      [
        req.user.userId,
        customerId,
        docNumber,
        docType,
        paymentMode,
        subtotal,
        discountAmt,
        taxAmt,
        total,
        amountPaid,
        balanceDue,
        cleanString(body.notes, 5000),
        businessSnapshot
      ]
    );

    for (const item of items) {
      await client.query(
        `INSERT INTO document_items(
          document_id, description, qty, unit_price, line_total
        )
        VALUES($1,$2,$3,$4,$5)`,
        [
          inserted.rows[0].id,
          item.description,
          item.qty,
          item.price,
          item.lineTotal
        ]
      );
    }

    await client.query('COMMIT');

    const document = await getDocument(
      client,
      req.user.userId,
      inserted.rows[0].id
    );

    res.status(201).json({
      success: true,
      document
    });
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});

    if (error.code === '23505') {
      return res.status(409).json({
        error: 'This document number already exists.'
      });
    }

    console.error('Document save error:', error);

    res.status(500).json({
      error: error.message || 'Document could not be saved.'
    });
  } finally {
    client.release();
  }
});

app.patch(
  '/api/documents/:id/payment',
  authenticateToken,
  async (req, res) => {
    const client = await pool.connect();

    try {
      await client.query('BEGIN');

      const found = await client.query(
        `SELECT id, total FROM documents
         WHERE id=$1 AND user_id=$2 FOR UPDATE`,
        [Number(req.params.id), req.user.userId]
      );

      if (!found.rows.length) {
        await client.query('ROLLBACK');

        return res.status(404).json({
          error: 'Document not found.'
        });
      }

      const total = Number(found.rows[0].total);

      const amountPaid = validNumber(
        req.body.amountPaid,
        'Amount paid',
        { max: total }
      );

      const balanceDue = Math.round(
        (total - amountPaid) * 100
      ) / 100;

      const mode = balanceDue === 0
        ? 'FULL'
        : amountPaid === 0
          ? 'CREDIT'
          : 'CUSTOM';

      await client.query(
        `UPDATE documents
         SET amount_paid=$1, balance_due=$2, payment_mode=$3
         WHERE id=$4 AND user_id=$5`,
        [
          amountPaid,
          balanceDue,
          mode,
          Number(req.params.id),
          req.user.userId
        ]
      );

      await client.query('COMMIT');

      res.json({
        success: true,
        amountPaid,
        balanceDue,
        paymentMode: mode
      });
    } catch (error) {
      await client.query('ROLLBACK').catch(() => {});

      res.status(400).json({
        error: error.message || 'Payment update failed.'
      });
    } finally {
      client.release();
    }
  }
);

app.delete(
  '/api/documents/:id',
  authenticateToken,
  async (req, res) => {
    try {
      const result = await pool.query(
        `DELETE FROM documents
         WHERE id=$1 AND user_id=$2
         RETURNING id`,
        [Number(req.params.id), req.user.userId]
      );

      if (!result.rows.length) {
        return res.status(404).json({
          error: 'Document not found.'
        });
      }

      res.json({ success: true });
    } catch (error) {
      console.error('Document delete error:', error);

      res.status(500).json({
        error: 'Document could not be deleted.'
      });
    }
  }
);

app.post('/api/webhook/paystack', async (req, res) => {
  const secret = process.env.PAYSTACK_SECRET_KEY;
  const signature = req.headers['x-paystack-signature'];

  if (!secret || !signature || !req.rawBody) {
    return res.sendStatus(401);
  }

  const expected = crypto
    .createHmac('sha512', secret)
    .update(req.rawBody)
    .digest('hex');

  const provided = Buffer.from(String(signature));
  const expectedBuffer = Buffer.from(expected);

  if (
    provided.length !== expectedBuffer.length ||
    !crypto.timingSafeEqual(provided, expectedBuffer)
  ) {
    return res.sendStatus(401);
  }

  res.sendStatus(200);
});

app.use((error, req, res, next) => {
  console.error('API error:', error);

  if (res.headersSent) {
    return next(error);
  }

  res.status(error.status || 500).json({
    error: 'An unexpected server error occurred.'
  });
});

async function start() {
  await initDB();

  app.listen(PORT, () => {
    console.log(`SwiftBill API running on port ${PORT}`);
  });
}

start().catch(error => {
  console.error('SwiftBill startup failed:', error);
  process.exit(1);
});

module.exports = {
  app,
  pool,
  initDB
};
```[cite: 9]

<FollowUp label="Na turo `server.js`. Kana so na turo cikakken `index.html` yanzu?" query="Ee, turo min full code din index.html da Turanci."/>
