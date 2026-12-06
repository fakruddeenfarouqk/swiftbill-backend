const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');

const app = express();
app.use(cors());
app.use(express.json());

const pool = new Pool({
  connectionString: process.env.DATABASE_URL || 'postgres://user:password@localhost:5432/swiftbill_db',
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false
});

const JWT_SECRET = process.env.JWT_SECRET || 'super_secret_jwt_key_swiftbill';

const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Rusa damar shiga: Ba ka da Token' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Token ya ƙare ko ba ya aiki' });
    req.user = user;
    next();
  });
};

app.post('/api/auth/register', async (req, res) => {
  const { email, password, bizName, currency } = req.body;
  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    const trialEndsAt = new Date(Date.now() + 3 * 24 * 60 * 60 * 1000);

    const result = await pool.query(
      `INSERT INTO users (email, password_hash, biz_name, currency, trial_ends_at)
       VALUES ($1, $2, $3, $4, $5) RETURNING id, email, biz_name, is_premium, trial_ends_at`,
      [email.toLowerCase(), hashedPassword, bizName, currency || '₦', trialEndsAt]
    );

    const user = result.rows[0];
    const token = jwt.sign({ userId: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, user });
  } catch (err) {
    res.status(400).json({ error: 'Imel ɗin ya riga ya kasance a tsarin.' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  try {
    const result = await pool.query('SELECT * FROM users WHERE email = $1', [email.toLowerCase()]);
    if (result.rows.length === 0) return res.status(400).json({ error: 'Babu wannan mai amfani' });

    const user = result.rows[0];
    const validPass = await bcrypt.compare(password, user.password_hash);
    if (!validPass) return res.status(400).json({ error: 'Kuskuren Imel ko Password' });

    const token = jwt.sign({ userId: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
    delete user.password_hash;
    res.json({ token, user });
  } catch (err) {
    res.status(500).json({ error: 'Kuskure daga server' });
  }
});

app.post('/api/documents', authenticateToken, async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { docNumber, docType, customerName, customerContact, paymentMode, items, subtotal, discountAmt, taxAmt, total, amountPaid, balanceDue, notes } = req.body;

    let custRes = await client.query('SELECT id FROM customers WHERE user_id = $1 AND name = $2', [req.user.userId, customerName]);
    let customerId;
    if (custRes.rows.length === 0) {
      let newCust = await client.query('INSERT INTO customers (user_id, name, phone_or_email) VALUES ($1, $2, $3) RETURNING id', [req.user.userId, customerName, customerContact]);
      customerId = newCust.rows[0].id;
    } else {
      customerId = custRes.rows[0].id;
    }

    const docRes = await client.query(
      `INSERT INTO documents (user_id, customer_id, doc_number, doc_type, payment_mode, subtotal, discount_amt, tax_amt, total, amount_paid, balance_due, notes)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING *`,
      [req.user.userId, customerId, docNumber, docType, paymentMode, subtotal, discountAmt, taxAmt, total, amountPaid, balanceDue, notes]
    );

    const documentId = docRes.rows[0].id;

    for (let item of items) {
      await client.query(
        `INSERT INTO document_items (document_id, description, qty, unit_price, line_total)
         VALUES ($1, $2, $3, $4, $5)`,
        [documentId, item.desc, item.qty, item.price, item.qty * item.price]
      );
    }

    await client.query('COMMIT');
    res.json({ success: true, document: docRes.rows[0] });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(500).json({ error: 'An samu kuskure wajen ajiye takardar' });
  } finally {
    client.release();
  }
});

app.post('/api/webhook/paystack', async (req, res) => {
  const event = req.body;
  if (event.event === 'charge.success') {
    const email = event.data.customer.email;
    const plan = event.data.metadata.plan || 'monthly';

    await pool.query(
      `UPDATE users SET is_premium = TRUE, premium_plan = $1 WHERE email = $2`,
      [plan, email]
    );
  }
  res.sendStatus(200);
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server yana aiki a tashar ${PORT}`));
