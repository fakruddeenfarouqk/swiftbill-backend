-- SwiftBill Database Schema
-- PostgreSQL
-- Safe to execute more than once.

CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    biz_name VARCHAR(255) NOT NULL,
    biz_address TEXT DEFAULT '',
    biz_contact VARCHAR(255) DEFAULT '',
    biz_logo TEXT DEFAULT '',
    currency VARCHAR(10) DEFAULT 'NGN',
    region VARCHAR(10) DEFAULT 'NG',
    is_premium BOOLEAN DEFAULT FALSE,
    premium_plan VARCHAR(20),
    trial_ends_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

ALTER TABLE users ADD COLUMN IF NOT EXISTS biz_address TEXT DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS biz_contact TEXT DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS biz_logo TEXT DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS currency VARCHAR(10) DEFAULT 'NGN';
ALTER TABLE users ADD COLUMN IF NOT EXISTS region VARCHAR(10) DEFAULT 'NG';
ALTER TABLE users ADD COLUMN IF NOT EXISTS is_premium BOOLEAN DEFAULT FALSE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS premium_plan VARCHAR(20);
ALTER TABLE users ADD COLUMN IF NOT EXISTS trial_ends_at TIMESTAMP;

CREATE TABLE IF NOT EXISTS customers (
    id SERIAL PRIMARY KEY,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    phone_or_email VARCHAR(255) DEFAULT '',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS documents (
    id SERIAL PRIMARY KEY,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    customer_id INT REFERENCES customers(id) ON DELETE SET NULL,
    doc_number VARCHAR(50) NOT NULL,
    doc_type VARCHAR(20) NOT NULL,
    payment_mode VARCHAR(20) NOT NULL,
    subtotal DECIMAL(12,2) NOT NULL,
    discount_amt DECIMAL(12,2) DEFAULT 0,
    tax_amt DECIMAL(12,2) DEFAULT 0,
    total DECIMAL(12,2) NOT NULL,
    amount_paid DECIMAL(12,2) NOT NULL,
    balance_due DECIMAL(12,2) NOT NULL,
    notes TEXT DEFAULT '',
    doc_date DATE DEFAULT CURRENT_DATE,
    business_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(user_id, doc_number)
);

ALTER TABLE documents
ADD COLUMN IF NOT EXISTS business_snapshot JSONB
NOT NULL DEFAULT '{}'::jsonb;

CREATE TABLE IF NOT EXISTS document_items (
    id SERIAL PRIMARY KEY,
    document_id INT NOT NULL
        REFERENCES documents(id) ON DELETE CASCADE,
    description VARCHAR(255) NOT NULL,
    qty DECIMAL(10,2) NOT NULL,
    unit_price DECIMAL(12,2) NOT NULL,
    line_total DECIMAL(12,2) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_documents_user_created
ON documents(user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_customers_user_created
ON customers(user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_document_items_document
ON document_items(document_id);
```[cite: 8]

<FollowUp label="Na turo `schema.sql`. Kana so na turo `server.js` yanzu?" query="Ee, turo min full code din server.js da Turanci."/>
