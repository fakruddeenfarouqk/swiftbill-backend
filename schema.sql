CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    biz_name VARCHAR(255) NOT NULL,
    biz_address TEXT,
    biz_contact VARCHAR(255),
    biz_logo TEXT,
    currency VARCHAR(10) DEFAULT '₦',
    is_premium BOOLEAN DEFAULT FALSE,
    premium_plan VARCHAR(20),
    trial_ends_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE customers (
    id SERIAL PRIMARY KEY,
    user_id INT REFERENCES users(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    phone_or_email VARCHAR(255),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE documents (
    id SERIAL PRIMARY KEY,
    user_id INT REFERENCES users(id) ON DELETE CASCADE,
    customer_id INT REFERENCES customers(id) ON DELETE SET NULL,
    doc_number VARCHAR(50) NOT NULL,
    doc_type VARCHAR(20) NOT NULL,
    payment_mode VARCHAR(20) NOT NULL,
    subtotal DECIMAL(12,2) NOT NULL,
    discount_amt DECIMAL(12,2) DEFAULT 0.00,
    tax_amt DECIMAL(12,2) DEFAULT 0.00,
    total DECIMAL(12,2) NOT NULL,
    amount_paid DECIMAL(12,2) NOT NULL,
    balance_due DECIMAL(12,2) NOT NULL,
    notes TEXT,
    doc_date DATE DEFAULT CURRENT_DATE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE document_items (
    id SERIAL PRIMARY KEY,
    document_id INT REFERENCES documents(id) ON DELETE CASCADE,
    description VARCHAR(255) NOT NULL,
    qty DECIMAL(10,2) NOT NULL,
    unit_price DECIMAL(12,2) NOT NULL,
    line_total DECIMAL(12,2) NOT NULL
);
