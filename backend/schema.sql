-- KaajKormi Security-Hardened Schema (MySQL)
-- CSE447 Lab Project: All PII, posts, messages, reviews, payments, audit logs,
-- and private keys are stored encrypted using from-scratch RSA & ECC-ElGamal.
-- Passwords are stored salted & hashed with from-scratch PBKDF2-HMAC-SHA256.
-- Every critical record is protected with an HMAC-SHA256 integrity tag (integrity_tag).

CREATE TABLE IF NOT EXISTS encryption_keys (
    id INT AUTO_INCREMENT PRIMARY KEY,
    key_id VARCHAR(64) NOT NULL UNIQUE,
    algorithm ENUM('RSA', 'ECC', 'MAC', 'BLIND_IDX') NOT NULL,
    version INT NOT NULL,
    status ENUM('active', 'retired', 'revoked') NOT NULL DEFAULT 'active',
    encrypted_by_algorithm VARCHAR(32) NOT NULL,
    public_key LONGTEXT NOT NULL,
    encrypted_private_key LONGTEXT NOT NULL,
    key_fingerprint VARCHAR(128) NOT NULL,
    created_by INT NULL,
    created_at VARCHAR(32) NOT NULL,
    rotated_at VARCHAR(32) NULL,
    integrity_tag VARCHAR(64) NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name LONGTEXT NOT NULL,
    email LONGTEXT NOT NULL,
    email_lookup_hash VARCHAR(64) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL,
    role ENUM('customer', 'worker', 'admin') NOT NULL,
    phone LONGTEXT,
    address LONGTEXT,
    loyalty_points INT DEFAULT 0,
    encrypted_totp_secret LONGTEXT NULL,
    is_active TINYINT(1) DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at VARCHAR(32) NULL,
    integrity_tag VARCHAR(64) NOT NULL
);

CREATE TABLE IF NOT EXISTS user_keys (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL UNIQUE,
    rsa_public_key LONGTEXT NOT NULL,
    encrypted_rsa_private_key LONGTEXT NOT NULL,
    rsa_fingerprint VARCHAR(128) NOT NULL,
    ecc_public_key LONGTEXT NOT NULL,
    encrypted_ecc_private_key LONGTEXT NOT NULL,
    ecc_fingerprint VARCHAR(128) NOT NULL,
    created_at VARCHAR(32) NOT NULL,
    updated_at VARCHAR(32) NOT NULL,
    integrity_tag VARCHAR(64) NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS workers (
    user_id INT PRIMARY KEY,
    job_category VARCHAR(50) NOT NULL,
    wage DECIMAL(10, 2) NOT NULL,
    experience INT DEFAULT 0,
    skills LONGTEXT,
    availability TINYINT(1) DEFAULT 1,
    rating_avg DECIMAL(3, 2) DEFAULT 0.00,
    integrity_tag VARCHAR(64) NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS posts (
    id INT AUTO_INCREMENT PRIMARY KEY,
    author_id INT NOT NULL,
    title LONGTEXT NOT NULL,
    content LONGTEXT NOT NULL,
    category VARCHAR(50) NOT NULL DEFAULT 'general',
    key_id VARCHAR(64) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at VARCHAR(32) NULL,
    integrity_tag VARCHAR(64) NOT NULL,
    FOREIGN KEY (author_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS requests (
    id INT AUTO_INCREMENT PRIMARY KEY,
    customer_id INT NOT NULL,
    worker_id INT NOT NULL,
    status ENUM('pending', 'accepted', 'completed', 'rejected', 'cancelled') DEFAULT 'pending',
    request_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    scheduled_date TIMESTAMP NULL,
    integrity_tag VARCHAR(64) NOT NULL,
    FOREIGN KEY (customer_id) REFERENCES users(id),
    FOREIGN KEY (worker_id) REFERENCES workers(user_id)
);

CREATE TABLE IF NOT EXISTS payments (
    id INT AUTO_INCREMENT PRIMARY KEY,
    request_id INT NOT NULL,
    amount_paid DECIMAL(10, 2) NOT NULL,
    payment_method ENUM('cash', 'bkash', 'card') NOT NULL,
    status ENUM('pending', 'paid') DEFAULT 'pending',
    sender_name LONGTEXT,
    sender_number LONGTEXT,
    transaction_id LONGTEXT,
    payment_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    integrity_tag VARCHAR(64) NOT NULL,
    FOREIGN KEY (request_id) REFERENCES requests(id)
);

CREATE TABLE IF NOT EXISTS reviews (
    id INT AUTO_INCREMENT PRIMARY KEY,
    request_id INT NOT NULL,
    rating INT NOT NULL CHECK (rating >= 1 AND rating <= 5),
    comment LONGTEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    integrity_tag VARCHAR(64) NOT NULL,
    FOREIGN KEY (request_id) REFERENCES requests(id)
);

CREATE TABLE IF NOT EXISTS messages (
    id INT AUTO_INCREMENT PRIMARY KEY,
    sender_id INT NOT NULL,
    receiver_id INT NOT NULL,
    message LONGTEXT,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    integrity_tag VARCHAR(64) NOT NULL,
    FOREIGN KEY (sender_id) REFERENCES users(id),
    FOREIGN KEY (receiver_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS two_factor_challenges (
    id INT AUTO_INCREMENT PRIMARY KEY,
    challenge_token_hash VARCHAR(64) NOT NULL UNIQUE,
    user_id INT NOT NULL,
    otp_salt VARCHAR(32) NOT NULL,
    otp_hash VARCHAR(64) NOT NULL,
    encrypted_otp LONGTEXT NOT NULL,
    attempts INT DEFAULT 0,
    expires_at VARCHAR(32) NOT NULL,
    used TINYINT(1) DEFAULT 0,
    ip_address_hash VARCHAR(64),
    browser_hash VARCHAR(64),
    created_at VARCHAR(32) NOT NULL,
    integrity_tag VARCHAR(64) NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS sessions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    user_id INT NOT NULL,
    role VARCHAR(20) NOT NULL,
    csrf_token VARCHAR(64) NOT NULL,
    ip_address_hash VARCHAR(64) NOT NULL,
    browser_hash VARCHAR(64) NOT NULL,
    created_at VARCHAR(32) NOT NULL,
    last_activity VARCHAR(32) NOT NULL,
    expires_at VARCHAR(32) NOT NULL,
    is_revoked TINYINT(1) DEFAULT 0,
    integrity_tag VARCHAR(64) NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    actor_id INT NULL,
    event_type VARCHAR(64) NOT NULL,
    target VARCHAR(128),
    encrypted_details LONGTEXT,
    ip_address_hash VARCHAR(64),
    previous_integrity_tag VARCHAR(64) NOT NULL,
    created_at VARCHAR(32) NOT NULL,
    integrity_tag VARCHAR(64) NOT NULL
);
