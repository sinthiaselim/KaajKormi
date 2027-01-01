# KaajKormi — Quick Note on Changes

## What Changed & Why

Before, when someone logged in, the 6-digit **Two-Factor Authentication (2FA) OTP** code was shown directly on the same browser tab (`/verify-2fa`). For real 2FA, the code should **not** appear on the webpage itself.

**Changes made:**
1. **`backend/security.py`** — Changed `DEMO_SHOW_OTP` default from `"true"` to `"false"` so the OTP is hidden from the webpage by default and only printed in the server Terminal (simulating SMS/email delivery without needing real emails).
2. **`backend/templates/auth/verify_2fa.html`** — Added a short message telling the user to check the server console/terminal for the 6-digit code when demo mode is off.
3. **`backend/.gitignore`** — Added `.venv/` so local Python virtual environments don't get pushed to GitHub.

*(If we ever want the code shown on the webpage again for quick testing, just run with `DEMO_SHOW_OTP=true`.)*

---

## How to Run & Test (SQLite — Easiest Way)

### 1. First-time setup (run only once)
```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
DB_ENGINE=sqlite python seed_secure.py
```

### 2. Start the website
```bash
cd backend
source .venv/bin/activate
DB_ENGINE=sqlite python app.py
```
Open **http://127.0.0.1:5000** in your browser.

### 3. Test 2FA
1. Register a new account at `/register` (or use a demo account below).
2. Log in at `/login`.
3. Look at the **Terminal running `app.py`** — you'll see a line like:
   ```text
   [2FA] Verification code for user_id=6: 123456 (expires in 5 min)
   ```
4. Type that 6-digit code on `/verify-2fa` to finish logging in.

Email addresses remain RSA-encrypted in the database. For login and duplicate-email checks, the application decrypts stored addresses and compares them; it does not use a blind-index field or optional TOTP.

### Demo Accounts
- **Admin:** `admin@kaajkormi.local` / `Admin@12345!`
- **Customer:** `customer@kaajkormi.local` / `Customer@123!`
- **Worker:** `kamrul@kaajkormi.local` / `Worker@123!`

### Where to See Encrypted Data & Password Hashes
Log in as **Admin** and open:
- **Raw DB vs Decrypted:** http://127.0.0.1:5000/admin/db-inspector
- **HMAC Integrity Scan:** http://127.0.0.1:5000/admin/integrity
- **Audit Logs:** http://127.0.0.1:5000/admin/audit
- **Active Sessions:** http://127.0.0.1:5000/admin/sessions

---

## Run the Security Tests
```bash
cd backend
source .venv/bin/activate
python verify_security.py
```
