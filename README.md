# Aurora Creative — Full-Stack App (Real Email OTP + Admin Panel)

This package includes:
- **Warm sand/cream Client Form** (private 3-step form: Editor Name / New Editor, Project Details, Payment Proof upload)
- **Protected Admin Panel** (Dashboard chart, Projects & Payment Proofs viewer, Editor Management with WhatsApp numbers, 20% Commission Ledger, CSV Export)
- **Real SMTP Email OTP Verification** (via Nodemailer)
- **Disposable/Temporary Email Blocking** (server-side validation)
- **Password Hashing** (`scrypt` + timing-safe comparison) and HMAC-signed Admin session tokens
- **Direct WhatsApp Message Generator** using your exact Aurora Creative template

## 1. Local Setup

1. Install **Node.js 18+**.
2. Open a terminal inside this folder and install packages:
   ```bash
   npm install
   ```
3. Copy `.env.example` to `.env`:
   ```bash
   cp .env.example .env
   ```
   (On Windows PowerShell: `copy .env.example .env`)
4. Edit `.env` with your **real SMTP credentials** so OTP emails are delivered.

### Using Gmail SMTP (Free & Easy)
1. Enable **2-Step Verification** on your Google Account.
2. Go to **Google Account → Security → App passwords**.
3. Create a new App Password (16 characters).
4. Set in `.env`:
   ```env
   SMTP_HOST=smtp.gmail.com
   SMTP_PORT=465
   SMTP_SECURE=true
   SMTP_USER=yourgmail@gmail.com
   SMTP_PASS=abcd efgh ijkl mnop
   SMTP_FROM="Aurora Creative <yourgmail@gmail.com>"
   ```

5. Start the server:
   ```bash
   npm start
   ```
6. Open `http://localhost:3000` in your browser.

Default initial Admin login (change it immediately inside **Settings** after starting):
- **Email:** `INITIAL_ADMIN_EMAIL` in `.env` (default `admin@auroracreative.in`)
- **Password:** `INITIAL_ADMIN_PASSWORD` in `.env` (default `Aurora@2026`)

## 2. Deploy Online (Render / Railway / VPS)

1. Push this folder to a private GitHub repository (never commit `.env`).
2. Create a new **Web Service** on Render or Railway.
3. Build command: `npm install`
4. Start command: `npm start`
5. Add all variables from `.env.example` in the platform's **Environment Variables** tab.
6. Done! Your site will serve both the Client Portal and the OTP-secured Admin Panel from one URL.

> **Production Note:** Data is saved in `data/db.json` and payment proofs in `uploads/` for zero-config startup. On ephemeral hosts (like free-tier Render), attach a persistent disk for `data/` and `uploads/`, or swap the storage helper for MongoDB/PostgreSQL + S3/Cloudinary later.
