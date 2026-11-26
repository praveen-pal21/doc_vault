# Doc Vault

Your personal, encrypted document vault, running free on Cloudflare. It installs on Android as an app.

- **Encrypted on your device.** Files, titles, file names, categories, notes and expiry dates are all encrypted in your browser with AES-256 before upload. Cloudflare only stores scrambled data.
- **Two locks.** A Cloudflare Access login (a code sent to your email) protects the site, and your master password protects the files.
- **Recovery code.** If you forget your master password, the recovery code resets it.
- Categories, search, expiry-date warnings, previews of PDFs, images and text files, editing, deleting, and changing your password.
- **Android app.** Install it from Chrome, and use **Take photo** to scan paper documents.
- Auto-locks after 10 minutes without activity.

> ⚠️ **If you lose both your master password and your recovery code, your files can't be recovered by anyone, including you.** This is what makes the encryption real.

---

## What you need

- A free **Cloudflare account**: <https://dash.cloudflare.com/sign-up>
- A **debit or credit card**. Cloudflare asks for one to turn on R2 storage and Zero Trust, even on the free plans. You're only charged if you go over the free limits. The app stops uploads at 9 GB, below R2's free 10 GB.
- **Node.js 18 or newer** on your computer: <https://nodejs.org>

## Setup (about 20 minutes)

Open a terminal in this folder.

### 1. Install and log in

```bash
npm install
```

```bash
npx wrangler login
```

A browser window opens. Allow access to your Cloudflare account.

### 2. Turn on R2 and create the storage bucket

In the Cloudflare dashboard, open **R2 Object Storage** and click **Purchase R2 / Get started**. You add a payment method, but the free plan costs nothing. Then run:

```bash
npx wrangler r2 bucket create doc-vault-files
```

### 3. Create the database

```bash
npx wrangler d1 create doc-vault-db
```

This prints a `database_id`. Open `wrangler.jsonc` and replace `REPLACE_WITH_YOUR_D1_DATABASE_ID` with it. Then create the tables:

```bash
npm run db:migrate
```

### 4. First deploy

```bash
npm run deploy
```

Wrangler prints your address, for example `https://doc-vault.yourname.workers.dev`. If you open it now you'll see **"Access denied: Cloudflare Access is not configured yet"**. That's expected: the app refuses to work until the login is set up.

### 5. Set up the login (Cloudflare Access, free)

1. In the Cloudflare dashboard, open **Zero Trust**. The first time, choose a **team name**, which becomes your *team domain*, for example `yourname.cloudflareaccess.com`, and choose the **Free** plan.
2. Go to **Access → Applications → Add an application → Self-hosted**.
3. Fill in:
   - **Application name:** `Doc Vault`
   - **Session duration:** `1 week`. This is how often you'll be asked for an email code; your master password is still needed every time.
   - **Domain:** your workers.dev address without `https://`, for example `doc-vault.yourname.workers.dev`.
4. Add a **policy**:
   - Name: `Only me`
   - Action: **Allow**
   - Include: **Emails**, set to *your own email address*
5. For login methods, keep **One-time PIN**, which sends a code to your email. You can also add Google.
6. Save. Then open the application's overview and copy the **Application Audience (AUD) Tag**.

> Shortcut: in **Workers & Pages → doc-vault → Settings → Domains & Routes**, the `workers.dev` row has an **Enable Cloudflare Access** option. It creates the application and shows the AUD tag for you. If you use it, check that its policy allows **only your email**.

### 6. Connect the login to the app

Edit `wrangler.jsonc` and fill in `vars`:

```jsonc
"vars": {
  "TEAM_DOMAIN": "yourname.cloudflareaccess.com",
  "POLICY_AUD": "paste-the-long-AUD-tag-here",
  "OWNER_EMAIL": "you@example.com"
}
```

Deploy again:

```bash
npm run deploy
```

### 7. Create your vault

Open your workers.dev address, enter the email code, then:

1. Choose a **master password** (at least 12 characters).
2. **Save the recovery code** on paper and/or offline. It's shown only once.
3. Upload your documents.

---

## Install it on your Android phone

1. Open your Doc Vault address in **Chrome** on the phone and log in with the email code.
2. Tap the **⋮ menu**, then **Install app** (on some phones it's **Add to Home screen → Install**).
3. Doc Vault appears in your app drawer with its own icon and opens full-screen like a normal app.

On the phone, the **📷 Take photo** button opens the camera so you can scan a paper document straight into the vault.

The app always needs the internet. For safety it never keeps decrypted files on the phone.

---

## Everyday tips

- **Back up important files.** R2 is reliable, but this is a single copy. Every few months, download your most important documents to an offline drive.
- **Lock** when you're done (top-right button). The app also locks itself after 10 minutes without activity.
- **Change password** keeps your recovery code working, and your files don't need re-uploading.
- To update the app after changing code: `npm run deploy`.

## Running locally (optional, for development)

```bash
echo "DEV_BYPASS_AUTH=true" > .dev.vars
```

```bash
npm run db:migrate:local
```

```bash
npm run dev
```

Then open <http://127.0.0.1:8787>. `DEV_BYPASS_AUTH` only works on localhost and `.dev.vars` is never uploaded.

## How it works

```
Phone / browser                          Cloudflare
─────────────────                        ──────────────────────────────
master password ─PBKDF2 600k─▶ key ─┐
recovery code   ─PBKDF2 600k─▶ key ─┼─ unwraps the random VAULT KEY
                                    │
file ─AES-256-GCM(vault key)─▶ ciphertext ──▶ Worker ──▶ R2 bucket (private)
details ─AES-256-GCM─────────▶ ciphertext ──▶ Worker ──▶ D1 database
                                               ▲
                     Cloudflare Access login ──┘ (checked on every request)
```

| File | What it does |
|---|---|
| `src/worker.js` | Backend: checks the Access login, stores and serves encrypted data |
| `public/crypto.js` | All encryption (browser Web Crypto, no libraries) |
| `public/app.js` | The app interface |
| `public/manifest.webmanifest`, `public/sw.js` | Make it installable on Android |
| `migrations/0001_init.sql` | Database tables |
| `wrangler.jsonc` | Cloudflare configuration |
