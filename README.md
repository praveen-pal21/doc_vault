# Doc Vault

Your personal, encrypted document vault and password manager on Cloudflare's free plan. **No credit card needed.** It installs on Android as an app.

- **Encrypted on your device.** Files, titles, file names, categories, notes, expiry dates and saved passwords are all encrypted in your browser with AES-256 before upload. Cloudflare only stores scrambled data.
- **Real login.** Your master password unlocks a 12-hour session. Changing it logs out every other device.
- **Lock-out resistant rate limiting.** Devices you've logged in on before can't be locked out by strangers' wrong guesses, even on a shared mobile IP.
- **Security tools:** new recovery code, full key rotation after a suspected leak, and log out of other devices.
- **Strong passwords only.** A strength meter (zxcvbn) rejects easy-to-guess master passwords.
- Categories, search, expiry-date warnings, previews of PDFs, images and text files, editing and deleting.
- **🔑 Password manager.** Save logins (name, username, password, website, notes) with copy buttons and a strong-password generator.
- **Android app.** Install it from Chrome, and use **📷 Take photo** to scan paper documents.
- Auto-locks after 10 minutes without activity.

**Free limits:** 1 GB of storage in total and up to 24 MB per file. That's hundreds of scanned documents.

> ⚠️ **If you lose both your master password and your recovery code, your files can't be recovered by anyone, including you.** This is what makes the encryption real.

---

## Setup, all in the browser (about 20 minutes)

You need a free Cloudflare account (<https://dash.cloudflare.com/sign-up>) and this code in your GitHub repository.

### 1. Create the file storage (Workers KV)
1. In the Cloudflare dashboard, go to **Storage & databases → Workers KV → Create instance** (or **Create namespace**).
2. Name it `doc-vault-files` and click **Create**.
3. **Copy its ID**, a long code like `0f2ac74b...`.

### 2. Create the database (D1)
1. Go to **Storage & databases → D1 SQLite Database → Create**.
2. Name it `doc-vault-db` and click **Create**.
3. **Copy its Database ID**.
4. Open the **Console** tab. Paste the contents of each file below **in order**, clicking **Execute** after each one:
   1. [`migrations/0001_init.sql`](migrations/0001_init.sql)
   2. [`migrations/0002_passwords.sql`](migrations/0002_passwords.sql)
   3. [`migrations/0003_login.sql`](migrations/0003_login.sql)
   4. [`migrations/0004_rotation_devices.sql`](migrations/0004_rotation_devices.sql)
5. Type `/tables` and click **Execute**. You should see `devices`, `files`, `login_failures`, `passwords`, `sessions` and `vault`.

### 3. Put both IDs into the code
On GitHub, open `wrangler.jsonc` → ✏️ **Edit**:
- replace the KV `id` with the **KV ID** from step 1
- replace `database_id` with the **Database ID** from step 2

Then click **Commit changes**.

### 4. Deploy from GitHub
1. In Cloudflare, go to **Compute → Workers & Pages → Create → Import a repository**.
2. Connect your GitHub account and select this repository.
3. Set:
   - **Project name:** `doc-vault`, which must match `name` in `wrangler.jsonc`
   - **Build command:** leave empty
   - **Deploy command:** `npx wrangler deploy`
4. Click **Deploy** and wait 1–2 minutes.

### 5. Add two secrets (recommended)
In Cloudflare, go to **Workers & Pages → doc-vault → Settings → Variables and Secrets → Add**. Choose type **Secret** for both, because secrets are kept when GitHub redeploys the app.

| Name | Value | What it does |
|---|---|---|
| `SERVER_KEY` | A long random value. Use **Generate** in the Passwords tab, or any 30+ random characters. | Seals your password-locked key and login hash, so **a copy of the database alone can't be used to guess your password**. |
| `SETUP_CODE` | Anything only you know, e.g. `blue-mango-42` | Until you create your vault, nobody else can create it first. |

**About `SERVER_KEY`:** Cloudflare never shows a secret again after you save it. If it's ever deleted or changed, your master password stops working until you use **"Forgot your password?" with your recovery code**. Your files are not lost: the recovery code doesn't depend on `SERVER_KEY`. You can add `SERVER_KEY` later too; your vault switches to it on your next unlock.

### 6. Create your vault
1. Open your address, like `https://doc-vault.yourname.workers.dev`.
2. Choose a master password of **4–5 random words**, like `tiger-lamp-river-cloud-mango`. The meter must show **Strong** or **Very strong**.
3. **Write the recovery code on paper.** It's shown only once, and it alone can unlock your vault.
4. Upload your documents.

From now on, every change you commit on GitHub deploys automatically.

---

## Updating an existing Doc Vault

1. In the D1 **Console**, run whichever of these you haven't run yet, **in order**: [`0002_passwords.sql`](migrations/0002_passwords.sql), [`0003_login.sql`](migrations/0003_login.sql), [`0004_rotation_devices.sql`](migrations/0004_rotation_devices.sql). If you're unsure, type `/tables`:
   - no `passwords` table → you need 0002
   - no `sessions` table → you need 0003
   - no `devices` table → you need 0004
2. Optional: add the `SERVER_KEY` secret (step 5 above).
3. Upload the new code to GitHub. Cloudflare redeploys automatically.
4. Open the app and unlock. If your vault was created before the secure login, it's upgraded automatically and you get a **new recovery code**. Write it down; the old one stops working.

If you unlock before running the SQL, the app tells you which file to run.

---

## Install it on your Android phone

1. Open your Doc Vault address in **Chrome** on the phone.
2. Tap the **⋮ menu**, then **Install app** (or **Add to Home screen → Install**).
3. Doc Vault appears in your app drawer with its own icon and opens full-screen.

Use **📷 Take photo** to scan a paper document straight into the vault. The app needs the internet and never keeps decrypted files on the phone.

---

## Saved passwords

Open the **🔑 Passwords** tab:
- **+ Add password** saves a login. **Generate** creates a strong random 20-character password.
- **Copy password** copies it, and your clipboard will be cleared after 30 seconds (where the browser allows it). This also clears anything you copied afterwards. **Show** reveals a password for 20 seconds.

> Don't save your Doc Vault **master password** or **recovery code** in here: you need them to get in.

## The Security menu

Tap **Security** (top right):

| Button | When to use it | What happens |
|---|---|---|
| **Change master password** | Any time | New password; every other device is logged out. |
| **New recovery code** | Your recovery code may have been seen | The old code stops working at once; other devices are logged out. Needs your current password. |
| **Rotate all keys** | Someone may have got **into** your vault (knew your password or recovery code) | A new vault key is created and **every document and password is re-encrypted** with it. You get a new recovery code, and every other device is logged out and forgotten. Anything stolen before can't be combined with the new keys. |
| **Log out other devices** | You lost a phone, or used a shared computer | Ends other sessions and forgets other trusted devices. |

**Key rotation, in practice:**
- It downloads, re-encrypts and re-uploads every file, so allow a few minutes for a few hundred MB on a phone.
- If it's interrupted (closed app, lost signal), your data is safe. Unlock again and press **Finish now**; it continues where it stopped.
- While it's unfinished, use the **new** recovery code shown when it started. "Forgot your password?" with that code also finishes the rotation for you.
- Workers KV's free plan allows 1,000 file writes a day. With more than about 1,000 files, a rotation finishes the next day: just press **Finish now** again.

## If your password or recovery code leaks

| What leaked | Do this |
|---|---|
| **Recovery code only** (you still have your password) | **Security → New recovery code.** If the person may have used it, also **Rotate all keys**. |
| **Master password** | **Security → Rotate all keys.** It asks for your current password and gives you a new recovery code. Then **change your master password**. |
| **You're locked out** (someone changed your password using the recovery code) | Use **"Forgot your password?"** with your recovery code, then **Rotate all keys** straight away. Whoever acts first wins, so act quickly and keep the code safe. |

Anyone who was already inside could have downloaded copies of files before you acted. Rotation makes sure they can't read anything new, but it can't undo what they already took.

## Everyday tips

- **Lock** when you're done (top-right button). This also logs out on the server. The app locks itself after 10 minutes without activity, and sessions end after 12 hours.
- **Back up**: every few months, download your most important documents to an offline drive.
- Turn on **two-factor authentication** for your **GitHub** and **Cloudflare** accounts, and keep others out of both. They control the code your browser runs.

## How safe is it?

**What it protects against**
- **Cloudflare, or anyone who breaks into Cloudflare's storage,** sees only scrambled data. Your password, your recovery code and the keys that decrypt your data never leave your device.
- **Visitors to your website can't guess offline.** The locked vault key is only sent after a correct login.
- **Guessing through the website is slow.** Every attempt is counted before the password is checked, in one database step, so sending many guesses at once doesn't help.
  - **Your trusted devices** (any phone or computer where you've logged in before) have their own counter. After 5 wrong attempts *on that device*, it waits 1 minute, then 2, 4 and so on up to 24 hours. Strangers' guesses never count against it.
  - **Unknown devices:** after 5 wrong attempts from one network, the same growing waits apply. After 50 attempts from unknown devices in an hour, all *unknown* devices pause for 15 minutes. Your trusted devices are not affected.
- **A copy of the database alone isn't enough to guess offline** if `SERVER_KEY` is set: the password-locked key and login hash are sealed with it.

**Limits to know about**
- **If someone gets both the database and `SERVER_KEY`** (for example by taking over your Cloudflare account), they can guess your password offline. Each guess costs 600,000 rounds of PBKDF2, so a strong password from the meter is what really protects you. The recovery code is 160 random bits and can't be guessed.
- **A new device on a busy shared network** may have to wait if strangers on the same network have been guessing. Use one of your trusted devices, or wait.
- **Whoever holds your recovery code** can reset your password. Keep it on paper, and use **New recovery code** if it may have been seen.
- **A web app can only be as trustworthy as the server that delivers its code.** If your GitHub or Cloudflare account were taken over, an attacker could change the app to capture your password. Use 2FA on both.
- **Cloudflare can see some metadata:** how many files and passwords you have, their sizes and when they changed. It can't see what they are.
- **Your name is shown** on the public unlock screen, and it's also in the strength checker's list of easy guesses.

**Optional extra layer:** Cloudflare Access (Zero Trust) can add an email-code login in front of the whole site, but Cloudflare asks for a card to turn it on. To use it, create a Self-hosted Access application for your workers.dev address that allows only your email, then fill in `TEAM_DOMAIN`, `POLICY_AUD` and `OWNER_EMAIL` in `wrangler.jsonc`.

## Running locally (optional, for development)

```bash
npm install
```

```bash
for f in migrations/*.sql; do npx wrangler d1 execute doc-vault-db --local --file "$f"; done
```

```bash
npm run dev
```

Then open <http://127.0.0.1:8787>. To test the secrets locally, add `--var SERVER_KEY:something` or `--var SETUP_CODE:something` after `npm run dev --`.

## How it works

```
Phone / browser                                              Cloudflare (free plan)
─────────────────                                            ──────────────────────────────
master password ─PBKDF2-SHA256 600k─▶ secret ─HKDF─┬─ encryption key (stays on device)
                                                  └─ login key ──────▶ /api/login
                                                                          │ attempt counted first (device or IP)
                                                                          │ checks hash of login key
                     locked vault key + 12-hour session ◀───────────────┘ (+ trusted-device cookie)
encryption key unlocks the VAULT KEY (AES-256-GCM)

file / details / password ─AES-256-GCM(vault key)─▶ ciphertext ─▶ Worker ─▶ Workers KV / D1
                                                       (session checked on every request)
```

- The recovery code works the same way, with its own salt and its own keys.
- Each vault key has an **epoch** number. Rotation creates the next one, re-encrypts items one by one, then retires the old key and the old recovery code.

| File | What it does |
|---|---|
| `src/worker.js` | Backend: login, sessions, trusted devices, rate limiting, key rotation, stores and serves encrypted data |
| `public/crypto.js` | All encryption (browser Web Crypto, no libraries) |
| `public/app.js` | The app interface |
| `public/vendor/zxcvbn.js` | Password strength checker (MIT licence, loaded only on password screens) |
| `public/manifest.webmanifest`, `public/sw.js` | Make it installable on Android |
| `migrations/0001`–`0004` | Database tables |
| `wrangler.jsonc` | Cloudflare configuration |
