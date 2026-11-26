# Doc Vault

Your personal, encrypted document vault on Cloudflare's free plan. **No credit card needed.** It installs on Android as an app.

- **Encrypted on your device.** Files, titles, file names, categories, notes and expiry dates are all encrypted in your browser with AES-256 before upload. Cloudflare only stores scrambled data.
- **Locked by your master password.** Without it, nobody can list, download, change or delete anything.
- **Recovery code.** If you forget your master password, the recovery code resets it.
- Categories, search, expiry-date warnings, previews of PDFs, images and text files, editing, deleting, and changing your password.
- **Android app.** Install it from Chrome, and use **📷 Take photo** to scan paper documents.
- Auto-locks after 10 minutes without activity.

**Free limits:** 1 GB of storage in total and up to 24 MB per file. That's hundreds of scanned documents.

> ⚠️ **If you lose both your master password and your recovery code, your files can't be recovered by anyone, including you.** This is what makes the encryption real.

---

## Setup, all in the browser (about 15 minutes)

You need a free Cloudflare account (<https://dash.cloudflare.com/sign-up>) and this code in your GitHub repository.

### 1. Create the file storage (Workers KV)
1. In the Cloudflare dashboard, go to **Storage & databases → Workers KV → Create instance** (or **Create namespace**).
2. Name it `doc-vault-files` and click **Create**.
3. **Copy its ID**, a long code like `0f2ac74b...`.

### 2. Create the database (D1)
1. Go to **Storage & databases → D1 SQLite Database → Create**.
2. Name it `doc-vault-db` and click **Create**.
3. **Copy its Database ID**.
4. Open the **Console** tab. Paste everything from [`migrations/0001_init.sql`](migrations/0001_init.sql) and click **Execute**.
5. Check the **Tables** tab: you should see `vault` and `files`.

### 3. Put both IDs into the code
On GitHub, open `wrangler.jsonc` → ✏️ **Edit**:
- replace `REPLACE_WITH_YOUR_KV_NAMESPACE_ID` with the **KV ID** from step 1
- replace `REPLACE_WITH_YOUR_D1_DATABASE_ID` with the **Database ID** from step 2

Then click **Commit changes**.

### 4. Deploy from GitHub
1. In Cloudflare, go to **Compute → Workers & Pages → Create → Import a repository**.
2. Connect your GitHub account and select this repository.
3. Set:
   - **Project name:** `doc-vault`, which must match `name` in `wrangler.jsonc`
   - **Build command:** leave empty
   - **Deploy command:** `npx wrangler deploy`
4. Click **Deploy** and wait 1–2 minutes.
5. Open your address, like `https://doc-vault.yourname.workers.dev`.

### 5. Create your vault, right away
1. Choose a **strong master password**: at least 12 characters, and longer is better. A sentence like `my cat eats mango at 7pm!` works well.
2. **Write the recovery code on paper.** It's shown only once.
3. Upload your documents.

Do this straight after deploying: the first person to open the site creates the vault. If you ever open it and see **Unlock** instead of **Create your vault** before you created one, tell whoever set this up. The fix is to clear the `vault` table in the D1 console.

From now on, every change you commit on GitHub deploys automatically.

---

## Install it on your Android phone

1. Open your Doc Vault address in **Chrome** on the phone.
2. Tap the **⋮ menu**, then **Install app** (or **Add to Home screen → Install**).
3. Doc Vault appears in your app drawer with its own icon and opens full-screen.

Use **📷 Take photo** to scan a paper document straight into the vault. The app needs the internet and never keeps decrypted files on the phone.

---

## Everyday tips

- **Lock** when you're done (top-right button). It also locks itself after 10 minutes without activity.
- **Change password** keeps your recovery code working. Files don't need re-uploading.
- **Back up**: every few months, download your most important documents to an offline drive.

## How safe is it?

- Your files and their details are encrypted before they leave your device. Cloudflare and anyone who breaks into Cloudflare see only scrambled data.
- The server only accepts requests carrying a secret access token, which can only be unlocked with your master password or recovery code.
- The website address is public, and anyone who finds it sees only the **Unlock** screen. Someone could try to guess your password offline, which is why a long password matters. Each guess is deliberately slowed down with 600,000 rounds of PBKDF2.

**Optional extra layer:** Cloudflare Access (Zero Trust) can add an email-code login in front of the whole site, but Cloudflare asks for a card to turn it on. To use it, create a Self-hosted Access application for your workers.dev address that allows only your email, then fill in `TEAM_DOMAIN`, `POLICY_AUD` and `OWNER_EMAIL` in `wrangler.jsonc`.

## Running locally (optional, for development)

```bash
npm install
```

```bash
npx wrangler d1 execute doc-vault-db --local --file migrations/0001_init.sql
```

```bash
npm run dev
```

Then open <http://127.0.0.1:8787>.

## How it works

```
Phone / browser                                Cloudflare (free plan)
──────────────────                             ───────────────────────────
master password ─PBKDF2 600k─▶ key ─┐
recovery code   ─PBKDF2 600k─▶ key ─┼─ unwraps the random VAULT KEY
                                    │         └─ decrypts the ACCESS TOKEN
file ─AES-256-GCM(vault key)─▶ ciphertext ──▶ Worker ──▶ Workers KV
details ─AES-256-GCM─────────▶ ciphertext ──▶ Worker ──▶ D1 database
                                               ▲
                     access token checked ─────┘ on every request
```

| File | What it does |
|---|---|
| `src/worker.js` | Backend: checks the access token, stores and serves encrypted data |
| `public/crypto.js` | All encryption (browser Web Crypto, no libraries) |
| `public/app.js` | The app interface |
| `public/manifest.webmanifest`, `public/sw.js` | Make it installable on Android |
| `migrations/0001_init.sql` | Database tables |
| `wrangler.jsonc` | Cloudflare configuration |
