# Cloud Drive & OAuth Setup Guide (Dropbox · OneDrive · Google Drive · MEGA)

**English** | [한국어](./cloud-drive-setup.ko.md)  
[← Back to VeloMount Main README](../README.md)

This guide walks through connecting **Dropbox**, **Microsoft OneDrive**, **Google Drive**, and **MEGA (`MEGAcmd` / MEGA S4)** as fast, ad-free local drives in VeloMount — including quick fixes for the most common OAuth pitfalls.

---

<a id="dropbox"></a>
## 1. Dropbox Setup Guide (OAuth2 PKCE with Auto-Refresh)

Even with a free personal Dropbox account, you can create your own **App Key** in about one minute and sign in via PKCE for permanent automatic token renewal (`refresh_token`).

### 1-1. Step-by-Step Setup (One-Time)

1. Open VeloMount → click **`+ Add Drive`** → choose **`Dropbox — Browser Sign-In (OAuth2 PKCE)`** and click **`[Dropbox Console]`** *(or open [https://www.dropbox.com/developers/apps](https://www.dropbox.com/developers/apps))*.
2. Click **`Create app`** in the top-right corner and select:
   - **1. Choose an API:** `Scoped access`
   - **2. Choose the type of access you need:** `Full Dropbox`
   - **3. Name your app:** Enter any globally unique name *(e.g. `VeloMount-MyPC-2026`)* → click **`Create app`**
3. **Configure the `Permissions` Tab (Check ONLY 5 `Individual Scopes` + Click `[Save changes]` / `[Submit]`!):**
   - Switch to the **`Permissions`** *(Korean UI: `권한`)* tab and check **only these 5 boxes** under **`Account Info`** and **`Files and folders`**:
     - `account_info.read` *(checked by default — displays your real Dropbox total/free space in File Explorer)*
     - `files.metadata.read` *(checked by default)*
     - `files.metadata.write`
     - `files.content.read`
     - `files.content.write`
   - ⚠️ **Important 1 (Do NOT check Team Scopes):** Leave `files.permanent_delete` (*"Permanently delete team members' Dropbox files and folders"* inside `Files and folders`) and **every team/member checkbox further down the page (`team_*`, `files.team_*`, `members.*`, `groups.*`) UNCHECKED!** *(Checking any Team Scope forces a Business Team Admin login — `"Please sign in with a work account"` — on personal accounts; see troubleshooting ② below.)*
   - ⚠️ **Important 2 (Save your changes):** Click **`[Save changes]`** at the top-right *(or **`[Submit]`** on the bottom bar in classic Console layouts)* to apply your permissions!
4. **Register the Redirect URI & Copy Your `App key` on the `Settings` Tab:**
   - Return to the **`Settings`** tab, scroll to **`OAuth 2` → `Redirect URIs`**, paste the exact URI below, and click **`[Add]`**:
     ```text
     http://127.0.0.1:53682/callback
     ```
   - Copy the **`App key`** shown near the top of the `Settings` tab. *(Because VeloMount uses PKCE, you can leave `App secret` blank.)*
5. **Sign In & Mount in VeloMount:**
   - Paste your `App key` into **`OAuth App Key`** in VeloMount and click **`[Sign in with Dropbox]`**.
   - Click **`Continue` → `Allow`** in your browser, then click **`[Save & Connect]`** in VeloMount.

---

<a id="dropbox-troubleshooting"></a>
### 1-2. Troubleshooting Common Dropbox Sign-In Issues

#### ① *"Invalid redirect_uri. It must exactly match one of the redirect URIs..."*
- **Cause 1 (Forgot to click `[Add]` — most common):** Typing or pasting the URI into the `Redirect URIs` box does not save it until you click **`[Add]`** on the right. Make sure `http://127.0.0.1:53682/callback` appears as a saved entry (with an `x` icon) below the input box.
- **Cause 2 (Trailing slash, `https`, or `localhost` mismatch):** Dropbox requires a character-for-character match.
  - ✅ Correct: `http://127.0.0.1:53682/callback`
  - ❌ Rejected: `http://127.0.0.1:53682/callback/` *(trailing `/`)*, `https://...`, or `http://localhost:53682/callback`

#### ② *"Please sign in with a work account"* (*"업무용 계정으로 로그인하세요."*) or Endless Login Loop on an Already Signed-In Browser
- **Cause (`Team Scopes` accidentally checked):** On the **`Permissions`** (`권한`) tab, if **even one `Team Scope` is checked** *(such as `files.permanent_delete`, `files.team_metadata.write`, `team_info.read`, `members.read`, or `groups.read` — meant strictly for Dropbox Business Team Administrators)*, Dropbox rejects your logged-in **personal account** session and loops back to the login page with a red **"Please sign in with a work account."** banner.
- **Fix:**
  1. Open your app in the Dropbox Developer Console → **`Permissions`** (`권한`) tab.
  2. Scroll through the page and **uncheck `files.permanent_delete` and every team/member checkbox** (`team_*`, `files.team_*`, `members.*`, `groups.*`).
  3. Keep only the 5 **`Individual Scopes`** (`account_info.read`, `files.metadata.read`, `files.metadata.write`, `files.content.read`, `files.content.write`) checked, and click **`[Save changes]`** at the top-right *(or **`[Submit]`** at the bottom)*.
  4. If VeloMount currently shows **`[Waiting for sign-in (Cancel)]`**, click it once to cancel the old attempt, then click **`[Sign in with Dropbox]`** again — it will proceed straight to the `Allow` screen.

#### ③ Sign-In Succeeded, but Connection Test or Uploads Fail with a `missing_scope` / `invalid_scope` Error
- **Cause:** Either **`[Save changes]`** / **`[Submit]`** on the `Permissions` tab wasn't clicked after checking the boxes, or you signed in *before* saving the updated permissions (tokens keep the scopes that were active when they were issued).
- **Fix:** Confirm all 5 scopes are checked and **`[Save changes]`** / **`[Submit]`** was clicked on the `Permissions` tab, then click **`[Sign in with Dropbox]`** once more in VeloMount to issue a fresh token.

---

<a id="onedrive"></a>
## 2. Microsoft OneDrive Setup Guide (Personal & Business)

1. Select **`Microsoft OneDrive`** in VeloMount and click **`[Azure App Portal]`**.
2. In Azure Portal **`App registrations` → `+ New registration`**:
   - **Name:** Any name *(e.g. `VeloMount-OneDrive`)*
   - **Supported account types:** ***"Accounts in any organizational directory and personal Microsoft accounts"***
   - **Redirect URI:** Select **`Public client/native (mobile & desktop)`** and enter `http://127.0.0.1:53682/callback` → click **`Register`**
3. Copy the **`Application (client) ID`** from the Overview page into VeloMount's `OAuth Client ID` box. *(Leave `Client Secret` blank — Public Clients must not send a client secret.)*
4. Click **`[Sign in with OneDrive]`**, approve in your browser, and click **`[Save & Connect]`**.

---

<a id="google-drive"></a>
## 3. Google Drive Setup Guide (Personal Desktop OAuth JSON)

To avoid annual paid CASA audit fees imposed on public third-party apps, VeloMount connects using a Desktop OAuth client from your own Google Cloud project:

1. In [Google Cloud Console](https://console.cloud.google.com/), create a project and enable the **`Google Drive API`** under **`APIs & Services → Library`**.
2. Add your Google email under **`Test users`** on the **`OAuth consent screen`**.
3. Go to **`Credentials → + CREATE CREDENTIALS → OAuth client ID`**, choose **`Desktop app`**, and click **`Download JSON`** (`client_secret_*.json`).
4. In VeloMount, choose **`Google Drive`** → click **`[Import JSON]`** to load the downloaded file → click **`[Sign in with Google]`** and mount.

---

<a id="mega"></a>
## 4. MEGA Cloud Setup Guide (`MEGAcmd` WebDAV / MEGA S4)

Because MEGA uses client-side end-to-end encryption (E2EE), VeloMount connects cleanly through either of MEGA's two official standard interfaces *(completely eliminating the **50 MB file size limit** and **Explorer freezes** of Windows' built-in WebDAV client)*:

### Option A. Personal MEGA Account (via `MEGAcmd` Local WebDAV)
1. Install and open the official **[MEGAcmd for Windows](https://mega.io/cmd)** background tool, then sign in and enable local WebDAV:
   ```text
   login your-email@example.com
   webdav /
   ```
2. Copy the local WebDAV URL printed by MEGAcmd *(e.g. `http://127.0.0.1:4443/...`)*.
3. In VeloMount, click **`+ Add Drive`** → select **`WebDAV`**, paste that URL into **`WebDAV URL`** (leave username/password blank), and click **`[Save & Connect]`**.
   - **Automatic Real Storage Capacity Display:** Even though `MEGAcmd`'s built-in WebDAV server does not expose RFC 4331 quota properties, when running `MEGAcmd` locally on Windows (`127.0.0.1` / `localhost` / `[::1]`), VeloMount verifies the exact served URL over the local `MEGAcmd` Named Pipe IPC — without spawning child processes or asking for your MEGA password — and automatically displays your **real MEGA total and free space in both File Explorer ("This PC") and the VeloMount Dashboard**.
   - *(Limitation: Mounting a **remote-host `MEGAcmd`** WebDAV server over LAN/WAN, or when local `MEGAcmd` is stopped, cleanly falls back to the virtual `1.00 PB` capacity without affecting browsing.)*

### Option B. MEGA S4 Object Storage (via `S3-Compatible Storage`)
1. In your MEGA web dashboard under **`Object Storage → Keys`**, generate an **Access Key** and **Secret Key** and note your regional S4 endpoint *(e.g. `https://s3.g.s4.mega.io`)*.
2. In VeloMount, select **`S3-Compatible Storage`**, enter the S4 endpoint, bucket name, Access Key ID, and Secret Access Key, and click **`[Save & Connect]`**.
