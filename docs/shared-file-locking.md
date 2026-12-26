# Shared File Locking & Conflict Guide

**English** | [한국어](./shared-file-locking.ko.md)  
[← Back to VeloMount README](../README.md)

This guide explains how VeloMount protects shared folders from accidental overwrites when multiple people work on the same NAS, WebDAV account, or cloud drive — and what to do when you see a read-only notice or conflict backup file.

---

## 1. At a Glance: When Should I Enable It?

| Usage Scenario | `Shared File Lock` Toggle | Conflict Backup Copy |
| --- | :---: | :---: |
| **Single-user personal drive** | **Keep OFF (default)** — fastest speed | **Always ON automatically** |
| **Shared team / family drive** *(including 4–5 people sharing one WebDAV login)* | **Turn ON (recommended)** — locks active edits & opens read-only for others | **Always ON automatically** |

> **What if 4–5 teammates share the exact same WebDAV username and password?**  
> VeloMount automatically tags each lock with the local **`WindowsUsername@PCName`** *(e.g. `alex@OFFICE-PC2`)* — and you can set a friendly name *(e.g. `Alex - Design`)* anytime via Dashboard **`Tools → Shared Lock Display Name`**.

---

## 2. How to Enable (1 Click)

1. Open the VeloMount Dashboard and click **Edit** on your shared drive.
2. Turn ON **`Shared file lock`** in the options bar *(alongside `Auto-connect` and `Read-only protection`)*.
3. Click **Save Changes**. If the drive is currently mounted, click **Disconnect** → **Connect** once to activate locking.
4. *(Team setup tip)* Use Dashboard **`Tools → Export Profiles`** to share a password-free JSON template with teammates so they can import the exact server URL and locking settings in one click.

---

## 3. What You See on Screen & How to Handle It

<a id="locked-readonly"></a>
### ① Excel / Word opens as `[Read-Only]` with a `Opened Read-Only` tray notice

> **Example tray notification**  
> `VeloMount — Opened Read-Only`  
> `[Team NAS] 'Budget.xlsx' is currently being edited by alex@OFFICE-PC2, so it was opened as Read-Only. (Click for guide)`

- **Why this happened:** Another teammate already has the file open for editing, so VeloMount protects their work by presenting the file as read-only.
- **What to do:**
  - If you only need to view or copy data, you can read it safely right away.
  - If you need to make changes, either use **Save As** under a new name, or wait until the teammate listed in the notification closes the file and reopen it.
  - For Microsoft Office apps (Excel, Word, PowerPoint), VeloMount also flushes Office lock files (`~$*`) immediately so native Office *"Locked for editing"* prompts work smoothly alongside VeloMount's notice.

---

### ② File Explorer blocks Delete or Rename (*"File in use"* / *"Access denied"*)

- **Why this happened:** Another user is actively editing that file, so VeloMount blocks deletes and renames to prevent breaking their save.
- **What to do:** Wait until they close the file and try again. To check who currently holds the lock, right-click the VeloMount tray icon → **`Locked Files (N)...`**.

---

<a id="conflict-backup"></a>
### ③ A sibling `file (conflict - PCName - Timestamp).ext` appears with a `Conflict Copy Saved` notice

> **Example tray notification**  
> `VeloMount — Conflict Copy Saved`  
> `[Team NAS] 'Contract.xlsx' changed remotely. To protect the original, your edits were saved as 'Contract (conflict - OFFICE-PC2 - 20261226-050754).xlsx'. (Click for guide)`

- **Why this happened:** While you were editing the file, it was modified elsewhere (another PC, a web interface, a mobile app, or a client without locking enabled). Rather than silently overwriting your teammate's version, VeloMount preserved the original and saved your edits as a sibling backup copy.
- **What to do:**
  1. Open both the original file (`Contract.xlsx`) and the conflict copy (`Contract (conflict - ...).xlsx`) to compare changes.
  2. Merge any needed edits into the original file, save it, and delete the temporary `(conflict - ...)` copy.

---

<a id="stale-lock"></a>
### ④ A teammate closed the file (or their PC crashed), but it still shows as locked

- **Why this happened:** An abrupt shutdown, sleep, or network drop prevented the other PC from sending an unlock request.
- **What to do (2 options):**
  1. **Automatic expiry:** Locks are refreshed via a background heartbeat and **expire automatically after 5 minutes (300 seconds)** if a PC disconnects unexpectedly — no permanent stuck locks.
  2. **Instant force-unlock:** Right-click the **VeloMount tray icon** → under the mounted drive click **`└ Locked Files (N)...`** → review the active locks and click **Yes** to release them immediately.

---

### ⑤ A teammate just saved changes, but I still see an older version

- Whenever VeloMount detects that a remote file changed (size, modification time, or ETag), it automatically invalidates its read cache so you get the latest contents.
- If you checked within the brief directory cache window (default 5 seconds), right-click the VeloMount tray icon → **`└ Refresh Cache (Reload Remote Changes)`** to pull fresh listings immediately.

---

## 4. How It Works Across NAS & Cloud Protocols (Automatic)

You do not need to pick a locking mechanism manually. Turning on **`Shared file lock`** automatically selects the best method supported by your server:

| Service / Protocol | Locking Mechanism | Behavior & Compatibility |
| --- | --- | --- |
| **Standard WebDAV (Class 2)**<br>Synology NAS · QNAP · Nextcloud · ownCloud · Apache | **Native Server Lock** *(RFC 4918 `LOCK`/`UNLOCK`)* | The server enforces the lock directly — compatible across VeloMount clients and other standards-compliant WebDAV apps/web portals. |
| **Basic WebDAV (Class 1, e.g. Nginx)**<br>**SFTP · SMB · FTP · NFS · S3 · OneDrive · Google Drive · Local Folder** | **Cooperative Hidden Lock** *(auto-expiring `.velolock.*`)* | Lightweight hidden lock files protect concurrent edits across VeloMount users while staying invisible in Explorer; external edits are still safely caught by conflict backup copies. |
| **HTTP / HTTPS Web Folder** | **Read-Only** | Read-only protocol — no concurrent write conflicts possible. |

---

## 5. Frequently Asked Questions (FAQ)

**Q. Why don't I see a padlock badge on file icons inside File Explorer?**  
This is intentional. To prevent Explorer freezes and keep idle RAM around **`~3.4 MiB`**, VeloMount does not inject Windows Shell Icon Overlay DLLs into `explorer.exe`. Instead, locked files are clearly indicated via each app's native **`[Read-Only]`** banner, the tray notification showing who is editing, and the **`Locked Files`** tray menu.

**Q. Will hidden lock files (`.velolock.*`) clutter my folders?**  
No. Inside VeloMount drives, `.velolock.*` files are hidden from File Explorer automatically and deleted as soon as the editor closes the file. *(They are only visible if you browse the raw folder directly in a NAS web admin panel while someone is actively editing.)*

**Q. What if a teammate opens the same file in another WebDAV client or a NAS web browser?**  
- On **standard WebDAV Class 2 servers** (Synology, QNAP, Nextcloud, Apache), the server enforces the RFC 4918 lock directly across clients.
- On other servers and protocols, VeloMount still checks for remote changes right before uploading, saving your edits as a `(conflict - ...)` backup copy instead of overwriting the external change.

**Q. Should I enable `Shared file lock` on a drive only I use?**  
No — keep it OFF for single-user drives to avoid extra network round-trips. Even with locking OFF, automatic **conflict backup protection** stays active in case you accidentally edit the same file from a phone or web browser.

---

Have questions or NAS compatibility feedback? Join [GitHub Discussions](https://github.com/fail-gonghack/VeloMount/discussions) or open an issue on the [Issue Tracker](https://github.com/fail-gonghack/VeloMount/issues/new/choose).
