# WhatsApp Local Vault

[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](LICENSE)
![macOS Apple Silicon](https://img.shields.io/badge/macOS-Apple%20Silicon-blue.svg)
![Authored & Maintained by Gemini](https://img.shields.io/badge/Authored%20%26%20Maintained%20by-Gemini-8E75B2.svg)

WhatsApp Local Vault saves a permanent, searchable copy of your iPhone WhatsApp chats, photos, videos, voice notes, polls, and emoji reactions right on your Mac. It lets you browse years of memories anytime—even completely offline—and see which chats are already safely backed up before clearing storage on your iPhone.

> ### ⬇️ Download for Mac (Apple Silicon)
>
> **[Download WhatsApp-Vault-0.1.8-macos-arm64.dmg](https://github.com/AppleMelonOrange/whatsapp-local-vault/releases/download/v0.1.8/WhatsApp-Vault-0.1.8-macos-arm64.dmg)** *(v0.1.8)*
>
> **Mac users:** download **`WhatsApp-Vault-0.1.8-macos-arm64.dmg`** — you can ignore the `Source code (zip)` and `Source code (tar.gz)` files GitHub lists automatically.

---

## What Does This App Do? & Where Is It Used?

- **Free up iPhone storage safely:** WhatsApp easily grows to 30–100+ GB on your phone. Copy everything to your Mac first, check **Storage Manager** to confirm a chat is **Safe to Clear**, and then clear old media on your iPhone with peace of mind.
- **Keep a permanent family & work archive:** Browse and search years of old messages, photos, videos, documents, polls, and emoji reactions anytime — even completely offline.
- **Manage multiple WhatsApp accounts & external drives:** Keep Personal and Work accounts cleanly separated, switch in 1 click, or move your archive to an external SSD whenever your Mac runs low on space.
- **Read your archive from your iPhone:** Browse old chats in iPhone Safari over your home Wi-Fi (or your own VPN when away from home) and add it to your iPhone Home Screen so it feels like a native app.
- **100% private & offline:** Runs strictly on your own computer. There is no cloud upload, no account login, it never saves your backup password, and it never touches or deletes anything on your iPhone.

---

## Screenshots

| Browse Chats, Photos, Polls & Reactions | Check What Is Safe to Clear on iPhone |
| :---: | :---: |
| ![Browse Chats on Mac](docs/screenshots/desktop-chats.png) | ![Storage Manager Safe to Clear](docs/screenshots/desktop-storage.png) |

| Manage Storage Folders & Multiple Accounts | Read Your Archive on iPhone Safari |
| :---: | :---: |
| ![Storage Folders and Account Switcher](docs/screenshots/desktop-locations.png) | ![iPhone Safari Web App View](docs/screenshots/iphone-chat.png) |

---

## How to Install & Use (4 Simple Steps)

### 1. Install the Mac App
1. Download **[WhatsApp-Vault-0.1.8-macos-arm64.dmg](https://github.com/AppleMelonOrange/whatsapp-local-vault/releases/download/v0.1.8/WhatsApp-Vault-0.1.8-macos-arm64.dmg)**.
2. Open the `.dmg` file and drag **WhatsApp Vault** into **Applications**.
3. Open **WhatsApp Vault** from Applications — it runs quietly as a **lock-shield icon** in your Mac's top menu bar and opens automatically in your web browser.

> **First-Time Mac Security Tip:**
> Because this release is not notarized with a paid Apple Developer ID yet, macOS may say *"WhatsApp Vault cannot be opened because the developer cannot be verified"*. Click **Done**, then open **System Settings → Privacy & Security**, scroll down, and click **Open Anyway**.

> **Allow Backup Access (Required for Finder Backups):**
> macOS protects your iPhone backup folder by default. To let the app find and read your Finder backups, open **System Settings → Privacy & Security → Full Disk Access** and enable **WhatsApp Vault**.

### 2. Choose Where to Save Your Archive
Pick any folder on your Mac or an external hard drive / SSD to store your WhatsApp archive. If you ever pick a different folder later, the app asks whether you want to move your existing data there or keep both folders separate (for example, Personal and Work accounts).

### 3. Back Up Your iPhone to Your Mac & Import
> **Important — Local Mac Backup Required (Not iCloud):**
> WhatsApp Vault reads a **local iPhone backup stored on your Mac** — it cannot read backups stored only in iCloud.
> 1. **Make sure your WhatsApp chats & media are on your iPhone first:** Before backing up to your Mac, open WhatsApp on your iPhone so your recent chats and photos/videos are downloaded on the phone itself (anything stored only in iCloud and not on the iPhone will not be included in a local backup).
> 2. **Back up your iPhone onto your Mac in Finder:**
>    - Plug your iPhone into your Mac with a USB cable and tap **Trust** on your iPhone if prompted.
>    - Open **Finder** on your Mac and click your iPhone in the left sidebar.
>    - Under **Backups**, select **"Back up all of the data on your iPhone to this Mac"** *(instead of iCloud)*.
>    - Click **Back Up Now** and wait for the backup to finish. *(Turning on **Encrypt local backup** is optional — WhatsApp Vault supports both encrypted and unencrypted backups; if encrypted, your password is used once in memory during import and is never saved.)*
> 3. **Import into WhatsApp Vault:** Open **Backups** in WhatsApp Vault — your Mac backup is detected automatically once **Full Disk Access** is enabled (or click **Browse** to pick a backup folder). Select it and click **Import**. Running another import after future backups smoothly adds only new messages and media without creating duplicates.

### 4. Browse Chats or Free Up iPhone Space
- **Browse & Search:** Read your chats just like WhatsApp, jump to quoted replies, inspect shared photos/links/documents, and search across all messages instantly.
- **Storage Manager:** Open **Storage** to see which chats are marked **Safe to Clear** (meaning every photo, video, and document from that chat is already saved on your Mac) before clearing old media inside WhatsApp on your iPhone.

---

## Using It on Your iPhone (Optional)

Want to look up old messages or photos from your phone after clearing them from WhatsApp?

1. Click the **WhatsApp Vault** lock-shield icon in your Mac's menu bar and turn on **Allow LAN / VPN Access (iPhone)**.
2. Click **Copy iPhone / LAN URL**.
3. Open that link in **Safari** on your iPhone (while on the same home Wi-Fi, or connected to your own private VPN).
4. Tap **Share → Add to Home Screen** to save it as an app icon on your iPhone.

*(Optional: If WhatsApp voice notes don't play in iPhone Safari, install `ffmpeg` on your Mac with `brew install ffmpeg` so voice notes convert on the fly for iPhone playback.)*

---

## Privacy & Safety Promise

- **Stays on your Mac:** Zero cloud servers, zero analytics, zero tracking, and zero external internet connections.
- **Read-only on your iPhone & backups:** WhatsApp Vault never modifies your iPhone, never changes WhatsApp on your phone, and never alters your Finder backup files.
- **Password never stored:** Your iPhone backup password is held temporarily in memory only while unlocking the backup and is discarded immediately afterward.

## License (`MITNC-1.1`)

Licensed under the **MIT + No Capture License (`MITNC-1.1`, `LicenseRef-MITNC-1.1`)** — see [LICENSE](LICENSE). `MITNC-1.1` is a source-available license: free for individuals, startups, and ordinary commercial use, while reserving text and data mining rights (including EU Directive 2019/790 Art. 4(3)) against Excluded Parties engaging in asymmetric AI research restrictions or VIP frontier model gating.

This repository is **authored and maintained with Gemini**.

---

<details>
<summary>For Developers: Run from Source, CLI, or Build the .dmg</summary>

Requires **Python 3.10+**.

### Install & Run from Source

```bash
git clone https://github.com/AppleMelonOrange/whatsapp-local-vault.git
cd whatsapp-local-vault
pip install -e .
```

Start the local web viewer (binds to `127.0.0.1` by default):

```bash
wa-vault serve --vault ./my_vault --host 127.0.0.1 --port 8766
```

Launch the macOS menu-bar app from source:

```bash
pip install -e ".[macos]"
wa-vault desktop
```

### Build the macOS `.dmg`

```bash
./packaging/macos/build_dmg.sh
```

Optional environment variables:
- `WA_VAULT_BUNDLE_FFMPEG=/path/to/ffmpeg` — bundle a static `ffmpeg` binary inside `WhatsApp Vault.app`.
- `CODESIGN_IDENTITY="..."` — sign with a Developer ID certificate instead of ad-hoc signing (`-`).

### Generate Synthetic Demo Data

```bash
python3 scripts/generate_demo_vault.py --out ./demo_vault
```

</details>
