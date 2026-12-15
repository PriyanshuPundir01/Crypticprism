<div align="center">

<h1 style="font-family: 'Cooper Black', 'Arial Black', serif; font-size: 4rem; letter-spacing: 2px; color: #00f0ff; margin-bottom: 2px; text-shadow: 0 0 25px rgba(0, 240, 255, 0.45);">
  🔷 CRYPTICPRISM 🔷
</h1>

<h3 style="font-family: 'Bookman Old Style', 'URW Bookman', 'Georgia', serif; font-weight: 500; color: #38bdf8; margin-top: 6px; letter-spacing: 0.8px;">
  ◈ <i>Authenticated Image Cryptography, Steganography &amp; Scannable Barcode Suite</i> ◈
</h3>

<br/>

[![Python](https://img.shields.io/badge/Python-3.12-00f0ff?style=for-the-badge&logo=python&logoColor=05070d)](https://python.org)
[![Flask](https://img.shields.io/badge/Server-Flask_5050-38bdf8?style=for-the-badge&logo=flask&logoColor=05070d)](https://flask.palletsprojects.com/)
[![Cryptography](https://img.shields.io/badge/Crypto-AES--256--GCM_%7C_ChaCha20-00ff9d?style=for-the-badge&logo=letsencrypt&logoColor=05070d)](https://cryptography.io/)
[![OpenCV](https://img.shields.io/badge/Barcode-QR_%2B_Code128B-0284c7?style=for-the-badge&logo=opencv&logoColor=ffffff)](https://opencv.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-a78bfa?style=for-the-badge&logo=open-source-initiative&logoColor=05070d)](LICENSE)

<br/>

<p align="center" style="font-family: 'Bookman Old Style', 'URW Bookman', serif; font-size: 1.05rem;">
  <b>✦ <a href="#01-system-overview">Overview</a> ✦</b> &nbsp;•&nbsp;
  <b>✦ <a href="#02-live-ui-preview">UI Preview</a> ✦</b> &nbsp;•&nbsp;
  <b>✦ <a href="#03-crypto--security-metrics">Metrics</a> ✦</b> &nbsp;•&nbsp;
  <b>✦ <a href="#04-encryption--encoding-engines">Engines</a> ✦</b> &nbsp;•&nbsp;
  <b>✦ <a href="#05-system-architecture">Architecture</a> ✦</b> &nbsp;•&nbsp;
  <b>✦ <a href="#06-quick-start">Quick Start</a> ✦</b> &nbsp;•&nbsp;
  <b>✦ <a href="#07-api-endpoints">API Endpoints</a> ✦</b>
</p>

---

</div>

<h2 id="01-system-overview" style="font-family: 'Bookman Old Style', 'URW Bookman', 'Georgia', serif; color: #00f0ff;">🌌 01. System Overview</h2>

<p style="font-family: 'Bookman Old Style', 'URW Bookman', serif; font-size: 1.05rem; line-height: 1.7;">
<b>CrypticPrism</b> is a hardened, interactive web suite for <b>authenticated image encryption</b>, <b>encrypted LSB steganography</b>, and <b>dual-format scannable image barcodes</b>. Built with <b>Python</b>, <b>Flask</b>, <b>Cryptography</b>, <b>Pillow</b>, <b>NumPy</b>, and <b>OpenCV</b>, it runs on port <code>5050</code> with Day/Night blue prism themes, a live Before/After split comparison slider, and cross-device QR image viewing over LAN.
</p>

```
  ┌─────────────────────────┐      ┌─────────────────────────┐      ┌─────────────────────────┐
  │  🖼️  Upload / Demo UI   │ ──❯  │ 🔐 AEAD / Stego / QR    │ ──❯  │ 📱 PNG + Scan Viewer    │
  │   (CSPRNG + Split HUD)  │      │   (PBKDF2 + Rate Gate)  │      │     (0.0.0.0:5050)      │
  └─────────────────────────┘      └─────────────────────────┘      └─────────────────────────┘
```

> [!NOTE]
> **Zero-Leak Hardening**: Debug mode is permanently disabled, upload pixels are capped at `20 MP` (`32 MB`), and all `/api/*` and `/download/*` responses enforce strict `CSP`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, same-origin CORS checks, and sliding-window rate limits.

---

<h2 id="02-live-ui-preview" style="font-family: 'Bookman Old Style', 'URW Bookman', 'Georgia', serif; color: #00f0ff;">📸 02. Live UI Preview</h2>

<div align="center">

<kbd>
  <img src="CrypticPrism_UI.png" alt="CrypticPrism Lock and Unlock Interface" width="92%" style="border-radius: 8px; border: 2px solid #00f0ff; box-shadow: 0 0 30px rgba(0, 240, 255, 0.25);" />
</kbd>
<br/>
<sub style="font-family: 'Bookman Old Style', 'URW Bookman', serif;"><b>◈ Figure 1.0:</b> <b>Lock / Unlock</b> — AEAD &amp; Visual Scramble encryption with CSPRNG key generator, Before/After slider, and Day/Night toggle.</sub>

<br/><br/>

<kbd>
  <img src="CrypticPrism_Stego.png" alt="CrypticPrism Secret Text Steganography Interface" width="92%" style="border-radius: 8px; border: 2px solid #00ff9d; box-shadow: 0 0 30px rgba(0, 255, 157, 0.2);" />
</kbd>
<br/>
<sub style="font-family: 'Bookman Old Style', 'URW Bookman', serif;"><b>◈ Figure 1.1:</b> <b>Secret Text</b> — Authenticated LSB steganography with live byte capacity meter and Hide/Read mode switch.</sub>

<br/><br/>

<kbd>
  <img src="CrypticPrism_Barcode.png" alt="CrypticPrism Image Barcode Studio Interface" width="92%" style="border-radius: 8px; border: 2px solid #38bdf8; box-shadow: 0 0 30px rgba(56, 189, 248, 0.2);" />
</kbd>
<br/>
<sub style="font-family: 'Bookman Old Style', 'URW Bookman', serif;"><b>◈ Figure 1.2:</b> <b>Image Barcode Studio</b> — Separate scannable QR Code + 1D Code-128B generator and HMAC/dHash image verifier.</sub>

</div>

---

<h2 id="03-crypto--security-metrics" style="font-family: 'Bookman Old Style', 'URW Bookman', 'Georgia', serif; color: #00f0ff;">📊 03. Crypto &amp; Security Metrics</h2>

### 🥧 Core Capability Distribution
```mermaid
pie title CrypticPrism Feature Breakdown
    "AEAD Image Encryption (AES-GCM & ChaCha20)" : 38
    "Scannable QR & 1D Code-128B Barcodes" : 27
    "Authenticated LSB Steganography" : 20
    "Security Gate, Rate Limits & Auth" : 15
```

### 🛰️ Cryptographic Overhead & Safeguards
```mermaid
pie title Security Layer Coverage
    "PBKDF2-HMAC-SHA256 Key Derivation (100k–310k)" : 35
    "AEAD Tag & Header AAD Authentication" : 30
    "HMAC-SHA256 + Perceptual dHash Verification" : 20
    "Origin / CSP / Rate-Limit Enforcement" : 15
```

---

<h2 id="04-encryption--encoding-engines" style="font-family: 'Bookman Old Style', 'URW Bookman', 'Georgia', serif; color: #00f0ff;">🔍 04. Encryption &amp; Encoding Engines</h2>

<p style="font-family: 'Bookman Old Style', 'URW Bookman', serif; font-size: 1.02rem;">
Every transformation produces lossless PNG output with real-time diffusion telemetry and optional burn-after-download cleanup:
</p>

| Engine / Mode | Underlying Primitive | Integrity / Auth | Key Features |
| :--- | :--- | :---: | :--- |
| **`aes-gcm`** | AES-256-GCM + PBKDF2-SHA256 | AEAD Tag + Header AAD | Military-grade noise cipher (`CPAEAD02`) |
| **`chacha20`** | ChaCha20-Poly1305 + PBKDF2 | Poly1305 + Header AAD | High-speed modern stream AEAD cipher |
| **`permutation`** | SHA-256 Seeded Shuffle + XOR | Deterministic Key | Same-dimension visual pixel scramble |
| **Stego (`CPSTG2`)** | RGB LSB + Optional AES-256-GCM | Header AAD | Hides UTF-8 secrets invisibly inside images |
| **QR Barcode** | OpenCV `QRCodeEncoder` | Optional HMAC-SHA256 | Scannable by any phone to open `/view/<id>` |
| **1D Code-128B** | Pure-Python ISO/IEC 15417 | SHA-256 + 64-bit dHash | Separate 1D barcode + Spectral DNA strip |

> [!TIP]
> **Cross-Device Barcode Scanning**: Generating a QR code creates a separate scannable PNG linking to `http://<YOUR_LAN_IP>:5050/view/<id>`. Any phone on the same Wi-Fi can scan it directly with the default camera to open and download the image.

---

<h2 id="05-system-architecture" style="font-family: 'Bookman Old Style', 'URW Bookman', 'Georgia', serif; color: #00f0ff;">🧬 05. System Architecture</h2>

```mermaid
flowchart TD
    subgraph Client ["BROWSER UI : GLASSMORPHIC 3D SUITE"]
        UI1["Lock / Unlock Tab + Split Slider"]
        UI2["Secret Text Tab + Capacity Meter"]
        UI3["Barcode Studio (Separate QR & 1D)"]
    end

    subgraph Gate ["SECURITY GATE : @before_request & @after_request"]
        G1["Same-Origin / CORS Filter"]
        G2["Per-IP Sliding Rate Limiter"]
        G3["CSP, X-Frame-Options, no-store Headers"]
    end

    subgraph Core ["FLASK ENGINE : 0.0.0.0:5050"]
        E1["AEAD & Permutation Crypto"]
        E2["Authenticated LSB Stego"]
        E3["QR + Code-128B & dHash Verifier"]
        V1["Local Vault & TTL Download Cache"]
    end

    UI1 -->|POST /api/cipher| G1
    UI2 -->|POST /api/stego/*| G1
    UI3 -->|POST /api/barcode/*| G1
    G1 --> G2 --> E1 & E2 & E3
    E1 & E2 --> V1
    E3 --> V1
    E1 & E2 & E3 --> G3 --> Client
    Phone["Phone Camera QR Scan"] -->|GET /view/id & /raw/id| V1

    style Client fill:#070a12,stroke:#00f0ff,stroke-width:2px,color:#00f0ff
    style Gate fill:#070a12,stroke:#ff2e63,stroke-width:2px,color:#ff2e63
    style Core fill:#070a12,stroke:#00ff9d,stroke-width:2px,color:#00ff9d
```

---

<h2 id="06-quick-start" style="font-family: 'Bookman Old Style', 'URW Bookman', 'Georgia', serif; color: #00f0ff;">🚀 06. Quick Start</h2>

### 📋 Prerequisites & Setup
- **Python 3.10+**
- Optional environment variables in `.env` (see [`.env.example`](.env.example)): `PORT`, `CRYPTIC_SECRET_KEY`, `CRYPTIC_ADMIN_TOKEN`, `CRYPTIC_ALLOWED_ORIGINS`

```bash
# 1. Clone the repository
git clone https://github.com/PriyanshuPundir01/Crypticprism.git
cd Crypticprism

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the application
python CrypticPrism.py
```

### 🌐 Accessing Console
- **Local machine**: `http://127.0.0.1:5050`
- **LAN / Phone QR Scan**: `http://<YOUR_LOCAL_IP>:5050`

---

<h2 id="07-api-endpoints" style="font-family: 'Bookman Old Style', 'URW Bookman', 'Georgia', serif; color: #00f0ff;">🔌 07. REST API Endpoints</h2>

<details open>
<summary><b>🔒 <code>POST /api/cipher</code> — Encrypt or Decrypt Image</b></summary>

Accepts multipart form (`file`, `key`, `algorithm` [`aes-gcm` | `chacha20` | `permutation`], `action` [`encrypt` | `decrypt`], `kdf_tier` [`standard` | `paranoid`], `burn` [`0` | `1`]).

```json
{
  "success": true,
  "filename": "demo_prism_aes-gcm_enc.png",
  "token": "uuid-v4-download-token",
  "burn": false,
  "sha256": "..."
}
```
</details>

<details open>
<summary><b>💬 <code>POST /api/stego/embed</code> &amp; <code>POST /api/stego/extract</code> — Hidden Pixel Text</b></summary>

Embeds or extracts UTF-8 payloads inside RGB LSBs with optional AES-256-GCM encryption and header AAD verification.
</details>

<details open>
<summary><b>📊 <code>POST /api/barcode/generate</code> &amp; <code>POST /api/barcode/verify</code> — Separate QR &amp; 1D Barcodes</b></summary>

Generates separate `_qr.png` (scannable `/view/<vid>` link) and `_barcode1d.png` (Code-128B + Spectral strip) images, and verifies image integrity via SHA-256, 64-bit dHash, and optional HMAC-SHA256.
</details>

<details open>
<summary><b>🛡️ <code>GET /api/admin/status</code> &amp; <code>POST /api/admin/purge</code> — Protected Admin Controls</b></summary>

Requires `Authorization: Bearer <CRYPTIC_ADMIN_TOKEN>` (verified via PBKDF2-HMAC-SHA256 + `hmac.compare_digest`; returns `403` when unconfigured).
</details>

---

<h2 id="08-security-hardening" style="font-family: 'Bookman Old Style', 'URW Bookman', 'Georgia', serif; color: #00f0ff;">🛡️ 08. Security Hardening</h2>

> [!CAUTION]
> **LOCAL / AUTHORIZED NETWORK USE.**  
> CrypticPrism stores generated QR-linked images inside `chroma_downloads/vault/` while running. Use `🔥 Self-destruct` on sensitive Cipher Lab exports, configure `CRYPTIC_SECRET_KEY` and `CRYPTIC_ADMIN_TOKEN` via environment variables, and never commit `.env` files.

---

<h2 id="09-license" style="font-family: 'Bookman Old Style', 'URW Bookman', 'Georgia', serif; color: #00f0ff;">📜 09. License</h2>

Distributed under the **[MIT License](LICENSE)**.

<div align="center">

---

⭐ **Star this repository if you find CrypticPrism helpful!** ⭐

</div>
