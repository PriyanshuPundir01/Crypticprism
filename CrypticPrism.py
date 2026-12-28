import os
import io
import re
import hmac
import json
import math
import time
import uuid
import base64
import socket
import struct
import hashlib
import secrets
import tempfile
from collections import defaultdict
from functools import wraps

import bcrypt
import cv2
import numpy as np
from dotenv import load_dotenv
from PIL import Image, ImageDraw
from flask import Flask, request, jsonify, send_file, render_template, render_template_string
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

load_dotenv()
Image.MAX_IMAGE_PIXELS = 25_000_000

def _validated_port() -> int:
    raw = os.environ.get('PORT', '5050').strip()
    if not raw.isdigit() or not (1 <= int(raw) <= 65535):
        raise RuntimeError("Invalid PORT environment variable.")
    return int(raw)

def _validated_origins() -> set[str]:
    origins = {o.strip().rstrip('/') for o in os.environ.get('CRYPTIC_ALLOWED_ORIGINS', '').split(',') if o.strip()}
    for o in origins:
        if not re.match(r'^https?://[^\s/]+$', o):
            raise RuntimeError(f"Invalid origin in CRYPTIC_ALLOWED_ORIGINS: {o}")
    return origins

APP_PORT = _validated_port()
ALLOWED_ORIGINS = _validated_origins()

IS_VERCEL = bool(os.environ.get('VERCEL') or os.environ.get('VERCEL_ENV'))

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = (4 if IS_VERCEL else 32) * 1024 * 1024
app.config['SECRET_KEY'] = os.environ.get('CRYPTIC_SECRET_KEY') or secrets.token_bytes(32)
app.config['DEBUG'] = False

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DOWNLOAD_FOLDER = os.path.join(tempfile.gettempdir(), 'crypticprism') if IS_VERCEL else os.path.join(BASE_DIR, 'chroma_downloads')
VAULT_FOLDER = os.path.join(DOWNLOAD_FOLDER, 'vault')
os.makedirs(VAULT_FOLDER, exist_ok=True)

DOWNLOAD_CACHE = {}
CACHE_TTL_SECONDS = 900
RATE_BUCKETS = defaultdict(list)

MAGIC_AES_LEGACY = b"CP_AES01"
MAGIC_AEAD = b"CPAEAD02"
MAGIC_STEG_V1 = b"CPSTG1"
MAGIC_STEG_V2 = b"CPSTG2"
MAGIC_BAR = b"CPBAR1"

KDF_TIERS = {'standard': (0, 100_000), 'paranoid': (1, 310_000)}
ALGORITHMS = {'aes-gcm', 'chacha20', 'permutation'}
ACTIONS = {'encrypt', 'decrypt'}
STYLES = {'cyber', 'classic'}
BARCODE_KINDS = {'both', 'qr', 'code128'}
MAX_KEY_LEN = 512
MAX_STEGO_BYTES = 1_000_000

CODE128_PATTERNS = (
    "212222", "222122", "222221", "121223", "121322", "131222", "122213", "122312",
    "132212", "221213", "221312", "231212", "112232", "122132", "122231", "113222",
    "123122", "123221", "223211", "221132", "221231", "213212", "223112", "312131",
    "311222", "321122", "321221", "312212", "322112", "322211", "212123", "212321",
    "232121", "111323", "131123", "131321", "112313", "132113", "132311", "211313",
    "231113", "231311", "112133", "112331", "132131", "113123", "113321", "133121",
    "313121", "211331", "231131", "213113", "213311", "213131", "311123", "311321",
    "331121", "312113", "312311", "332111", "314111", "221411", "431111", "111224",
    "111422", "121124", "121421", "141122", "141221", "112214", "112412", "122114",
    "122411", "142112", "142211", "241211", "221114", "413111", "241112", "134111",
    "111242", "121142", "121241", "114212", "124112", "124211", "411212", "421112",
    "421211", "212141", "214121", "412121", "111143", "111341", "131141", "114113",
    "114311", "411113", "411311", "113141", "114131", "311141", "411131", "211412",
    "211214", "211232", "2331112"
)


def _prehash(secret: str) -> bytes:
    return hashlib.sha256(secret.encode('utf-8')).hexdigest().encode('ascii')


def hash_password(secret: str) -> str:
    return bcrypt.hashpw(_prehash(secret), bcrypt.gensalt(rounds=12)).decode('ascii')


def verify_password(secret: str, stored_hash: str) -> bool:
    try:
        return bcrypt.checkpw(_prehash(secret), stored_hash.encode('ascii'))
    except Exception:
        return False


def _load_admin_hash() -> str | None:
    env_hash = os.environ.get('CRYPTIC_ADMIN_PASS_HASH', '').strip()
    if env_hash:
        return env_hash
    env_tok = os.environ.get('CRYPTIC_ADMIN_TOKEN', '').strip()
    return hash_password(env_tok) if env_tok else None


ADMIN_PASS_HASH = _load_admin_hash()


def _safe_child_path(base_dir: str, path: str) -> bool:
    real_base = os.path.realpath(base_dir)
    real_target = os.path.realpath(path)
    return real_target.startswith(real_base + os.sep)


def _is_origin_allowed(origin: str) -> bool:
    origin = origin.rstrip('/')
    same_origin = f"{request.scheme}://{request.host}"
    return origin == same_origin or origin in ALLOWED_ORIGINS


@app.before_request
def security_gate():
    origin = request.headers.get('Origin', '').strip()
    if request.method == 'OPTIONS':
        if origin and _is_origin_allowed(origin):
            return ('', 204)
        return jsonify({"success": False, "error": "CORS origin denied."}), 403

    if request.method in ('POST', 'PUT', 'PATCH', 'DELETE') and origin and not _is_origin_allowed(origin):
        return jsonify({"success": False, "error": "Cross-origin request blocked."}), 403

    ip = request.remote_addr or 'unknown'
    path = request.path
    if path.startswith('/api/admin'):
        limit, bucket_key = 10, f"admin:{ip}"
    elif path.startswith('/api/'):
        limit, bucket_key = 60, f"api:{ip}"
    elif path.startswith(('/download/', '/view/', '/raw/')):
        limit, bucket_key = 120, f"media:{ip}"
    else:
        return None

    now = time.time()
    recent = [t for t in RATE_BUCKETS[bucket_key] if now - t < 60.0]
    if len(recent) >= limit:
        RATE_BUCKETS[bucket_key] = recent
        resp = jsonify({"success": False, "error": "Rate limit exceeded. Try again shortly."})
        resp.status_code = 429
        resp.headers['Retry-After'] = '60'
        return resp
    recent.append(now)
    RATE_BUCKETS[bucket_key] = recent
    return None


@app.after_request
def add_security_headers(resp):
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['X-Frame-Options'] = 'DENY'
    resp.headers['Referrer-Policy'] = 'no-referrer'
    resp.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
    resp.headers['Cross-Origin-Opener-Policy'] = 'same-origin'
    resp.headers['Cross-Origin-Resource-Policy'] = 'same-origin'
    resp.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "script-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
    )
    origin = request.headers.get('Origin', '').strip().rstrip('/')
    if origin and origin in ALLOWED_ORIGINS:
        resp.headers['Access-Control-Allow-Origin'] = origin
        resp.headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'
        resp.headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization'
        resp.headers['Vary'] = 'Origin'
    if request.is_secure or os.environ.get('CRYPTIC_ENABLE_HSTS') == '1':
        resp.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    if request.path.startswith(('/api/', '/download/')):
        resp.headers['Cache-Control'] = 'no-store'
    return resp


def require_admin(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not ADMIN_PASS_HASH:
            return jsonify({"success": False, "error": "Admin endpoint disabled."}), 403
        auth = request.headers.get('Authorization', '')
        token = auth[7:].strip() if auth.startswith('Bearer ') else ''
        if not token or not verify_password(token, ADMIN_PASS_HASH):
            return jsonify({"success": False, "error": "Unauthorized."}), 401
        return fn(*args, **kwargs)
    return wrapper


def purge_expired_cache() -> int:
    now = time.time()
    removed = 0
    for tok in [k for k, (_, exp, _) in DOWNLOAD_CACHE.items() if exp < now]:
        path, _, _ = DOWNLOAD_CACHE.pop(tok, (None, 0, False))
        if path and _safe_child_path(DOWNLOAD_FOLDER, path) and os.path.exists(path):
            try:
                os.remove(path)
                removed += 1
            except OSError:
                pass
    return removed


def load_image_safe(file_storage) -> Image.Image:
    raw = file_storage.read()
    if not raw:
        raise ValueError("Empty file uploaded.")
    probe = Image.open(io.BytesIO(raw))
    probe.verify()
    img = Image.open(io.BytesIO(raw)).convert('RGB')
    if img.width * img.height > 20_000_000:
        raise ValueError("Image exceeds 20 MP security limit.")
    return img


def derive_key(passphrase: str, salt: bytes, iterations: int = 100_000) -> bytes:
    if len(passphrase) > MAX_KEY_LEN:
        raise ValueError(f"Passphrase exceeds {MAX_KEY_LEN} character limit.")
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return kdf.derive(passphrase.encode('utf-8'))


def key_to_seed(key_str: str) -> int:
    digest = hashlib.sha256(key_str.strip().encode('utf-8')).digest()
    return struct.unpack('>I', digest[:4])[0]


def image_hashes(img: Image.Image) -> tuple[str, str]:
    arr = np.array(img.convert('RGB'))
    sha = hashlib.sha256(arr.tobytes()).hexdigest()
    small = np.array(img.convert('L').resize((9, 8), Image.Resampling.BILINEAR))
    diff = small[:, 1:] > small[:, :-1]
    bits = ''.join('1' if b else '0' for b in diff.flatten())
    return sha, f"{int(bits, 2):016x}"


def cipher_permutation(img: Image.Image, key_str: str, decrypt: bool = False) -> Image.Image:
    seed = key_to_seed(key_str)
    arr = np.array(img.convert('RGB'))
    flat = arr.flatten()
    rng = np.random.RandomState(seed)
    indices = np.arange(flat.size)
    rng.shuffle(indices)
    xor_val = (seed % 255) or 149

    if not decrypt:
        out = flat[indices] ^ xor_val
    else:
        unxored = flat ^ xor_val
        out = np.zeros_like(unxored)
        out[indices] = unxored
    return Image.fromarray(out.reshape(arr.shape).astype(np.uint8))


def encrypt_aead(img: Image.Image, passphrase: str, algo: str = 'aes-gcm', kdf_tier: str = 'standard') -> Image.Image:
    arr = np.array(img.convert('RGB'))
    h, w, _ = arr.shape
    algo_id = 1 if algo == 'chacha20' else 0
    kdf_id, iters = KDF_TIERS.get(kdf_tier, KDF_TIERS['standard'])
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    key = derive_key(passphrase, salt, iters)

    cipher = ChaCha20Poly1305(key) if algo_id == 1 else AESGCM(key)
    header = struct.pack('>8sBBII16s12s', MAGIC_AEAD, algo_id, kdf_id, w, h, salt, nonce)
    ciphertext = cipher.encrypt(nonce, arr.tobytes(), header)
    payload = header + ciphertext

    out_w = max(w, 64)
    out_h = math.ceil(len(payload) / (out_w * 3))
    pad = (out_w * out_h * 3) - len(payload)
    if pad > 0:
        payload += secrets.token_bytes(pad)
    return Image.fromarray(np.frombuffer(payload, dtype=np.uint8).reshape((out_h, out_w, 3)))


def decrypt_aead(img: Image.Image, passphrase: str) -> Image.Image:
    raw = np.array(img.convert('RGB')).tobytes()
    if len(raw) < 44:
        raise ValueError("Image data too small to be a CrypticPrism AEAD cipher.")

    if raw[:8] == MAGIC_AEAD and len(raw) >= 46:
        _, algo_id, kdf_id, w, h, salt, nonce = struct.unpack('>8sBBII16s12s', raw[:46])
        hdr_len = 46
        iters = 310_000 if kdf_id == 1 else 100_000
    elif raw[:8] == MAGIC_AES_LEGACY:
        _, w, h, salt, nonce = struct.unpack('>8sII16s12s', raw[:44])
        algo_id, hdr_len, iters = 0, 44, 100_000
    else:
        raise ValueError("Invalid format: Not a CrypticPrism AEAD cipher image.")

    expected_len = (w * h * 3) + 16
    if w == 0 or h == 0 or w * h > 20_000_000 or len(raw) < hdr_len + expected_len:
        raise ValueError("Corrupted or truncated cipher payload.")

    header = raw[:hdr_len]
    ciphertext = raw[hdr_len:hdr_len + expected_len]
    key = derive_key(passphrase, salt, iters)
    cipher = ChaCha20Poly1305(key) if algo_id == 1 else AESGCM(key)

    try:
        plain = cipher.decrypt(nonce, ciphertext, header)
    except Exception:
        raise ValueError("Authentication failed: Wrong passphrase or tampered image.")
    return Image.fromarray(np.frombuffer(plain, dtype=np.uint8).reshape((h, w, 3)))


def _lsb_embed_bytes(img: Image.Image, data: bytes) -> Image.Image:
    arr = np.array(img.convert('RGB'))
    flat = arr.flatten()
    req_bits = len(data) * 8
    if req_bits > flat.size:
        raise ValueError(f"Payload too large! Capacity: {flat.size // 8} bytes, required: {len(data)} bytes.")
    bits = np.unpackbits(np.frombuffer(data, dtype=np.uint8))
    flat[:req_bits] = (flat[:req_bits] & 0xFE) | bits
    return Image.fromarray(flat.reshape(arr.shape).astype(np.uint8))


def _lsb_extract_bytes(img: Image.Image, num_bytes: int) -> bytes:
    flat = np.array(img.convert('RGB')).flatten()
    req_bits = num_bytes * 8
    if req_bits > flat.size:
        raise ValueError("Image too small for embedded payload.")
    return np.packbits(flat[:req_bits] & 1).tobytes()


def embed_stego(img: Image.Image, message: str, passphrase: str = "") -> Image.Image:
    msg_bytes = message.encode('utf-8')
    if len(msg_bytes) > MAX_STEGO_BYTES:
        raise ValueError("Message exceeds 1 MB limit.")
    if passphrase.strip():
        salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
        key = derive_key(passphrase, salt)
        header = struct.pack('>6sB16s12sI', MAGIC_STEG_V2, 1, salt, nonce, len(msg_bytes) + 16)
        enc = AESGCM(key).encrypt(nonce, msg_bytes, header)
        payload = header + enc
    else:
        payload = struct.pack('>6sBI', MAGIC_STEG_V2, 0, len(msg_bytes)) + msg_bytes
    return _lsb_embed_bytes(img, payload)


def extract_stego(img: Image.Image, passphrase: str = "") -> dict:
    probe = _lsb_extract_bytes(img, 48)
    magic = probe[:6]
    if magic not in (MAGIC_STEG_V1, MAGIC_STEG_V2):
        raise ValueError("No hidden CrypticPrism payload detected in this image.")

    is_enc = bool(probe[6])
    if is_enc:
        _, _, salt, nonce, plen = struct.unpack('>6sB16s12sI', probe[:39])
        if plen > MAX_STEGO_BYTES + 64:
            raise ValueError("Corrupted stego header.")
        if not passphrase.strip():
            return {"encrypted": True, "message": None, "requires_key": True}
        raw = _lsb_extract_bytes(img, 39 + plen)
        aad = raw[:39] if magic == MAGIC_STEG_V2 else None
        try:
            plain = AESGCM(derive_key(passphrase, salt)).decrypt(nonce, raw[39:39 + plen], aad)
            return {"encrypted": True, "message": plain.decode('utf-8', errors='replace'), "requires_key": False}
        except Exception:
            raise ValueError("Stego decryption failed: Incorrect passphrase or tampered data.")
    _, _, plen = struct.unpack('>6sBI', probe[:11])
    if plen > MAX_STEGO_BYTES:
        raise ValueError("Corrupted stego header.")
    raw = _lsb_extract_bytes(img, 11 + plen)
    return {"encrypted": False, "message": raw[11:11 + plen].decode('utf-8', errors='replace'), "requires_key": False}


def encode_code128b(text: str) -> str:
    clean = ''.join(c if 32 <= ord(c) <= 126 else '?' for c in text)
    codes = [104] + [ord(c) - 32 for c in clean]
    checksum = (104 + sum(i * v for i, v in enumerate(codes[1:], 1))) % 103
    codes.extend([checksum, 106])
    return ''.join(('1' if idx % 2 == 0 else '0') * int(w) for code in codes for idx, w in enumerate(CODE128_PATTERNS[code]))


def get_lan_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"


def build_scan_base_url(req) -> str:
    if IS_VERCEL:
        return f"https://{req.host}"
    host = req.host.split(':')[0].lower()
    if host in ('127.0.0.1', 'localhost', '::1'):
        port = req.host.split(':')[1] if ':' in req.host else '5050'
        return f"{req.scheme}://{get_lan_ip()}:{port}"
    return req.host_url.rstrip('/')


def save_vault_image(img: Image.Image, meta: dict) -> str:
    vid = ''.join(secrets.choice('ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789') for _ in range(10))
    img.save(os.path.join(VAULT_FOLDER, f"{vid}.png"), format="PNG")
    with open(os.path.join(VAULT_FOLDER, f"{vid}.json"), 'w', encoding='utf-8') as f:
        json.dump(meta, f, separators=(',', ':'))
    return vid


def load_vault_meta(vid: str) -> dict | None:
    if not re.fullmatch(r'[A-Za-z0-9]{6,16}', vid or ''):
        return None
    jpath = os.path.join(VAULT_FOLDER, f"{vid}.json")
    if not _safe_child_path(VAULT_FOLDER, jpath) or not os.path.exists(jpath):
        return None
    with open(jpath, 'r', encoding='utf-8') as f:
        return json.load(f)


def _card_palette(style: str):
    dark = style == "cyber"
    return (
        (8, 12, 22) if dark else (255, 255, 255),
        (0, 240, 255) if dark else (15, 23, 42),
        (0, 255, 157) if dark else (2, 132, 199),
        (140, 155, 175) if dark else (71, 85, 105),
        (0, 240, 255) if dark else (203, 213, 225),
    )


def generate_image_barcode(img: Image.Image, tag: str = "", style: str = "cyber", hmac_key: str = "", base_url: str = "http://127.0.0.1:5050", kind: str = "both") -> dict:
    sha, dhash = image_hashes(img)
    mac = ""
    if hmac_key.strip():
        if len(hmac_key) > MAX_KEY_LEN:
            raise ValueError(f"HMAC key exceeds {MAX_KEY_LEN} character limit.")
        mac = hmac.new(hmac_key.strip().encode('utf-8'), f"{sha}:{dhash}".encode('utf-8'), hashlib.sha256).hexdigest()[:16]

    clean_tag = re.sub(r'[^A-Za-z0-9 _.\-]', '', tag).strip()[:28]
    safe_tag = (clean_tag or "CRYPTICPRISM IMAGE").upper()
    meta = {"sha": sha, "dhash": dhash, "w": img.width, "h": img.height, "tag": safe_tag, "mac": mac}
    vid = save_vault_image(img, meta)
    scan_url = f"{base_url}/view/{vid}"
    code_text = f"CP:{vid}"

    meta["vid"] = vid
    rec_bytes = json.dumps(meta, separators=(',', ':')).encode('utf-8')
    record = struct.pack('>6sI', MAGIC_BAR, len(rec_bytes)) + rec_bytes
    bg, fg, accent, muted, border = _card_palette(style)
    out = {"info": {"sha256": sha, "dhash": dhash, "code": code_text, "scan_url": scan_url, "signed": bool(mac)}}

    if kind in ("both", "qr"):
        qw, qh = 360, 400
        qcard = Image.new("RGB", (qw, qh), bg)
        qdraw = ImageDraw.Draw(qcard)
        qdraw.rectangle([8, 8, qw - 9, qh - 9], outline=border, width=2)
        qdraw.text((24, 22), f"CRYPTICPRISM // {safe_tag[:20]}", fill=accent)
        qr_mat = cv2.QRCodeEncoder.create().encode(scan_url)
        qr_scaled = cv2.resize(qr_mat, (256, 256), interpolation=cv2.INTER_NEAREST)
        qdraw.rectangle([36, 48, 324, 336], fill=(255, 255, 255))
        qcard.paste(Image.fromarray(qr_scaled).convert("RGB"), (52, 64))
        qdraw.text((36, 348), "SCAN QR WITH ANY DEVICE TO OPEN", fill=fg)
        qdraw.text((36, 368), f"{img.width}x{img.height} · {'HMAC' if mac else 'PUBLIC'} · ID:{vid}", fill=muted)
        out["qr_img"] = _lsb_embed_bytes(qcard, record)

    if kind in ("both", "code128"):
        bw, bh = 680, 260
        bcard = Image.new("RGB", (bw, bh), bg)
        bdraw = ImageDraw.Draw(bcard)
        bdraw.rectangle([8, 8, bw - 9, bh - 9], outline=border, width=2)
        bdraw.text((24, 20), f"CRYPTICPRISM // 1D BARCODE  [{safe_tag}]", fill=accent)
        palette_strip = img.convert("RGB").resize((64, 1), Image.Resampling.BILINEAR)
        px = palette_strip.load()
        strip_w = (bw - 48) / 64.0
        for i in range(64):
            x0, x1 = int(24 + i * strip_w), int(24 + (i + 1) * strip_w) - 1
            bdraw.rectangle([x0, 44, max(x0 + 1, x1), 72], fill=px[i, 0])
        bars = encode_code128b(code_text)
        bdraw.rectangle([24, 86, bw - 24, 192], fill=(255, 255, 255))
        mod_w = max(2, (bw - 80) // (len(bars) + 16))
        start_x = (bw - len(bars) * mod_w) // 2
        for idx, bit in enumerate(bars):
            if bit == '1':
                x = start_x + idx * mod_w
                bdraw.rectangle([x, 96, x + mod_w - 1, 182], fill=(0, 0, 0))
        bdraw.text((24, 204), f"CODE-128B: {code_text}   [{img.width}x{img.height}]   {'HMAC-SIGNED' if mac else 'PUBLIC'}", fill=fg)
        bdraw.text((24, 226), f"SHA256: {sha[:48]}...", fill=muted)
        out["bar1d_img"] = _lsb_embed_bytes(bcard, record)

    return out


def verify_image_barcode(barcode_img: Image.Image, target_img: Image.Image | None = None, hmac_key: str = "") -> dict:
    meta = None
    try:
        probe = _lsb_extract_bytes(barcode_img, 10)
        if probe[:6] == MAGIC_BAR:
            plen = struct.unpack('>I', probe[6:10])[0]
            if plen <= 2048:
                raw = _lsb_extract_bytes(barcode_img, 10 + plen)
                meta = json.loads(raw[10:10 + plen].decode('utf-8'))
    except Exception:
        meta = None

    if meta is None:
        qr_text, _, _ = cv2.QRCodeDetector().detectAndDecode(np.array(barcode_img.convert('RGB')))
        m = re.search(r'/view/([A-Za-z0-9]{6,16})', qr_text or '')
        if m:
            meta = load_vault_meta(m.group(1))
    if meta is None:
        raise ValueError("Could not read a valid CrypticPrism QR/Barcode.")

    hmac_status = "unsigned"
    if meta.get("mac"):
        if not hmac_key.strip():
            hmac_status = "key_required"
        else:
            expected = hmac.new(hmac_key.strip().encode('utf-8'), f"{meta['sha']}:{meta['dhash']}".encode('utf-8'), hashlib.sha256).hexdigest()[:16]
            hmac_status = "valid" if hmac.compare_digest(expected, meta["mac"]) else "invalid"

    result = {"barcode_meta": meta, "hmac_status": hmac_status}
    if target_img is not None:
        t_sha, t_dhash = image_hashes(target_img)
        hamming = bin(int(meta["dhash"], 16) ^ int(t_dhash, 16)).count("1")
        similarity = round((1.0 - hamming / 64.0) * 100, 1)
        result["comparison"] = {
            "exact_match": t_sha == meta["sha"],
            "visual_similarity": similarity,
            "target_sha256": t_sha,
            "target_dhash": t_dhash,
        }
    return result


def calculate_metrics(img_arr: np.ndarray) -> dict:
    results = {'entropy': {}, 'histogram': {}}
    for idx, name in enumerate(('r', 'g', 'b')):
        counts = np.bincount(img_arr[:, :, idx].flatten(), minlength=256)
        probs = counts / counts.sum()
        nz = probs[probs > 0]
        results['entropy'][name] = round(float(-np.sum(nz * np.log2(nz))), 4)
        binned = counts.reshape(64, 4).sum(axis=1)
        mx = float(binned.max()) or 1.0
        results['histogram'][name] = [round(float(v) / mx, 3) for v in binned]

    counts = np.bincount(img_arr.flatten(), minlength=256)
    probs = counts / counts.sum()
    nz = probs[probs > 0]
    total_h = float(-np.sum(nz * np.log2(nz)))
    results['entropy']['total'] = round(total_h, 4)
    results['entropy']['diffusion_score'] = round((total_h / 8.0) * 100, 2)
    return results


def image_to_base64(img: Image.Image) -> str:
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode('utf-8')


def _safe_stem(filename: str) -> str:
    stem = os.path.splitext(os.path.basename(filename or 'image'))[0]
    clean = re.sub(r'[^A-Za-z0-9_-]', '_', stem)[:48]
    return clean or 'image'


def cache_output_image(img: Image.Image, filename: str, burn: bool = False) -> str:
    purge_expired_cache()
    token = str(uuid.uuid4())
    safe_name = re.sub(r'[^A-Za-z0-9_.-]', '_', os.path.basename(filename))
    filepath = os.path.join(DOWNLOAD_FOLDER, f"{token}_{safe_name}")
    img.save(filepath, format="PNG")
    DOWNLOAD_CACHE[token] = (filepath, time.time() + CACHE_TTL_SECONDS, burn)
    return token


@app.route('/api/cipher', methods=['POST'])
def api_cipher():
    try:
        if 'file' not in request.files or not request.files['file'].filename:
            return jsonify({"success": False, "error": "Please upload a valid image."}), 400
        key = request.form.get('key', '').strip()
        if not key:
            return jsonify({"success": False, "error": "Passphrase or Key is required."}), 400
        if len(key) > MAX_KEY_LEN:
            return jsonify({"success": False, "error": f"Passphrase exceeds {MAX_KEY_LEN} character limit."}), 400

        algo = request.form.get('algorithm', 'aes-gcm')
        action = request.form.get('action', 'encrypt')
        kdf_tier = request.form.get('kdf_tier', 'standard')
        if algo not in ALGORITHMS or action not in ACTIONS or kdf_tier not in KDF_TIERS:
            return jsonify({"success": False, "error": "Invalid cipher option."}), 400
        burn = request.form.get('burn', '0') == '1'

        img = load_image_safe(request.files['file'])
        orig_metrics = calculate_metrics(np.array(img))

        if action == 'encrypt':
            out_img = encrypt_aead(img, key, algo, kdf_tier) if algo in ('aes-gcm', 'chacha20') else cipher_permutation(img, key, False)
            suffix = f"_{'perm' if algo == 'permutation' else algo}_enc.png"
        else:
            out_img = decrypt_aead(img, key) if algo in ('aes-gcm', 'chacha20') else cipher_permutation(img, key, True)
            suffix = f"_{'perm' if algo == 'permutation' else algo}_dec.png"

        out_metrics = calculate_metrics(np.array(out_img))
        out_sha, _ = image_hashes(out_img)
        out_filename = f"{_safe_stem(request.files['file'].filename)}{suffix}"
        token = cache_output_image(out_img, out_filename, burn=burn)

        return jsonify({
            "success": True,
            "filename": out_filename,
            "token": token,
            "burn": burn,
            "sha256": out_sha,
            "preview_url": image_to_base64(out_img),
            "orig_metrics": orig_metrics,
            "out_metrics": out_metrics,
        })
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    except Exception:
        return jsonify({"success": False, "error": "Cipher processing failed."}), 400


@app.route('/api/stego/embed', methods=['POST'])
def api_stego_embed():
    try:
        if 'file' not in request.files or not request.files['file'].filename:
            return jsonify({"success": False, "error": "No carrier image uploaded."}), 400
        message = request.form.get('message', '').strip()
        if not message:
            return jsonify({"success": False, "error": "Message cannot be empty."}), 400

        passphrase = request.form.get('passphrase', '').strip()
        burn = request.form.get('burn', '0') == '1'
        img = load_image_safe(request.files['file'])
        stego_img = embed_stego(img, message, passphrase)

        out_filename = f"{_safe_stem(request.files['file'].filename)}_stego.png"
        token = cache_output_image(stego_img, out_filename, burn=burn)

        return jsonify({
            "success": True,
            "filename": out_filename,
            "token": token,
            "preview_url": image_to_base64(stego_img),
            "payload_len": len(message.encode('utf-8')),
            "encrypted": bool(passphrase),
        })
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    except Exception:
        return jsonify({"success": False, "error": "Steganography embed failed."}), 400


@app.route('/api/stego/extract', methods=['POST'])
def api_stego_extract():
    try:
        if 'file' not in request.files or not request.files['file'].filename:
            return jsonify({"success": False, "error": "No image uploaded."}), 400
        passphrase = request.form.get('passphrase', '').strip()
        img = load_image_safe(request.files['file'])
        return jsonify({"success": True, "result": extract_stego(img, passphrase)})
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    except Exception:
        return jsonify({"success": False, "error": "Steganography extraction failed."}), 400


@app.route('/api/barcode/generate', methods=['POST'])
def api_barcode_generate():
    try:
        if 'file' not in request.files or not request.files['file'].filename:
            return jsonify({"success": False, "error": "Upload an image to generate its barcode."}), 400
        tag = request.form.get('tag', '')
        style = request.form.get('style', 'cyber')
        kind = request.form.get('kind', 'both')
        hmac_key = request.form.get('hmac_key', '')
        if style not in STYLES or kind not in BARCODE_KINDS:
            return jsonify({"success": False, "error": "Invalid barcode option."}), 400

        img = load_image_safe(request.files['file'])
        gen = generate_image_barcode(img, tag, style, hmac_key, build_scan_base_url(request), kind)
        stem = _safe_stem(request.files['file'].filename)

        resp = {"success": True, "info": gen["info"]}
        if "qr_img" in gen:
            fn = f"{stem}_qr.png"
            resp["qr"] = {"filename": fn, "token": cache_output_image(gen["qr_img"], fn), "preview_url": image_to_base64(gen["qr_img"])}
        if "bar1d_img" in gen:
            fn = f"{stem}_barcode1d.png"
            resp["barcode1d"] = {"filename": fn, "token": cache_output_image(gen["bar1d_img"], fn), "preview_url": image_to_base64(gen["bar1d_img"])}
        return jsonify(resp)
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    except Exception:
        return jsonify({"success": False, "error": "Barcode generation failed."}), 400


@app.route('/api/barcode/verify', methods=['POST'])
def api_barcode_verify():
    try:
        if 'barcode' not in request.files or not request.files['barcode'].filename:
            return jsonify({"success": False, "error": "Upload a CrypticPrism Barcode PNG."}), 400
        barcode_img = load_image_safe(request.files['barcode'])
        target_img = load_image_safe(request.files['target']) if ('target' in request.files and request.files['target'].filename) else None
        hmac_key = request.form.get('hmac_key', '')
        res = verify_image_barcode(barcode_img, target_img, hmac_key)
        return jsonify({"success": True, "verification": res})
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    except Exception:
        return jsonify({"success": False, "error": "Barcode verification failed."}), 400


@app.route('/api/admin/status', methods=['GET'])
@require_admin
def api_admin_status():
    return jsonify({
        "success": True,
        "cached_downloads": len(DOWNLOAD_CACHE),
        "vault_items": len([f for f in os.listdir(VAULT_FOLDER) if f.endswith('.json')]),
    })


@app.route('/api/admin/purge', methods=['POST'])
@require_admin
def api_admin_purge():
    return jsonify({"success": True, "purged": purge_expired_cache()})


@app.route('/download/<token>')
def download_file(token):
    try:
        norm_token = str(uuid.UUID(token))
    except ValueError:
        return "Invalid download token", 400

    purge_expired_cache()
    entry = DOWNLOAD_CACHE.get(norm_token)
    if not entry:
        return "File not found or expired", 404
    filepath, _, burn = entry
    if not _safe_child_path(DOWNLOAD_FOLDER, filepath) or not os.path.exists(filepath):
        return "File not found", 404

    filename = os.path.basename(filepath).split('_', 1)[-1]
    if burn:
        with open(filepath, 'rb') as f:
            data = io.BytesIO(f.read())
        DOWNLOAD_CACHE.pop(norm_token, None)
        try:
            os.remove(filepath)
        except OSError:
            pass
        return send_file(data, mimetype='image/png', as_attachment=True, download_name=filename)

    return send_file(filepath, as_attachment=True, download_name=filename)


@app.route('/view/<vid>')
def view_vault_image(vid):
    meta = load_vault_meta(vid)
    if not meta:
        return "Image not found", 404
    return render_template_string(
        """<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1">
        <title>{{ meta.tag }} · CrypticPrism</title>
        <style>body{margin:0;background:#070a12;color:#f3f6fb;font-family:system-ui,sans-serif;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;padding:18px;box-sizing:border-box}
        .box{max-width:680px;width:100%;background:#0e1422;border:1px solid rgba(0,240,255,.25);border-radius:16px;padding:18px;text-align:center}
        img{max-width:100%;max-height:70vh;border-radius:10px;background:#03050a;display:block;margin:12px auto}
        a{display:inline-block;margin-top:10px;padding:11px 22px;background:#00ff9d;color:#022c22;font-weight:700;border-radius:10px;text-decoration:none}
        .m{font-size:12px;color:#94a3b8;font-family:monospace;word-break:break-all}</style></head>
        <body><div class="box"><h3>{{ meta.tag }}</h3>
        <img src="/raw/{{ vid }}" alt="{{ meta.tag }}">
        <div class="m">{{ meta.w }}x{{ meta.h }} · SHA256: {{ meta.sha[:24] }}...</div>
        <a href="/raw/{{ vid }}?dl=1" download>📥 Download Image</a></div></body></html>""",
        meta=meta, vid=vid
    )


@app.route('/raw/<vid>')
def raw_vault_image(vid):
    if not re.fullmatch(r'[A-Za-z0-9]{6,16}', vid or ''):
        return "Invalid ID", 400
    path = os.path.join(VAULT_FOLDER, f"{vid}.png")
    if not _safe_child_path(VAULT_FOLDER, path) or not os.path.exists(path):
        return "Image not found", 404
    as_dl = request.args.get('dl') == '1'
    return send_file(path, mimetype='image/png', as_attachment=as_dl, download_name=f"crypticprism_{vid}.png")


@app.route('/')
def home():
    return render_template('index.html')


if __name__ == '__main__':
    lan_ip = get_lan_ip()
    print("---------------------------------------------------------------")
    print("   CRYPTICPRISM // SECURE IMAGE CRYPTO, STEGO & BARCODE SUITE")
    print(f"   LOCAL : http://127.0.0.1:{APP_PORT}")
    print(f"   DEVICE: http://{lan_ip}:{APP_PORT}  (Same Wi-Fi QR Scan)")
    print("---------------------------------------------------------------")
    app.run(host='0.0.0.0', port=APP_PORT, debug=False)
