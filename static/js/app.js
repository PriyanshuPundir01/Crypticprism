const selectedFiles = {};
const lastResults = {};
const stegoMaxBytes = { val: 0 };
const blobUrls = {};

function dataUrlToBlob(dataUrl) {
    const b64 = dataUrl.split(',')[1] || '';
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new Blob([bytes], { type: 'image/png' });
}

function setDownloadLink(elId, item, fallbackBurn = false) {
    const el = document.getElementById(elId);
    if (!el || !item) return;
    el.download = item.filename || 'crypticprism.png';
    if (fallbackBurn && /^[0-9a-f-]{36}$/i.test(item.token || '')) {
        el.href = '/download/' + item.token;
        return;
    }
    if (/^data:image\/png;base64,/i.test(item.preview_url || '')) {
        if (blobUrls[elId]) URL.revokeObjectURL(blobUrls[elId]);
        blobUrls[elId] = URL.createObjectURL(dataUrlToBlob(item.preview_url));
        el.href = blobUrls[elId];
    }
}

async function postForm(url, fd) {
    const res = await fetch(url, { method: 'POST', body: fd });
    if (res.status === 413) throw new Error("Image too large (max 4 MB on Vercel).");
    return res.json();
}

const PREVIEW_MAP = {
    'cipher': ['cipher-src-preview', 'cipher-src-img'],
    'barcode': ['barcode-src-preview', 'barcode-src-img'],
    'stego-embed': ['stego-embed-preview', 'stego-embed-img'],
    'stego-extract': ['stego-extract-preview', 'stego-extract-img'],
    'bverify': ['bverify-preview', 'bverify-img'],
    'btarget': ['btarget-preview', 'btarget-img'],
};

function switchTab(tabName, btn) {
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
    (btn || document.querySelector(`.tab-btn[data-tab="${tabName}"]`)).classList.add('active');
    document.getElementById('tab-' + tabName).classList.add('active');
}

function toggleMode(group, mode, btn) {
    btn.parentElement.querySelectorAll('button').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    const modes = group === 'stego' ? ['hide', 'read'] : ['create', 'verify'];
    modes.forEach(m => {
        document.getElementById(`${group}-mode-${m}`).style.display = (m === mode) ? 'block' : 'none';
    });
}

function applyTheme(isDay) {
    document.body.classList.toggle('day', isDay);
    const btn = document.getElementById('theme-btn');
    if (btn) {
        const useEl = btn.querySelector('use');
        if (useEl) useEl.setAttribute('href', isDay ? '#i-sun' : '#i-moon');
        btn.title = isDay ? 'Day Mode (Click for Night)' : 'Night Mode (Click for Day)';
    }
    localStorage.setItem('cp_theme', isDay ? 'day' : 'night');
}

function toggleTheme() {
    applyTheme(!document.body.classList.contains('day'));
}

function showToast(msg, type = 'info') {
    const toast = document.createElement('div');
    toast.className = 'toast ' + type;
    const icon = document.createElement('span');
    icon.textContent = type === 'error' ? '⚠️' : (type === 'success' ? '✅' : 'ℹ️');
    const text = document.createElement('span');
    text.textContent = msg;
    toast.append(icon, text);
    document.getElementById('toasts').appendChild(toast);
    setTimeout(() => toast.remove(), 3500);
}

function generateKey() {
    const charset = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%&*";
    const rnd = new Uint32Array(18);
    crypto.getRandomValues(rnd);
    const key = Array.from(rnd, n => charset[n % charset.length]).join('');
    document.getElementById('cipher-key').value = key;
    updateKeyStrength(key);
    showToast("Strong password generated", "success");
}

function updateKeyStrength(val) {
    const bar = document.getElementById('key-strength-bar');
    const lbl = document.getElementById('key-strength-lbl');
    let score = 0;
    if (val.length >= 8) score += 25;
    if (val.length >= 14) score += 25;
    if (/[A-Z]/.test(val) && /[a-z]/.test(val)) score += 20;
    if (/\d/.test(val)) score += 15;
    if (/[^A-Za-z0-9]/.test(val)) score += 15;
    const tiers = [[35, '#ff2e63', 'Weak'], [65, '#ffb703', 'Fair'], [85, '#00f0ff', 'Strong'], [101, '#00ff9d', 'Very Strong']];
    const [, col, name] = tiers.find(([lim]) => score < lim) || tiers[3];
    bar.style.width = (val ? Math.max(12, score) : 0) + '%';
    bar.style.background = col;
    lbl.textContent = val ? name : 'No password';
    lbl.style.color = val ? col : '';
}

function togglePass(id, btn) {
    const el = document.getElementById(id);
    const show = el.type === 'password';
    el.type = show ? 'text' : 'password';
    btn.textContent = show ? '🙈' : '👁️';
}

function copyText(id) {
    const el = document.getElementById(id);
    const val = el.value !== undefined ? el.value : el.textContent;
    if (!val) return;
    navigator.clipboard.writeText(val).then(() => showToast("Copied!", "success"));
}

function loadFileIntoContext(ctx, file, dataUrl) {
    selectedFiles[ctx] = file;
    const [boxId, imgId] = PREVIEW_MAP[ctx] || [];
    if (!boxId) return;
    document.getElementById(boxId).style.display = 'flex';
    const imgEl = document.getElementById(imgId);
    imgEl.src = dataUrl;
    if (ctx === 'stego-embed') {
        imgEl.onload = () => {
            stegoMaxBytes.val = Math.floor((imgEl.naturalWidth * imgEl.naturalHeight * 3) / 8) - 48;
            updateStegoCapacity();
        };
    }
}

function handleFileSelect(ctx) {
    const file = document.getElementById(ctx + '-file')?.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = e => loadFileIntoContext(ctx, file, e.target.result);
    reader.readAsDataURL(file);
}

function loadSampleImage(ctx) {
    const c = document.createElement('canvas');
    c.width = 480; c.height = 300;
    const g = c.getContext('2d');
    const grad = g.createLinearGradient(0, 0, 480, 300);
    grad.addColorStop(0, '#09152b'); grad.addColorStop(0.5, '#1d1145'); grad.addColorStop(1, '#082c38');
    g.fillStyle = grad; g.fillRect(0, 0, 480, 300);
    [['#ff2e63', 95], ['#ffb703', 130], ['#00ff9d', 165], ['#00f0ff', 200]].forEach(([col, y]) => {
        g.strokeStyle = col; g.lineWidth = 10;
        g.beginPath(); g.moveTo(240, 145); g.lineTo(470, y); g.stroke();
    });
    g.fillStyle = 'rgba(255,255,255,0.16)'; g.strokeStyle = '#00f0ff'; g.lineWidth = 3;
    g.beginPath(); g.moveTo(240, 55); g.lineTo(325, 225); g.lineTo(155, 225); g.closePath(); g.fill(); g.stroke();
    g.fillStyle = '#fff'; g.font = 'bold 20px sans-serif'; g.fillText('CRYPTICPRISM', 165, 268);

    c.toBlob(blob => {
        loadFileIntoContext(ctx, new File([blob], 'demo_prism.png', { type: 'image/png' }), c.toDataURL('image/png'));
        showToast("Demo image loaded!", "success");
    }, 'image/png');
}

function updateStegoCapacity() {
    const used = new TextEncoder().encode(document.getElementById('stego-message').value).length;
    const max = stegoMaxBytes.val;
    const lbl = document.getElementById('stego-cap-lbl');
    const bar = document.getElementById('stego-cap-bar');
    if (!max) { lbl.textContent = `${used} bytes`; return; }
    const pct = Math.min(100, (used / max) * 100);
    lbl.textContent = `${used} / ${max.toLocaleString()} bytes`;
    bar.style.width = pct + '%';
    bar.style.background = pct > 90 ? '#ff2e63' : '#00ff9d';
}

function initSplitSlider() {
    const wrap = document.getElementById('cipher-split-wrap');
    let dragging = false;
    const move = x => {
        const rect = wrap.getBoundingClientRect();
        const pct = Math.max(2, Math.min(98, ((x - rect.left) / rect.width) * 100));
        document.getElementById('cipher-split-top').style.clipPath = `inset(0 ${100 - pct}% 0 0)`;
        document.getElementById('cipher-split-handle').style.left = pct + '%';
    };
    wrap.addEventListener('pointerdown', e => { dragging = true; wrap.setPointerCapture(e.pointerId); move(e.clientX); });
    wrap.addEventListener('pointermove', e => { if (dragging) move(e.clientX); });
    wrap.addEventListener('pointerup', () => dragging = false);
}

function setSplitMode(isSplit, btn) {
    btn.parentElement.querySelectorAll('button').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById('cipher-split-top').style.display = isSplit ? 'flex' : 'none';
    document.getElementById('cipher-split-handle').style.display = isSplit ? 'flex' : 'none';
    document.querySelectorAll('.split-tag').forEach(t => t.style.display = isSplit ? 'block' : 'none');
}

function renderHistogram(canvasId, outHist, origHist) {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const w = canvas.width = canvas.parentElement.clientWidth - 16 || 320;
    const h = canvas.height = 105;
    ctx.clearRect(0, 0, w, h);
    const colors = { r: '#ff2e63', g: '#00ff9d', b: '#00f0ff' };
    [[origHist, true], [outHist, false]].forEach(([hist, dashed]) => {
        if (!hist) return;
        ctx.setLineDash(dashed ? [4, 3] : []);
        ctx.globalAlpha = dashed ? 0.45 : 0.95;
        ctx.lineWidth = dashed ? 1.2 : 1.8;
        ['r', 'g', 'b'].forEach(ch => {
            const arr = hist[ch]; if (!arr) return;
            ctx.beginPath(); ctx.strokeStyle = colors[ch];
            arr.forEach((v, i) => {
                const x = (i / (arr.length - 1)) * w, y = h - (v * (h - 8));
                i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
            });
            ctx.stroke();
        });
    });
    ctx.setLineDash([]); ctx.globalAlpha = 1;
}

function dataUrlToContext(dataUrl, filename, targetCtx, targetTab) {
    if (!/^data:image\/png;base64,/i.test(dataUrl || '')) return;
    loadFileIntoContext(targetCtx, new File([dataUrlToBlob(dataUrl)], filename, { type: 'image/png' }), dataUrl);
    if (targetTab) switchTab(targetTab);
}

function pipeCipher(dest) {
    const res = lastResults.cipher;
    if (!res) return;
    if (dest === 'self') dataUrlToContext(res.preview_url, res.filename, 'cipher');
    else if (dest === 'barcode') {
        toggleMode('barcode', 'create', document.getElementById('btn-bar-create'));
        dataUrlToContext(res.preview_url, res.filename, 'barcode', 'barcode');
    }
}

function pipeStegoToExtract() {
    const res = lastResults.stego;
    if (!res) return;
    const readBtn = document.querySelectorAll('#tab-stego .pill-switch button')[1];
    toggleMode('stego', 'read', readBtn);
    dataUrlToContext(res.preview_url, res.filename, 'stego-extract');
}

function pipeBarcodeToVerify() {
    const res = lastResults.barcode;
    const item = res?.qr || res?.barcode1d;
    if (!item) return;
    toggleMode('barcode', 'verify', document.getElementById('btn-bar-verify'));
    dataUrlToContext(item.preview_url, item.filename, 'bverify');
}

async function executeCipher(action) {
    const file = selectedFiles['cipher'] || document.getElementById('cipher-file').files[0];
    const key = document.getElementById('cipher-key').value.trim();
    if (!file) return showToast("Please pick an image (or click Try Demo)", "error");
    if (!key) return showToast("Please enter a password", "error");

    const fd = new FormData();
    fd.append('file', file); fd.append('key', key);
    fd.append('algorithm', document.getElementById('cipher-algo').value);
    fd.append('kdf_tier', document.getElementById('cipher-kdf').value);
    fd.append('burn', document.getElementById('cipher-burn').checked ? '1' : '0');
    fd.append('action', action);

    try {
        const data = await postForm('/api/cipher', fd);
        if (!data.success) return showToast(data.error, "error");
        lastResults.cipher = data;
        document.getElementById('cipher-res-placeholder').style.display = 'none';
        document.getElementById('cipher-res-content').style.display = 'block';
        document.getElementById('cipher-view-toggle').style.display = 'inline-flex';
        document.getElementById('cipher-res-img').src = data.preview_url;
        document.getElementById('cipher-cmp-orig').src = document.getElementById('cipher-src-img').src;
        document.getElementById('cipher-filename').textContent = data.filename + (data.burn ? ' 🔥' : '');
        setDownloadLink('cipher-download-btn', data, data.burn);
        document.getElementById('cipher-sha').textContent = data.sha256;
        document.getElementById('cipher-diffusion').textContent = data.out_metrics.entropy.diffusion_score + '%';
        renderHistogram('cipher-histogram', data.out_metrics.histogram, data.orig_metrics.histogram);
        showToast(action === 'encrypt' ? "Image locked!" : "Image unlocked!", "success");
    } catch (e) { showToast(e.message || "Server error", "error"); }
}

async function executeStegoEmbed() {
    const file = selectedFiles['stego-embed'] || document.getElementById('stego-embed-file').files[0];
    const msg = document.getElementById('stego-message').value.trim();
    if (!file) return showToast("Please pick a cover image", "error");
    if (!msg) return showToast("Please type a secret message", "error");

    const fd = new FormData();
    fd.append('file', file); fd.append('message', msg);
    fd.append('passphrase', document.getElementById('stego-passphrase').value.trim());
    try {
        const data = await postForm('/api/stego/embed', fd);
        if (!data.success) return showToast(data.error, "error");
        lastResults.stego = data;
        document.getElementById('stego-embed-result').style.display = 'block';
        setDownloadLink('stego-embed-download', data);
        showToast("Message hidden in image!", "success");
    } catch (e) { showToast(e.message || "Error hiding message", "error"); }
}

async function executeStegoExtract() {
    const file = selectedFiles['stego-extract'] || document.getElementById('stego-extract-file').files[0];
    if (!file) return showToast("Please pick an image first", "error");

    const fd = new FormData();
    fd.append('file', file);
    fd.append('passphrase', document.getElementById('stego-extract-pass').value.trim());
    try {
        const data = await postForm('/api/stego/extract', fd);
        if (!data.success) return showToast(data.error, "error");
        if (data.result.requires_key) return showToast("This message is locked — enter the password!", "error");
        document.getElementById('stego-read-box').style.display = 'block';
        document.getElementById('stego-recovered').value = data.result.message;
        showToast("Secret message revealed!", "success");
    } catch (e) { showToast(e.message || "Extraction error", "error"); }
}

async function executeBarcodeGen() {
    const file = selectedFiles['barcode'] || document.getElementById('barcode-file').files[0];
    if (!file) return showToast("Pick an image or click Try Demo", "error");
    const fd = new FormData();
    fd.append('file', file);
    fd.append('tag', document.getElementById('barcode-tag').value);
    fd.append('kind', document.getElementById('barcode-kind').value);
    fd.append('style', document.getElementById('barcode-style').value);
    fd.append('hmac_key', document.getElementById('barcode-hmac').value);

    try {
        const data = await postForm('/api/barcode/generate', fd);
        if (!data.success) return showToast(data.error, "error");
        lastResults.barcode = data;
        document.getElementById('barcode-result').style.display = 'block';
        const showPair = (wrapId, imgId, dlId, item) => {
            document.getElementById(wrapId).style.display = item ? 'block' : 'none';
            if (item) {
                document.getElementById(imgId).src = item.preview_url;
                setDownloadLink(dlId, item);
            }
        };
        showPair('qr-card-wrap', 'qr-res-img', 'qr-download', data.qr);
        showPair('bar1d-card-wrap', 'bar1d-res-img', 'bar1d-download', data.barcode1d);
        const link = document.getElementById('barcode-scan-link');
        const safeUrl = /^https?:\/\//i.test(data.info.scan_url || '') ? data.info.scan_url : '#';
        link.href = safeUrl;
        link.textContent = safeUrl;
        showToast("Barcodes generated!", "success");
    } catch (e) { showToast(e.message || "Barcode generation failed", "error"); }
}

async function executeBarcodeVerify() {
    const bfile = selectedFiles['bverify'] || document.getElementById('bverify-file').files[0];
    if (!bfile) return showToast("Please upload a Barcode PNG", "error");
    const tfile = selectedFiles['btarget'] || document.getElementById('btarget-file').files[0];

    const fd = new FormData();
    fd.append('barcode', bfile);
    if (tfile) fd.append('target', tfile);
    fd.append('hmac_key', document.getElementById('bverify-hmac').value);

    try {
        const data = await postForm('/api/barcode/verify', fd);
        if (!data.success) return showToast(data.error, "error");
        const v = data.verification, m = v.barcode_meta, box = document.getElementById('bverify-output');
        box.style.display = 'block'; box.className = 'verify-box';
        const lines = [`Label: ${m.tag} (${m.w}x${m.h})`, `Signature: ${v.hmac_status.toUpperCase()}`];
        if (v.comparison) {
            const c = v.comparison;
            lines.push(c.exact_match ? '✅ AUTHENTIC: 100% Exact Match!' : `⚠️ MISMATCH: Visual Similarity ${c.visual_similarity}%`);
            box.classList.add(c.exact_match ? 'verdict-ok' : (c.visual_similarity >= 85 ? 'verdict-warn' : 'verdict-bad'));
        } else if (v.hmac_status === 'valid') box.classList.add('verdict-ok');
        else if (v.hmac_status === 'invalid') box.classList.add('verdict-bad');
        box.textContent = lines.join('\n');
        box.style.whiteSpace = 'pre-wrap';
    } catch { showToast("Verification failed", "error"); }
}

document.addEventListener('DOMContentLoaded', () => {
    applyTheme(localStorage.getItem('cp_theme') === 'day');
    const qTab = new URLSearchParams(location.search).get('tab');
    if (['cipher', 'stego', 'barcode'].includes(qTab)) switchTab(qTab);
    initSplitSlider();
    document.querySelectorAll('.dropzone').forEach(dz => {
        ['dragenter', 'dragover'].forEach(ev => dz.addEventListener(ev, () => dz.classList.add('dragover')));
        ['dragleave', 'drop'].forEach(ev => dz.addEventListener(ev, () => dz.classList.remove('dragover')));
    });

    const bg = document.getElementById('prism-bg'), ctx = bg.getContext('2d');
    const resize = () => { bg.width = innerWidth; bg.height = innerHeight; };
    resize(); addEventListener('resize', resize);
    const pts = Array.from({ length: 24 }, () => ({
        x: Math.random() * innerWidth, y: Math.random() * innerHeight,
        vx: (Math.random() - 0.5) * 0.35, vy: (Math.random() - 0.5) * 0.35
    }));
    (function tick() {
        ctx.clearRect(0, 0, bg.width, bg.height);
        const col = getComputedStyle(document.documentElement).getPropertyValue('--accent').trim() || '#00f0ff';
        pts.forEach((p, i) => {
            p.x = (p.x + p.vx + bg.width) % bg.width; p.y = (p.y + p.vy + bg.height) % bg.height;
            ctx.fillStyle = col; ctx.fillRect(p.x, p.y, 2, 2);
            for (let j = i + 1; j < pts.length; j++) {
                const d = Math.hypot(p.x - pts[j].x, p.y - pts[j].y);
                if (d < 120) {
                    ctx.strokeStyle = col; ctx.globalAlpha = (1 - d / 120) * 0.18;
                    ctx.beginPath(); ctx.moveTo(p.x, p.y); ctx.lineTo(pts[j].x, pts[j].y); ctx.stroke();
                    ctx.globalAlpha = 1;
                }
            }
        });
        requestAnimationFrame(tick);
    })();
});
