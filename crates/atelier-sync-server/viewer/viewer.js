/* Atelier RFC-07 Zero-Knowledge Static Share Viewer
 * Zero third-party scripts: pure JS RFC 8439 ChaCha20-Poly1305 + SHA-256/HMAC/PBKDF2 + safe Markdown.
 * Works both in browser (HTTPS or LAN HTTP) and under Node.js for cross-language verification tests.
 */
(function (root) {
  "use strict";

  const te = new TextEncoder();
  const td = new TextDecoder();

  function b64ToBytes(b64) {
    const clean = b64.replace(/-/g, "+").replace(/_/g, "/");
    const pad = clean.length % 4 === 0 ? "" : "=".repeat(4 - (clean.length % 4));
    const norm = clean + pad;
    if (typeof Buffer !== "undefined") {
      return new Uint8Array(Buffer.from(norm, "base64"));
    }
    const bin = atob(norm);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToB64(bytes) {
    if (typeof Buffer !== "undefined") {
      return Buffer.from(bytes).toString("base64");
    }
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  // =========================================================================
  // Pure JS SHA-256, HMAC-SHA256 & PBKDF2-HMAC-SHA256 (works even on LAN HTTP)
  // =========================================================================
  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }

  function sha256(msg) {
    const len = msg.length;
    const bitLenHi = Math.floor((len * 8) / 0x100000000);
    const bitLenLo = (len * 8) >>> 0;
    const padLen = ((len + 9 + 63) >> 6) << 6;
    const buf = new Uint8Array(padLen);
    buf.set(msg);
    buf[len] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(padLen - 8, bitLenHi, false);
    dv.setUint32(padLen - 4, bitLenLo, false);

    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const w = new Uint32Array(64);

    for (let off = 0; off < padLen; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }

    const out = new Uint8Array(32);
    const odv = new DataView(out.buffer);
    odv.setUint32(0, h0, false); odv.setUint32(4, h1, false);
    odv.setUint32(8, h2, false); odv.setUint32(12, h3, false);
    odv.setUint32(16, h4, false); odv.setUint32(20, h5, false);
    odv.setUint32(24, h6, false); odv.setUint32(28, h7, false);
    return out;
  }

  function hmacSha256(keyBytes, msgBytes) {
    let k = keyBytes.length > 64 ? sha256(keyBytes) : keyBytes;
    const ipad = new Uint8Array(64 + msgBytes.length);
    const opad = new Uint8Array(64 + 32);
    for (let i = 0; i < 64; i++) {
      const kb = i < k.length ? k[i] : 0;
      ipad[i] = kb ^ 0x36;
      opad[i] = kb ^ 0x5c;
    }
    ipad.set(msgBytes, 64);
    opad.set(sha256(ipad), 64);
    return sha256(opad);
  }

  async function pbkdf2Sha256(passwordBytes, saltBytes, iterations) {
    if (typeof crypto !== "undefined" && crypto.subtle) {
      try {
        const baseKey = await crypto.subtle.importKey("raw", passwordBytes, "PBKDF2", false, ["deriveBits"]);
        const bits = await crypto.subtle.deriveBits(
          { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations },
          baseKey,
          256
        );
        return new Uint8Array(bits);
      } catch (_) {
        // Fallback to pure JS below
      }
    }
    // Single 32-byte block PBKDF2-HMAC-SHA256
    const block = new Uint8Array(saltBytes.length + 4);
    block.set(saltBytes);
    block[saltBytes.length + 3] = 1;
    let u = hmacSha256(passwordBytes, block);
    const out = new Uint8Array(u);
    for (let i = 1; i < iterations; i++) {
      u = hmacSha256(passwordBytes, u);
      for (let j = 0; j < 32; j++) out[j] ^= u[j];
    }
    return out;
  }

  // =========================================================================
  // Pure JS RFC 8439 ChaCha20-Poly1305 AEAD
  // =========================================================================
  function rotl32(v, c) { return ((v << c) | (v >>> (32 - c))) >>> 0; }

  function chachaBlock(key, counter, nonce) {
    const s = new Uint32Array(16);
    const kdv = new DataView(key.buffer, key.byteOffset, 32);
    const ndv = new DataView(nonce.buffer, nonce.byteOffset, 12);
    s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
    for (let i = 0; i < 8; i++) s[4 + i] = kdv.getUint32(i * 4, true);
    s[12] = counter >>> 0;
    s[13] = ndv.getUint32(0, true);
    s[14] = ndv.getUint32(4, true);
    s[15] = ndv.getUint32(8, true);

    const w = new Uint32Array(s);
    function qr(a, b, c, d) {
      w[a] = (w[a] + w[b]) >>> 0; w[d] = rotl32(w[d] ^ w[a], 16);
      w[c] = (w[c] + w[d]) >>> 0; w[b] = rotl32(w[b] ^ w[c], 12);
      w[a] = (w[a] + w[b]) >>> 0; w[d] = rotl32(w[d] ^ w[a], 8);
      w[c] = (w[c] + w[d]) >>> 0; w[b] = rotl32(w[b] ^ w[c], 7);
    }
    for (let i = 0; i < 10; i++) {
      qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
      qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
    }
    const out = new Uint8Array(64);
    const odv = new DataView(out.buffer);
    for (let i = 0; i < 16; i++) odv.setUint32(i * 4, (w[i] + s[i]) >>> 0, true);
    return out;
  }

  function chacha20Xor(key, counter, nonce, input) {
    const out = new Uint8Array(input.length);
    for (let off = 0, ctr = counter; off < input.length; off += 64, ctr++) {
      const ks = chachaBlock(key, ctr, nonce);
      const n = Math.min(64, input.length - off);
      for (let i = 0; i < n; i++) out[off + i] = input[off + i] ^ ks[i];
    }
    return out;
  }

  function leBytesToBigInt(bytes) {
    let acc = 0n;
    for (let i = bytes.length - 1; i >= 0; i--) {
      acc = (acc << 8n) | BigInt(bytes[i]);
    }
    return acc;
  }

  function poly1305Tag(otk, macData) {
    const rBytes = new Uint8Array(otk.slice(0, 16));
    rBytes[3] &= 15; rBytes[7] &= 15; rBytes[11] &= 15; rBytes[15] &= 15;
    rBytes[4] &= 252; rBytes[8] &= 252; rBytes[12] &= 252;
    const r = leBytesToBigInt(rBytes);
    const s = leBytesToBigInt(otk.slice(16, 32));
    const p = (1n << 130n) - 5n;

    let a = 0n;
    for (let off = 0; off < macData.length; off += 16) {
      const slice = macData.subarray(off, Math.min(off + 16, macData.length));
      const n = leBytesToBigInt(slice) + (1n << BigInt(8 * slice.length));
      a = ((a + n) * r) % p;
    }
    a = (a + s) & ((1n << 128n) - 1n);
    const tag = new Uint8Array(16);
    for (let i = 0; i < 16; i++) tag[i] = Number((a >> BigInt(8 * i)) & 0xffn);
    return tag;
  }

  function buildPolyMacData(aad, ct) {
    const aadPad = (16 - (aad.length % 16)) % 16;
    const ctPad = (16 - (ct.length % 16)) % 16;
    const buf = new Uint8Array(aad.length + aadPad + ct.length + ctPad + 16);
    let pos = 0;
    buf.set(aad, pos); pos += aad.length + aadPad;
    buf.set(ct, pos); pos += ct.length + ctPad;
    const dv = new DataView(buf.buffer);
    dv.setUint32(pos, aad.length >>> 0, true);
    dv.setUint32(pos + 4, Math.floor(aad.length / 0x100000000), true);
    dv.setUint32(pos + 8, ct.length >>> 0, true);
    dv.setUint32(pos + 12, Math.floor(ct.length / 0x100000000), true);
    return buf;
  }

  function chacha20Poly1305Open(key, nonce, ctWithTag, aad) {
    if (key.length !== 32 || nonce.length !== 12 || ctWithTag.length < 16) {
      throw new Error("Invalid key, nonce, or ciphertext length");
    }
    const ct = ctWithTag.subarray(0, ctWithTag.length - 16);
    const givenTag = ctWithTag.subarray(ctWithTag.length - 16);
    const otk = chachaBlock(key, 0, nonce).subarray(0, 32);
    const expectedTag = poly1305Tag(otk, buildPolyMacData(aad, ct));
    let diff = 0;
    for (let i = 0; i < 16; i++) diff |= givenTag[i] ^ expectedTag[i];
    if (diff !== 0) {
      throw new Error("Authentication tag mismatch (wrong key, access code, or tampered data)");
    }
    return chacha20Xor(key, 1, nonce, ct);
  }

  async function gunzipBytes(bytes) {
    if (typeof DecompressionStream !== "undefined") {
      const ds = new DecompressionStream("gzip");
      const stream = new Response(bytes).body.pipeThrough(ds);
      const ab = await new Response(stream).arrayBuffer();
      return new Uint8Array(ab);
    }
    if (typeof require !== "undefined") {
      const zlib = require("zlib");
      return new Uint8Array(zlib.gunzipSync(Buffer.from(bytes)));
    }
    throw new Error("Browser does not support DecompressionStream('gzip')");
  }

  async function deriveShareContentKey(shareKeyBytes, accessCode, saltBytes, iterations) {
    if (!accessCode) return shareKeyBytes;
    const codeBytes = te.encode(accessCode);
    const ikm = new Uint8Array(shareKeyBytes.length + 1 + codeBytes.length);
    ikm.set(shareKeyBytes, 0);
    ikm[shareKeyBytes.length] = 0x00;
    ikm.set(codeBytes, shareKeyBytes.length + 1);
    return pbkdf2Sha256(ikm, saltBytes, iterations);
  }

  function computeAccessCodeProofB64(shareId, accessCode) {
    const mac = hmacSha256(te.encode(accessCode), te.encode("atelier-share-proof|" + shareId));
    return bytesToB64(mac);
  }

  async function decryptShareManifest(manifestB64, shareId, contentKey) {
    const envBytes = b64ToBytes(manifestB64);
    const env = JSON.parse(td.decode(envBytes));
    const expectedAad = "atelier:share-manifest:v1|id=" + shareId;
    if (env.v !== 1 || env.alg !== "chacha20-poly1305" || env.aad !== expectedAad) {
      throw new Error("Invalid share envelope metadata");
    }
    const nonce = b64ToBytes(env.nonce_b64);
    const ct = b64ToBytes(env.ct_b64);
    let plain = chacha20Poly1305Open(contentKey, nonce, ct, te.encode(expectedAad));
    if (env.comp === "gzip") {
      plain = await gunzipBytes(plain);
    } else if (env.comp !== "none") {
      throw new Error("Unsupported compression: " + env.comp);
    }
    return JSON.parse(td.decode(plain));
  }

  function decryptShareAsset(ctBytes, nonceB64, shareId, blobKey, contentKey) {
    const nonce = b64ToBytes(nonceB64);
    const aad = te.encode("atelier:share-asset:v1|id=" + shareId + "|blob=" + blobKey);
    return chacha20Poly1305Open(contentKey, nonce, ctBytes, aad);
  }

  // =========================================================================
  // XSS-Safe Allowlist Markdown Renderer
  // =========================================================================
  function escHtml(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function safeHref(url) {
    const trimmed = url.trim();
    if (/^https?:\/\//i.test(trimmed) || /^mailto:/i.test(trimmed)) {
      return escHtml(trimmed);
    }
    return "#";
  }

  function renderInline(raw, assetUrls) {
    let s = escHtml(raw);
    // Inline code first
    const codeSlots = [];
    s = s.replace(/`([^`]+)`/g, (_, inner) => {
      const idx = codeSlots.length;
      codeSlots.push("<code>" + inner + "</code>");
      return "\x00CODE" + idx + "\x00";
    });
    // Images: only allow decrypted local blob URLs
    s = s.replace(/!\[([^\]]*)\]\(([^)]+)\)/g, (_, alt, src) => {
      const resolved = assetUrls && assetUrls.get(src.trim());
      if (resolved) {
        return '<img alt="' + alt + '" src="' + escHtml(resolved) + '" />';
      }
      return '<span class="muted">[图片: ' + alt + "]</span>";
    });
    // Links
    s = s.replace(/\[([^\]]+)\]\(([^)]+)\)/g, (_, label, url) => {
      return '<a href="' + safeHref(url) + '" target="_blank" rel="noopener noreferrer">' + label + "</a>";
    });
    s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    s = s.replace(/\*([^*]+)\*/g, "<em>$1</em>");
    s = s.replace(/\x00CODE(\d+)\x00/g, (_, idx) => codeSlots[Number(idx)]);
    return s;
  }

  function renderMarkdownSafe(md, assetUrls) {
    const lines = String(md || "").replace(/\r\n/g, "\n").split("\n");
    const out = [];
    let i = 0;
    while (i < lines.length) {
      const line = lines[i];
      const fence = line.match(/^```(.*)$/);
      if (fence) {
        const buf = [];
        i++;
        while (i < lines.length && !lines[i].startsWith("```")) {
          buf.push(escHtml(lines[i]));
          i++;
        }
        i++;
        out.push("<pre><code>" + buf.join("\n") + "</code></pre>");
        continue;
      }
      const h = line.match(/^(#{1,6})\s+(.*)$/);
      if (h) {
        const lvl = h[1].length;
        out.push("<h" + lvl + ">" + renderInline(h[2], assetUrls) + "</h" + lvl + ">");
        i++;
        continue;
      }
      if (/^---+$/.test(line.trim())) {
        out.push("<hr />");
        i++;
        continue;
      }
      if (line.startsWith("> ")) {
        const q = [];
        while (i < lines.length && lines[i].startsWith("> ")) {
          q.push(renderInline(lines[i].slice(2), assetUrls));
          i++;
        }
        out.push("<blockquote>" + q.join("<br />") + "</blockquote>");
        continue;
      }
      if (/^\s*[-*]\s+/.test(line)) {
        const items = [];
        while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
          items.push("<li>" + renderInline(lines[i].replace(/^\s*[-*]\s+/, ""), assetUrls) + "</li>");
          i++;
        }
        out.push("<ul>" + items.join("") + "</ul>");
        continue;
      }
      if (!line.trim()) {
        i++;
        continue;
      }
      const para = [];
      while (
        i < lines.length &&
        lines[i].trim() &&
        !lines[i].startsWith("```") &&
        !/^#{1,6}\s+/.test(lines[i]) &&
        !lines[i].startsWith("> ") &&
        !/^\s*[-*]\s+/.test(lines[i])
      ) {
        para.push(renderInline(lines[i], assetUrls));
        i++;
      }
      out.push("<p>" + para.join(" ") + "</p>");
    }
    return out.join("\n");
  }

  // Export for Node.js cross-language test verification
  if (typeof module !== "undefined" && module.exports) {
    module.exports = {
      b64ToBytes,
      bytesToB64,
      sha256,
      hmacSha256,
      pbkdf2Sha256,
      chacha20Poly1305Open,
      deriveShareContentKey,
      computeAccessCodeProofB64,
      decryptShareManifest,
      decryptShareAsset,
      renderMarkdownSafe,
    };
    return;
  }

  // =========================================================================
  // Browser Boot Flow
  // =========================================================================
  const blobUrls = [];
  window.addEventListener("beforeunload", () => {
    for (const u of blobUrls) URL.revokeObjectURL(u);
  });

  function $(id) { return document.getElementById(id); }

  function showError(title, msg) {
    $("status-badge").textContent = "无法访问";
    $("gate").classList.add("hidden");
    $("doc-card").classList.add("hidden");
    $("error-card").classList.remove("hidden");
    $("error-title").textContent = title;
    $("error-msg").textContent = msg;
  }

  function parseHashKey() {
    const hash = (window.location.hash || "").replace(/^#/, "");
    const parts = hash.split("&");
    for (const p of parts) {
      if (p.startsWith("k=")) {
        const bytes = b64ToBytes(p.slice(2));
        if (bytes.length === 32) return bytes;
      }
    }
    return null;
  }

  function parseShareId() {
    const m = window.location.pathname.match(/\/s\/([^/]+)/);
    return m ? decodeURIComponent(m[1]) : null;
  }

  async function fetchAndRender(shareId, shareKey, meta, accessCode) {
    let saltBytes = null;
    let iters = 310000;
    if (meta.requires_access_code) {
      saltBytes = b64ToBytes(meta.access_code_salt_b64 || "");
      iters = (meta.access_code_params && meta.access_code_params.iterations) || 310000;
    }

    const body = meta.requires_access_code
      ? { access_code_proof_b64: computeAccessCodeProofB64(shareId, accessCode) }
      : {};

    const resp = await fetch("/v1/public/shares/" + encodeURIComponent(shareId) + "/fetch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });

    if (resp.status === 410 || resp.status === 404) {
      showError("分享链接已失效", "该分享可能已过期、已达到查看次数上限或已被创建者吊销。");
      return;
    }
    if (resp.status === 401 || resp.status === 403) {
      $("gate-error").textContent = "提取码不正确，请重试。";
      $("gate-error").classList.remove("hidden");
      return;
    }
    if (resp.status === 429) {
      $("gate-error").textContent = "提取码尝试次数过多，请稍后再试。";
      $("gate-error").classList.remove("hidden");
      return;
    }
    if (!resp.ok) {
      showError("加载失败", "服务端返回状态 " + resp.status);
      return;
    }

    const data = await resp.json();
    const contentKey = await deriveShareContentKey(shareKey, accessCode, saltBytes, iters);
    const bundle = await decryptShareManifest(data.encrypted_manifest_b64, shareId, contentKey);

    const dlMap = new Map();
    for (const d of data.asset_downloads || []) dlMap.set(d.blob_key, d.download_url);

    const assetUrls = new Map();
    const downloadAssets = [];
    for (const asset of bundle.assets || []) {
      const url = dlMap.get(asset.blob_key);
      if (!url) continue;
      const aResp = await fetch(url);
      if (!aResp.ok) continue;
      const ctBuf = new Uint8Array(await aResp.arrayBuffer());
      const plainBytes = decryptShareAsset(ctBuf, asset.nonce_b64, shareId, asset.blob_key, contentKey);
      const blob = new Blob([plainBytes], { type: asset.mime_type || "application/octet-stream" });
      const objUrl = URL.createObjectURL(blob);
      blobUrls.push(objUrl);
      assetUrls.set(asset.rel_path, objUrl);
      downloadAssets.push({ rel_path: asset.rel_path, size_bytes: asset.size_bytes, url: objUrl });
    }

    $("gate").classList.add("hidden");
    $("error-card").classList.add("hidden");
    $("doc-card").classList.remove("hidden");
    $("status-badge").textContent = "已在本地零知识解密";
    document.title = bundle.title + " · Atelier 分享";
    $("doc-title").textContent = bundle.title;

    const metaParts = [];
    if (bundle.author_display) metaParts.push("作者：" + bundle.author_display);
    if (bundle.updated_at) metaParts.push("更新：" + new Date(bundle.updated_at).toLocaleString());
    if (data.max_views) metaParts.push("浏览：" + data.view_count + " / " + data.max_views);
    if (data.expires_at) metaParts.push("有效期至：" + new Date(data.expires_at).toLocaleString());
    $("doc-meta").innerHTML = metaParts.map((m) => "<span>" + escHtml(m) + "</span>").join("");

    $("doc-tags").innerHTML = (bundle.tags || [])
      .map((t) => '<span class="tag">' + escHtml(t) + "</span>")
      .join("");

    $("doc-body").innerHTML = renderMarkdownSafe(bundle.markdown, assetUrls);

    if (bundle.highlights && bundle.highlights.length > 0) {
      $("doc-highlights").classList.remove("hidden");
      $("highlights-list").innerHTML = bundle.highlights
        .map(
          (h) =>
            '<div class="hl-item"><div>' +
            escHtml(h.quote) +
            "</div>" +
            (h.note ? '<div class="hl-note">' + escHtml(h.note) + "</div>" : "") +
            "</div>"
        )
        .join("");
    }

    if (bundle.allow_download && downloadAssets.length > 0) {
      $("doc-assets").classList.remove("hidden");
      $("assets-list").innerHTML = downloadAssets
        .map(
          (a) =>
            '<div class="asset-row"><span>' +
            escHtml(a.rel_path) +
            '</span><a href="' +
            escHtml(a.url) +
            '" download="' +
            escHtml(a.rel_path.split("/").pop() || "file") +
            '">下载</a></div>'
        )
        .join("");
    }
  }

  async function boot() {
    const shareId = parseShareId();
    const shareKey = parseHashKey();
    if (!shareId) {
      showError("无效链接", "缺少分享标识。");
      return;
    }
    if (!shareKey) {
      showError("缺少本地解密密钥", "链接缺少 #k=... 端到端解密密钥片段，服务端无法协助恢复。");
      return;
    }
    try {
      const metaResp = await fetch("/v1/public/shares/" + encodeURIComponent(shareId) + "/meta");
      if (metaResp.status === 410 || metaResp.status === 404) {
        showError("分享链接已失效", "该分享可能已过期、已达查看上限或已被吊销。");
        return;
      }
      if (!metaResp.ok) {
        showError("无法读取分享元信息", "服务端状态码：" + metaResp.status);
        return;
      }
      const meta = await metaResp.json();
      if (meta.requires_access_code) {
        $("status-badge").textContent = "等待输入提取码";
        $("gate").classList.remove("hidden");
        $("code-form").addEventListener("submit", async (ev) => {
          ev.preventDefault();
          $("gate-error").classList.add("hidden");
          const code = $("code-input").value.trim();
          if (!code) return;
          try {
            await fetchAndRender(shareId, shareKey, meta, code);
          } catch (e) {
            $("gate-error").textContent = "本地解密失败：" + e.message;
            $("gate-error").classList.remove("hidden");
          }
        });
      } else {
        await fetchAndRender(shareId, shareKey, meta, null);
      }
    } catch (e) {
      showError("本地解密失败", e.message || String(e));
    }
  }

  if (typeof window !== "undefined") {
    window.addEventListener("DOMContentLoaded", boot);
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
