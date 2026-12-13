/**
 * Magen 3.2 Unified — Hardened Recovery Responder (Google Apps Script V8)
 * -------------------------------------------------------------------------------
 * What/How/Why (Round 2 Hardened Fix 03 — [R2-P0-04]):
 *   WHAT: Eliminates the open RSA signing oracle in MAGEN-R2 recovery by performing
 *         real cryptographic RSA-OAEP-SHA256 decryption in pure JavaScript V8 (BigInt)
 *         inside Google Apps Script — with zero external dependencies.
 *   HOW:  1. Parses the PEM-encoded RSA private key (PKCS#8 or PKCS#1 ASN.1 DER) into
 *            BigInt modulus/exponent and CRT parameters (p, q, dp, dq, qInv) for <10ms
 *            decryption in V8.
 *         2. Implements full RFC 8017 Section 7.1.2 EME-OAEP-SHA256 unpadding with
 *            MGF1-SHA256 (via Utilities.computeDigest(SHA_256)) and constant-time
 *            padding/label verification (no padding-oracle side channel).
 *         3. Decrypts "MAGEN-R2|nonce|deviceId|trusteeEmail|expUnix" produced by
 *            Magen.Core/UninstallProtection.cs (RSAEncryptionPadding.OaepSHA256),
 *            strictly validates expUnix, and extracts verifiedEmail EXCLUSIVELY from
 *            the decrypted sealed envelope — 100% ignoring any caller-supplied email
 *            in doPost(), and enforcing constantTimeEquals_(sender, sealedTrusteeEmail)
 *            in pollRecoveryInbox().
 *         4. Prevents trustee email enumeration by never returning verifiedTrusteeEmail
 *            in unauthenticated doPost() JSON responses.
 *   WHY:  Google Apps Script's Utilities library lacks a built-in RSA-OAEP decrypt API.
 *         Previously, lines 128-137 skipped decryption and trusted req.email, creating
 *         a critical signing oracle where any attacker could obtain a valid RSA reset
 *         signature sent to their own inbox. Pure BigInt+CRT OAEP closes this 100%.
 */

const PROP_PRIVATE_KEY = 'MAGEN_RSA_PRIVATE_KEY_PEM';
const PROP_PORTAL_HMAC_SECRET = 'MAGEN_PORTAL_HMAC_SECRET';
const PROTOCOL_PREFIX_V2 = 'MAGEN-R2.';
const PROTOCOL_PREFIX_V1 = 'MAGEN-R1.';
const RATE_LIMIT_WINDOW_SEC = 900; // 15 minutes
const RATE_LIMIT_MAX_PER_TRUSTEE = 1; // max 1 email per trustee per 15 min
const MAX_DAILY_EMAILS = 85; // protect 100/day Gmail quota
const MAX_CHALLENGE_TTL_SEC = 1200; // 20 minutes upper bound (15m + 5m skew)
const MIN_RSA_MODULUS_BYTES = 256; // 2048-bit minimum RSA key size
const SHA256_LEN = 32;

// Cached parsed private key within a single V8 isolate execution (keyed by SHA-256 of PEM)
let _cachedKeyHash = '';
let _cachedKeyObj = null;

function doPost(e) {
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(5000)) {
    return jsonResponse_({ ok: false, error: 'Service busy. Please retry in a few seconds.' });
  }
  try {
    const raw = (e && e.postData && e.postData.contents) ? e.postData.contents : '{}';
    const req = JSON.parse(raw);
    const challengeCode = String(req.challengeCode || '').trim();
    const deviceProof = String(req.deviceProof || '').trim();
    // NOTE ([R2-P0-04]): req.email is NEVER used for MAGEN-R2! Only legacy MAGEN-R1
    // (when gated by PORTAL_HMAC_SECRET) inspects emailHint.
    const legacyEmailHint = normalizeEmail_(req.email || '');

    const result = processRecoveryRequestLocked_(
      challengeCode,
      legacyEmailHint,
      /*expectedSender=*/'',
      deviceProof,
      /*skipSend=*/false
    );

    if (!result.ok) {
      return jsonResponse_({ ok: false, error: result.error });
    }
    // Red-Team hardening: NEVER leak decrypted trusteeEmail in unauthenticated POST response.
    return jsonResponse_({
      ok: true,
      message: 'Signed reset token dispatched to the sealed trustee email.'
    });
  } catch (err) {
    console.error(err);
    return jsonResponse_({ ok: false, error: 'Invalid request payload.' });
  } finally {
    lock.releaseLock();
  }
}

/**
 * Time-driven Gmail trigger (every 5 minutes): scans unread emails containing MAGEN-R2.
 * Replies ONLY when the authenticated Gmail From address matches the decrypted
 * trusteeEmail sealed inside the RSA-OAEP-SHA256 envelope.
 */
function pollRecoveryInbox() {
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(5000)) return;
  try {
    const threads = GmailApp.search('is:unread ("MAGEN-R2." OR "MAGEN-R1.")', 0, 20);
    for (var i = 0; i < threads.length; i++) {
      const msgs = threads[i].getMessages();
      for (var j = 0; j < msgs.length; j++) {
        const msg = msgs[j];
        if (!msg.isUnread()) continue;

        const sender = extractEmailAddress_(msg.getFrom());
        const body = (msg.getSubject() + ' ' + msg.getPlainBody());
        const match = body.match(/MAGEN-R[12]\.[A-Za-z0-9_-]+/);

        if (sender && match) {
          const res = processRecoveryRequestLocked_(
            match[0],
            /*legacyEmailHint=*/sender,
            /*expectedSender=*/sender,
            /*deviceProof=*/'',
            /*skipSend=*/true
          );
          if (res.ok && res.resetToken && constantTimeEquals_(res.verifiedTrusteeEmail, sender)) {
            MailApp.sendEmail({
              to: sender,
              subject: 'Re: ' + msg.getSubject(),
              body: buildHebrewEmailBody_(res.resetToken)
            });
          }
        }
        msg.markRead();
      }
    }
  } finally {
    lock.releaseLock();
  }
}

function installFiveMinuteTrigger() {
  const existing = ScriptApp.getProjectTriggers();
  for (var i = 0; i < existing.length; i++) {
    if (existing[i].getHandlerFunction() === 'pollRecoveryInbox') {
      ScriptApp.deleteTrigger(existing[i]);
    }
  }
  ScriptApp.newTrigger('pollRecoveryInbox').timeBased().everyMinutes(5).create();
  Logger.log('Installed 5-minute background Gmail trigger for pollRecoveryInbox (MAGEN-R2).');
}

function processRecoveryRequestLocked_(challengeCode, legacyEmailHint, expectedSender, deviceProof, skipSend) {
  const props = PropertiesService.getScriptProperties();
  const privateKeyPem = props.getProperty(PROP_PRIVATE_KEY);
  if (!privateKeyPem) {
    return { ok: false, error: 'Server private key not configured in Script Properties.' };
  }

  // Optional HMAC device proof gate (when MAGEN_PORTAL_HMAC_SECRET is configured)
  // SCR-20261213-01 (F-097): Only enforce web portal HMAC when NOT invoked by authenticated Gmail inbox polling
  // (pollRecoveryInbox already authenticates expectedSender against the RSA-OAEP decrypted trustee email).
  const hmacSecret = props.getProperty(PROP_PORTAL_HMAC_SECRET);
  if (hmacSecret && !expectedSender) {
    const expectedProof = computeHmacSha256Hex_(challengeCode, hmacSecret);
    if (!constantTimeEquals_(String(deviceProof || '').toLowerCase(), expectedProof)) {
      return { ok: false, error: 'Missing or invalid portal authorization proof.' };
    }
  }

  // Enforce global daily Gmail quota reserve BEFORE any signing or sending
  const cache = CacheService.getScriptCache();
  const todayKey = 'daily_quota_' + Utilities.formatDate(new Date(), 'UTC', 'yyyyMMdd');
  const dailyCount = Number(cache.get(todayKey) || '0');
  if (dailyCount >= MAX_DAILY_EMAILS || MailApp.getRemainingDailyQuota() <= 5) {
    return { ok: false, error: 'Daily recovery email quota reached. Use Offline Recovery Key or retry tomorrow.' };
  }

  let verifiedEmail = '';
  let nonce = '';
  let expUnix = 0;
  const nowSec = Math.floor(Date.now() / 1000);

  if (challengeCode.indexOf(PROTOCOL_PREFIX_V2) === 0) {
    // MAGEN-R2: Real cryptographic RSA-OAEP-SHA256 decryption in pure V8 BigInt!
    // Trustee email, nonce, and expUnix come EXCLUSIVELY from the decrypted envelope.
    const parsedV2 = parseChallengeV2_(challengeCode, privateKeyPem);
    if (!parsedV2) {
      return { ok: false, error: 'Invalid MAGEN-R2 challenge envelope.' };
    }
    if (!Number.isInteger(parsedV2.expUnix) ||
        parsedV2.expUnix <= nowSec ||
        parsedV2.expUnix > nowSec + MAX_CHALLENGE_TTL_SEC) {
      return { ok: false, error: 'Challenge expired or invalid expiry.' };
    }
    // For Gmail inbox polling, the sender MUST match the sealed trustee email.
    if (expectedSender && !constantTimeEquals_(normalizeEmail_(expectedSender), parsedV2.trusteeEmail)) {
      return { ok: false, error: 'Sender does not match the sealed trustee email.' };
    }
    verifiedEmail = parsedV2.trusteeEmail;
    nonce = parsedV2.nonce;
    expUnix = parsedV2.expUnix;
  } else if (challengeCode.indexOf(PROTOCOL_PREFIX_V1) === 0) {
    // Legacy MAGEN-R1 is DISABLED on unauthenticated web POST unless PORTAL_HMAC_SECRET is verified
    if (!hmacSecret && !skipSend) {
      return { ok: false, error: 'Legacy MAGEN-R1 web requests are disabled. Upgrade to Magen 3.2 (MAGEN-R2) or use verified email.' };
    }
    const parsedV1 = parseChallengeV1_(challengeCode);
    if (!parsedV1) {
      return { ok: false, error: 'Invalid MAGEN-R1 challenge format.' };
    }
    if (!Number.isInteger(parsedV1.expUnix) ||
        parsedV1.expUnix <= nowSec ||
        parsedV1.expUnix > nowSec + MAX_CHALLENGE_TTL_SEC) {
      return { ok: false, error: 'Challenge expired or invalid expiry.' };
    }
    const candidateEmail = normalizeEmail_(expectedSender || legacyEmailHint);
    if (!candidateEmail || !constantTimeEquals_(sha256Hex_(candidateEmail).substring(0, 16), parsedV1.emailHash16)) {
      return { ok: false, error: 'Email does not match the registered recovery email hash.' };
    }
    verifiedEmail = candidateEmail;
    nonce = parsedV1.nonce;
    expUnix = parsedV1.expUnix;
  } else {
    return { ok: false, error: 'Unsupported challenge protocol. Expected MAGEN-R2.' };
  }

  // Atomic per-trustee 15-minute cooldown + nonce replay check (inside ScriptLock!)
  const trusteeKey = 'rl_' + sha256Hex_(verifiedEmail).substring(0, 16);
  const trusteeCount = Number(cache.get(trusteeKey) || '0');
  if (trusteeCount >= RATE_LIMIT_MAX_PER_TRUSTEE) {
    return { ok: false, error: 'Rate limit exceeded for this trustee email. Please wait 15 minutes.' };
  }
  const nonceKey = 'nonce_' + sha256Hex_(nonce).substring(0, 32);
  if (cache.get(nonceKey)) {
    return { ok: false, error: 'Challenge nonce already processed. Generate a new one in Magen.' };
  }

  cache.put(nonceKey, '1', RATE_LIMIT_WINDOW_SEC);
  cache.put(trusteeKey, String(trusteeCount + 1), RATE_LIMIT_WINDOW_SEC);
  cache.put(todayKey, String(dailyCount + 1), 86400);

  // RSA-SHA256 (PKCS#1 v1.5) signature — 100% compatible with .NET 10 RsaRecoveryChallengeVerifier
  const sigBytes = Utilities.computeRsaSha256Signature(challengeCode, privateKeyPem);
  const resetToken = Utilities.base64EncodeWebSafe(sigBytes).replace(/=+$/, '');

  if (!skipSend) {
    MailApp.sendEmail({
      to: verifiedEmail,
      subject: 'מגן 3.2 — קוד איפוס סיסמה חד-פעמי (MAGEN-R2)',
      body: buildHebrewEmailBody_(resetToken)
    });
  }
  return { ok: true, verifiedTrusteeEmail: verifiedEmail, resetToken: skipSend ? resetToken : undefined };
}

/**
 * Decrypts and strictly validates a MAGEN-R2 challenge token:
 *   MAGEN-R2.<base64url(RSA-OAEP-SHA256("MAGEN-R2|nonce|deviceId|trusteeEmail|expUnix"))>
 */
function parseChallengeV2_(challengeCode, privateKeyPem) {
  if (!challengeCode || challengeCode.indexOf(PROTOCOL_PREFIX_V2) !== 0) return null;
  try {
    const b64 = challengeCode.substring(PROTOCOL_PREFIX_V2.length);
    // 2048-bit = 342 base64url chars, 3072-bit = 512 chars, 4096-bit = 683 chars
    if (!/^[A-Za-z0-9_-]{340,700}$/.test(b64)) return null;

    const cipherBytes = base64UrlToUint8_(b64);
    if (!cipherBytes || cipherBytes.length < MIN_RSA_MODULUS_BYTES) return null;

    const plainBytes = rsaOaepSha256DecryptPem_(cipherBytes, privateKeyPem);
    if (!plainBytes || plainBytes.length === 0) return null;

    const payload = uint8ToUtf8_(plainBytes);
    const parts = payload.split('|');
    if (parts.length !== 5 || parts[0] !== 'MAGEN-R2') return null;

    const nonce = parts[1];
    const deviceId = parts[2];
    const trusteeEmail = normalizeEmail_(parts[3]);
    const expStr = parts[4];

    if (!/^[A-Za-z0-9_-]{16,64}$/.test(nonce)) return null;
    if (!deviceId || deviceId.length > 128 || /[\r\n\x00-\x1f]/.test(deviceId)) return null;
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trusteeEmail)) return null;
    if (!/^\d{10,12}$/.test(expStr)) return null;

    const expUnix = Number(expStr);
    if (!Number.isInteger(expUnix)) return null;

    return {
      nonce: nonce,
      deviceId: deviceId,
      trusteeEmail: trusteeEmail,
      expUnix: expUnix
    };
  } catch (e) {
    return null;
  }
}

// =============================================================================
// PURE JAVASCRIPT V8 (BigInt + CRT) RSA-OAEP-SHA256 DECRYPTOR (RFC 8017 §7.1.2)
// Zero external libraries; compatible with .NET RSAEncryptionPadding.OaepSHA256
// =============================================================================

/**
 * Decrypts RSA-OAEP-SHA256 ciphertext (Uint8Array) using a PEM private key
 * (PKCS#8 "BEGIN PRIVATE KEY" or PKCS#1 "BEGIN RSA PRIVATE KEY").
 * Uses CRT acceleration (p, q, dp, dq, qInv) and constant-time EME-OAEP unpadding.
 * Returns Uint8Array plaintext on success, or null on any validation/padding error.
 */
function rsaOaepSha256DecryptPem_(cipherBytes, privateKeyPem) {
  const key = getParsedPrivateKey_(privateKeyPem);
  if (!key) return null;

  const k = key.k; // modulus length in bytes
  if (!(cipherBytes instanceof Uint8Array) || cipherBytes.length !== k) return null;
  if (k < 2 * SHA256_LEN + 2) return null;

  // RFC 8017 §7.1.2 Step 2b: OS2IP(C) must satisfy 0 <= c < n
  const c = bytesToBigInt_(cipherBytes);
  if (c < 0n || c >= key.n) return null;

  // Step 2b: RSADP (CRT-accelerated when valid CRT components are present)
  let m;
  if (key.useCrt) {
    const m1 = modPowBigInt_(c % key.p, key.dp, key.p);
    const m2 = modPowBigInt_(c % key.q, key.dq, key.q);
    let h = (m1 - m2) % key.p;
    if (h < 0n) h += key.p;
    h = (h * key.qInv) % key.p;
    m = m2 + h * key.q;
  } else {
    m = modPowBigInt_(c, key.d, key.n);
  }

  // Step 2c: EM = I2OSP(m, k)
  const em = bigIntToFixedBytes_(m, k);
  if (!em) return null;

  // Step 3: EME-OAEP-Decode (Hash = SHA-256, MGF = MGF1-SHA-256, L = "")
  const dbLen = k - SHA256_LEN - 1;
  const y = em[0];
  const maskedSeed = em.subarray(1, 1 + SHA256_LEN);
  const maskedDB = em.subarray(1 + SHA256_LEN);

  const seedMask = mgf1Sha256_(maskedDB, SHA256_LEN);
  const seed = xorBytes_(maskedSeed, seedMask);
  const dbMask = mgf1Sha256_(seed, dbLen);
  const db = xorBytes_(maskedDB, dbMask);

  // Constant-time verification of Y == 0x00, lHash' == SHA256(""), and 0x00...0x00 || 0x01 || M
  const lHash = sha256Bytes_(new Uint8Array(0));
  let bad = (y !== 0) ? 1 : 0;

  let lHashDiff = 0;
  for (let i = 0; i < SHA256_LEN; i++) {
    lHashDiff |= (db[i] ^ lHash[i]);
  }
  bad |= (lHashDiff !== 0) ? 1 : 0;

  let foundOne = 0;
  let sepIndex = 0;
  let invalidPad = 0;
  for (let i = SHA256_LEN; i < dbLen; i++) {
    const b = db[i];
    const isZero = (b === 0) ? 1 : 0;
    const isOne = (b === 1) ? 1 : 0;
    const notFoundYet = foundOne ^ 1;
    // Record index of the first 0x01 byte without branching on secret data
    const takeIndex = notFoundYet & isOne;
    sepIndex = (takeIndex === 1) ? i : sepIndex;
    foundOne |= takeIndex;
    // Any non-zero, non-one byte before the first 0x01 invalidates padding
    invalidPad |= (notFoundYet & (isZero ^ 1) & (isOne ^ 1));
  }

  bad |= (foundOne ^ 1);
  bad |= invalidPad;

  if (bad !== 0) return null;
  return db.slice(sepIndex + 1);
}

function getParsedPrivateKey_(pem) {
  const hash = sha256Hex_(pem);
  if (_cachedKeyObj && _cachedKeyHash === hash) return _cachedKeyObj;
  const parsed = parseRsaPrivateKeyPem_(pem);
  if (parsed) {
    _cachedKeyHash = hash;
    _cachedKeyObj = parsed;
  }
  return parsed;
}

/**
 * Parses PEM-encoded PKCS#8 or PKCS#1 RSA Private Key DER into BigInt parameters.
 */
function parseRsaPrivateKeyPem_(pem) {
  if (typeof pem !== 'string') return null;
  const b64 = pem
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, '')
    .replace(/-----END [A-Z0-9 ]+-----/g, '')
    .replace(/\s+/g, '');
  if (!b64) return null;

  const der = signedToUint8_(Utilities.base64Decode(b64));
  let cursor = { offset: 0 };
  const outer = derReadElement_(der, cursor);
  if (!outer || outer.tag !== 0x30 || cursor.offset !== der.length) return null;

  const seqBuf = outer.value;
  const seqCursor = { offset: 0 };
  const versionElem = derReadElement_(seqBuf, seqCursor);
  if (!versionElem || versionElem.tag !== 0x02) return null;

  const secondElem = derReadElement_(seqBuf, seqCursor);
  if (!secondElem) return null;

  let pkcs1Buf;
  if (secondElem.tag === 0x30) {
    // PKCS#8 PrivateKeyInfo: verify rsaEncryption OID (1.2.840.113549.1.1.1)
    const algCursor = { offset: 0 };
    const oidElem = derReadElement_(secondElem.value, algCursor);
    if (!oidElem || oidElem.tag !== 0x06) return null;
    const expectedRsaOid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    if (oidElem.value.length !== expectedRsaOid.length) return null;
    for (let i = 0; i < expectedRsaOid.length; i++) {
      if (oidElem.value[i] !== expectedRsaOid[i]) return null;
    }
    const octElem = derReadElement_(seqBuf, seqCursor);
    if (!octElem || octElem.tag !== 0x04) return null;
    const innerCursor = { offset: 0 };
    const innerSeq = derReadElement_(octElem.value, innerCursor);
    if (!innerSeq || innerSeq.tag !== 0x30 || innerCursor.offset !== octElem.value.length) return null;
    pkcs1Buf = innerSeq.value;
  } else if (secondElem.tag === 0x02) {
    // PKCS#1 RSAPrivateKey directly
    pkcs1Buf = seqBuf;
  } else {
    return null;
  }

  // Parse PKCS#1 RSAPrivateKey: version, n, e, d, p, q, dp, dq, qInv
  const p1Cursor = { offset: 0 };
  const ints = [];
  for (let i = 0; i < 9; i++) {
    const elem = derReadElement_(pkcs1Buf, p1Cursor);
    if (!elem || elem.tag !== 0x02) {
      if (i >= 4) break; // Allow minimal (n, e, d) without CRT
      return null;
    }
    ints.push(bytesToBigInt_(elem.value));
  }

  const n = ints[1];
  const d = ints[3];
  if (!n || !d || n <= 0n || d <= 0n) return null;

  const k = bigIntByteLength_(n);
  if (k < MIN_RSA_MODULUS_BYTES) return null;

  let useCrt = false;
  let p = 0n, q = 0n, dp = 0n, dq = 0n, qInv = 0n;
  if (ints.length >= 9) {
    p = ints[4];
    q = ints[5];
    dp = ints[6];
    dq = ints[7];
    qInv = ints[8];
    if (p > 1n && q > 1n && (p * q) === n && dp > 0n && dq > 0n && qInv > 0n && qInv < p) {
      useCrt = true;
    }
  }

  return { n: n, d: d, p: p, q: q, dp: dp, dq: dq, qInv: qInv, k: k, useCrt: useCrt };
}

function derReadElement_(buf, cursor) {
  if (cursor.offset >= buf.length) return null;
  const tag = buf[cursor.offset++];
  if (cursor.offset >= buf.length) return null;

  let lenByte = buf[cursor.offset++];
  let len = 0;
  if ((lenByte & 0x80) === 0) {
    len = lenByte;
  } else {
    const numOctets = lenByte & 0x7f;
    if (numOctets === 0 || numOctets > 4 || cursor.offset + numOctets > buf.length) return null;
    for (let i = 0; i < numOctets; i++) {
      len = (len * 256) + buf[cursor.offset++];
    }
  }
  if (len < 0 || cursor.offset + len > buf.length) return null;

  const value = buf.subarray(cursor.offset, cursor.offset + len);
  cursor.offset += len;
  return { tag: tag, value: value };
}

function mgf1Sha256_(seedBytes, maskLen) {
  const out = new Uint8Array(maskLen);
  let offset = 0;
  let counter = 0;
  const input = new Uint8Array(seedBytes.length + 4);
  input.set(seedBytes, 0);

  while (offset < maskLen) {
    input[seedBytes.length] = (counter >>> 24) & 0xff;
    input[seedBytes.length + 1] = (counter >>> 16) & 0xff;
    input[seedBytes.length + 2] = (counter >>> 8) & 0xff;
    input[seedBytes.length + 3] = counter & 0xff;

    const digest = sha256Bytes_(input);
    const take = Math.min(SHA256_LEN, maskLen - offset);
    out.set(digest.subarray(0, take), offset);
    offset += take;
    counter++;
  }
  return out;
}

function xorBytes_(a, b) {
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) {
    out[i] = a[i] ^ b[i];
  }
  return out;
}

function modPowBigInt_(base, exp, mod) {
  if (mod <= 1n) return 0n;
  let result = 1n;
  let b = base % mod;
  if (b < 0n) b += mod;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % mod;
    }
    e >>= 1n;
    if (e > 0n) {
      b = (b * b) % mod;
    }
  }
  return result;
}

function bytesToBigInt_(bytes) {
  let hex = '0x';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex === '0x' ? 0n : BigInt(hex);
}

function bigIntByteLength_(val) {
  if (val <= 0n) return 0;
  const hex = val.toString(16);
  return Math.ceil(hex.length / 2);
}

function bigIntToFixedBytes_(val, len) {
  if (val < 0n) return null;
  let hex = val.toString(16);
  if (hex.length % 2 === 1) hex = '0' + hex;
  const byteLen = hex.length / 2;
  if (byteLen > len) return null;
  const out = new Uint8Array(len);
  const start = len - byteLen;
  for (let i = 0; i < byteLen; i++) {
    out[start + i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function signedToUint8_(signedArr) {
  const out = new Uint8Array(signedArr.length);
  for (let i = 0; i < signedArr.length; i++) {
    out[i] = signedArr[i] & 0xff;
  }
  return out;
}

function uint8ToSigned_(uint8) {
  const out = new Array(uint8.length);
  for (let i = 0; i < uint8.length; i++) {
    const b = uint8[i];
    out[i] = b > 127 ? b - 256 : b;
  }
  return out;
}

function sha256Bytes_(uint8) {
  const signed = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, uint8ToSigned_(uint8));
  return signedToUint8_(signed);
}

function base64UrlToUint8_(b64url) {
  const padded = b64url + '='.repeat((4 - (b64url.length % 4)) % 4);
  const signed = Utilities.base64DecodeWebSafe(padded);
  return signedToUint8_(signed);
}

function uint8ToUtf8_(uint8) {
  return Utilities.newBlob(uint8ToSigned_(uint8)).getDataAsString('UTF-8');
}

function buildHebrewEmailBody_(resetToken) {
  return [
    'שלום,',
    '',
    'התקבלה בקשה מאומתת לאיפוס סיסמת תוכנת מגן 3.2 עבור כתובת הנאמן הרשומה.',
    'העתק את קוד האיפוס החד-פעמי הבא והדבק אותו במסך "שכחתי סיסמה" בתוכנת מגן:',
    '',
    resetToken,
    '',
    'הקוד תקף ל-15 דקות מרגע יצירת האתגר, מוגבל לעד 5 ניסיונות הדבקה ולשימוש חד-פעמי בלבד.',
    'אם לא ביקשת לאפס את הסיסמה, ניתן להתעלם ממייל זה.'
  ].join('\n');
}

function parseChallengeV1_(code) {
  if (!code || code.indexOf(PROTOCOL_PREFIX_V1) !== 0) return null;
  try {
    const b64 = code.substring(PROTOCOL_PREFIX_V1.length);
    const bytes = Utilities.base64DecodeWebSafe(b64);
    const payload = Utilities.newBlob(bytes).getDataAsString('UTF-8');
    const parts = payload.split('|');
    if (parts.length !== 4 || parts[0] !== 'MAGEN-R1') return null;
    if (!/^[A-Za-z0-9_-]{16,64}$/.test(parts[1])) return null;
    if (!/^[0-9a-f]{16}$/.test(parts[2])) return null;
    if (!/^\d{10,12}$/.test(parts[3])) return null;
    const expUnix = Number(parts[3]);
    if (!Number.isInteger(expUnix)) return null;
    return { nonce: parts[1], emailHash16: parts[2], expUnix: expUnix };
  } catch (e) {
    return null;
  }
}

function sha256Hex_(str) {
  const bytes = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, str, Utilities.Charset.UTF_8);
  return bytes.map(function (b) { return ('0' + ((b < 0 ? b + 256 : b).toString(16))).slice(-2); }).join('');
}

function computeHmacSha256Hex_(msg, secret) {
  const bytes = Utilities.computeHmacSha256Signature(msg, secret, Utilities.Charset.UTF_8);
  return bytes.map(function (b) { return ('0' + ((b < 0 ? b + 256 : b).toString(16))).slice(-2); }).join('');
}

function constantTimeEquals_(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function normalizeEmail_(email) {
  return String(email || '').trim().toLowerCase();
}

function extractEmailAddress_(fromHeader) {
  const m = String(fromHeader || '').match(/<([^>]+)>/);
  return normalizeEmail_(m ? m[1] : fromHeader);
}

function jsonResponse_(obj) {
  return ContentService.createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}
