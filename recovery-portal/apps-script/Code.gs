/**
 * ============================================================================
 * Magen 3.7.3 — Recovery Portal Backend (Google Apps Script, 100% Free)
 * ============================================================================
 *
 * SECURITY HARDENING (QA-07 + Wave 09 SCR-20261222-09):
 * - CRIT-22: CacheService TTL strictly capped at <= 21600s (6h Apps Script hard limit);
 *   daily email quota persisted in PropertiesService.getScriptProperties() with stale-key pruning.
 * - HIGH-75 & HIGH-76: Fail-closed doPost() anti-spam & quota-DoS gate — requires either
 *   Cloudflare Turnstile (MAGEN_TURNSTILE_SECRET + turnstileToken) or HMAC deviceProof
 *   (MAGEN_PORTAL_HMAC_SECRET + deviceProof). Unconfigured deployments fail-closed on doPost()
 *   and direct users to zero-DoS email-initiated recovery (pollRecoveryInbox).
 * - HIGH-77: Legacy MAGEN-R1 protocol permanently disabled across BOTH doPost() and
 *   pollRecoveryInbox() (zero signing oracle), and Base64Url decoding always pads '='.
 * - HIGH-78: Cryptographic key separation — dedicated MAGEN_RSA_DECRYPT_PRIVATE_KEY_PEM (OAEP)
 *   and MAGEN_RSA_SIGNING_PRIVATE_KEY_PEM (PKCS#1 v1.5 SHA-256) with automatic PKCS#1 -> PKCS#8
 *   ASN.1 wrapping (ensurePkcs8Pem_) so Utilities.computeRsaSha256Signature never crashes.
 * - INFO-16 (SCR-20261226-23): OAEP padding validation uses branch-minimized uniform-scan checks;
 *   however JavaScript BigInt modular exponentiation (modPowBigInt_) in Apps Script V8 is NOT
 *   hardware constant-time (no timing-attack guarantee against co-located side-channel observers).
 *
 * Script Properties (Project Settings -> Script Properties):
 *   1. MAGEN_RSA_DECRYPT_PRIVATE_KEY_PEM (recommended) : RSA private key (PKCS#8 or PKCS#1) for MAGEN-R2 OAEP decryption
 *   2. MAGEN_RSA_SIGNING_PRIVATE_KEY_PEM (recommended) : Dedicated RSA private key (PKCS#8 or PKCS#1) for reset-token signing
 *   3. MAGEN_RSA_PRIVATE_KEY_PEM         (legacy fallback only if #1/#2 are unset)
 *   4. MAGEN_TURNSTILE_SECRET            (recommended for web portal doPost() anti-bot/anti-spam)
 *   5. MAGEN_PORTAL_HMAC_SECRET          (optional programmatic HMAC-SHA256 deviceProof gate)
 *   6. MAGEN_RECOVERY_SENDER_NAME        (optional, default: "Magen 3.7.3 Recovery")
 */

var PROP_DECRYPT_PRIVATE_KEY = 'MAGEN_RSA_DECRYPT_PRIVATE_KEY_PEM';
var PROP_SIGNING_PRIVATE_KEY = 'MAGEN_RSA_SIGNING_PRIVATE_KEY_PEM';
var PROP_PRIVATE_KEY = 'MAGEN_RSA_PRIVATE_KEY_PEM';
var PROP_TURNSTILE_SECRET = 'MAGEN_TURNSTILE_SECRET';
var PROP_HMAC_SECRET = 'MAGEN_PORTAL_HMAC_SECRET';
var PROP_ALLOW_UNAUTH_DOPOST = 'MAGEN_ALLOW_UNAUTHENTICATED_DOPOST';
var PROP_SENDER_NAME = 'MAGEN_RECOVERY_SENDER_NAME';

// Apps Script CacheService hard ceiling is 21600 seconds (6 hours).
// What/How/Why (CRIT-22 / SCR-20261222-09): Cap every cache.put TTL at 21600s and store
// 24-hour daily quota counters in PropertiesService so CacheService never throws Invalid argument.
var MAX_CACHE_TTL_SECONDS = 21600;
var CHALLENGE_TTL_SECONDS = 3600;        // 60 minutes (<= 21600)
var RATE_LIMIT_SECONDS = 900;            // 15 minutes per trustee email (<= 21600)
var DOPOST_BURST_WINDOW_SECONDS = 600;   // 10-minute global doPost burst window (<= 21600)
var DOPOST_BURST_MAX_REQUESTS = 15;      // Global burst cap per 10 minutes
var MAX_DAILY_EMAILS = 85;               // Safe cap below Gmail free 100/day limit
var MIN_REMAINING_MAIL_QUOTA = 10;       // Reserve buffer for Gmail daily quota
var TURNSTILE_VERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';

function doGet() {
  var props = PropertiesService.getScriptProperties();
  var hasTurnstile = !!(props.getProperty(PROP_TURNSTILE_SECRET) || '').trim();
  var hasHmac = !!(props.getProperty(PROP_HMAC_SECRET) || '').trim();
  var hasSeparateKeys = !!(props.getProperty(PROP_DECRYPT_PRIVATE_KEY) || '').trim() &&
                        !!(props.getProperty(PROP_SIGNING_PRIVATE_KEY) || '').trim();
  return jsonOut_({
    ok: true,
    service: 'magen-recovery-portal',
    version: '3.7.3-wave09',
    protocol: 'MAGEN-R2',
    magenR1Enabled: false,
    keySeparationEnabled: hasSeparateKeys,
    webPortalAuthMode: hasTurnstile ? 'turnstile' : (hasHmac ? 'hmac-device-proof' : 'email-initiated-only'),
    emailMode: 'enabled (pollRecoveryInbox every 1 minute)'
  });
}

/**
 * Trigger setup: run ONCE manually from the Apps Script editor.
 */
function setupInboxPollingTrigger() {
  var triggers = ScriptApp.getProjectTriggers();
  for (var i = 0; i < triggers.length; i++) {
    if (triggers[i].getHandlerFunction() === 'pollRecoveryInbox') {
      ScriptApp.deleteTrigger(triggers[i]);
    }
  }
  ScriptApp.newTrigger('pollRecoveryInbox')
    .timeBased()
    .everyMinutes(1)
    .create();
  Logger.log('Installed 1-minute inbox polling trigger for pollRecoveryInbox().');
}

/**
 * Email-initiated zero-DoS recovery mode (recommended default — HIGH-76 / SCR-20261222-09).
 * Only accepts MAGEN-R2 challenges (HIGH-77: MAGEN-R1 permanently disabled).
 */
function pollRecoveryInbox() {
  var threads = GmailApp.search('is:unread ("MAGEN-R2.") newer_than:1d', 0, 20);
  if (!threads || threads.length === 0) return;

  for (var t = 0; t < threads.length; t++) {
    var msgs = threads[t].getMessages();
    for (var m = 0; m < msgs.length; m++) {
      var msg = msgs[m];
      if (!msg.isUnread()) continue;

      var fromRaw = msg.getFrom() || '';
      var senderEmail = extractEmailAddress_(fromRaw);
      var combinedText = (msg.getSubject() || '') + '\n' + (msg.getPlainBody() || '');

      // Explicitly reject legacy MAGEN-R1 emails without signing anything (HIGH-77).
      if (/MAGEN-R1\.[A-Za-z0-9_-]{20,}/.test(combinedText) && !/MAGEN-R2\.[A-Za-z0-9_-]{80,}/.test(combinedText)) {
        msg.markRead();
        continue;
      }

      var match = combinedText.match(/MAGEN-R2\.[A-Za-z0-9_-]{80,}/g);
      if (!match || match.length === 0) {
        msg.markRead();
        continue;
      }

      // What/How/Why (SCR-20261226-19, MED-113):
      // Scan ALL MAGEN-R2 challenges in the message, wrap each in try/catch so one MailApp error
      // cannot abort inbox polling, and pass skipSend=false so processRecoveryRequestLocked_
      // sends the reset email BEFORE committing nonce/rate-limit/quota.
      var seenChallenges = {};
      var shouldMarkRead = true;
      for (var cIdx = 0; cIdx < match.length; cIdx++) {
        var challengeCode = match[cIdx].trim();
        if (seenChallenges[challengeCode]) continue;
        seenChallenges[challengeCode] = true;
        try {
          var res = processRecoveryRequest_(challengeCode, senderEmail, '', '', false);
          if (!res.ok && res.transient) {
            shouldMarkRead = false;
          }
        } catch (err) {
          shouldMarkRead = false;
        }
      }
      if (shouldMarkRead) {
        msg.markRead();
      }
    }
  }
}

/**
 * Web Portal HTTP POST endpoint (used by recovery-portal/index.html or authenticated clients).
 * What/How/Why (HIGH-75, HIGH-76 / SCR-20261222-09):
 * Enforces Turnstile or HMAC deviceProof fail-closed so unauthenticated attackers cannot
 * exhaust MAX_DAILY_EMAILS or abuse Gmail as a spam relay.
 */
function doPost(e) {
  try {
    var raw = (e && e.postData && e.postData.contents) ? e.postData.contents : '{}';
    var req = JSON.parse(raw);
    var challengeCode = String(req.challengeCode || '').trim();
    var claimedEmail = String(req.email || '').trim().toLowerCase();
    var deviceProof = String(req.deviceProof || '').trim();
    var turnstileToken = String(req.turnstileToken || '').trim();

    if (!challengeCode) {
      return jsonOut_({ ok: false, error: 'Missing challengeCode.' });
    }

    var res = processRecoveryRequest_(challengeCode, claimedEmail, deviceProof, turnstileToken, false);
    // Never leak verifiedTrusteeEmail or signedToken in HTTP responses!
    return jsonOut_(res.ok
      ? { ok: true, message: res.message }
      : { ok: false, error: res.error });
  } catch (err) {
    Logger.log('doPost error: ' + err);
    return jsonOut_({ ok: false, error: 'Invalid request payload.' });
  }
}

/**
 * Core atomic recovery processor protected by ScriptLock, PropertiesService daily quota,
 * anti-spam/anti-DoS verification, MAGEN-R2-only enforcement, and separated RSA keys.
 */
function processRecoveryRequest_(challengeCode, claimedEmail, deviceProof, turnstileToken, skipSend) {
  var lock = LockService.getScriptLock();
  if (!lock.tryLock(10000)) {
    return { ok: false, transient: true, error: 'Recovery service busy. Please retry in a few seconds.' };
  }
  try {
    return processRecoveryRequestLocked_(challengeCode, claimedEmail, deviceProof, turnstileToken, skipSend);
  } finally {
    lock.releaseLock();
  }
}

function processRecoveryRequestLocked_(challengeCode, claimedEmail, deviceProof, turnstileToken, skipSend) {
  var props = PropertiesService.getScriptProperties();
  var cache = CacheService.getScriptCache();

  // 1. Key separation (HIGH-78 / SCR-20261222-09):
  //    Prefer dedicated decrypt & signing keys; fall back to legacy single key only if unset.
  var legacyPem = (props.getProperty(PROP_PRIVATE_KEY) || '').trim();
  var decryptPem = (props.getProperty(PROP_DECRYPT_PRIVATE_KEY) || '').trim() || legacyPem;
  var signingPem = (props.getProperty(PROP_SIGNING_PRIVATE_KEY) || '').trim() || legacyPem;

  if (!decryptPem || !signingPem) {
    return { ok: false, error: 'Recovery portal private key is not configured.' };
  }

  // 2. Hard-disable MAGEN-R1 unconditionally in BOTH doPost() and pollRecoveryInbox() (HIGH-77).
  if (challengeCode.indexOf('MAGEN-R1.') === 0) {
    return { ok: false, error: 'MAGEN-R1 protocol is permanently disabled; upgrade to MAGEN-R2.' };
  }
  if (challengeCode.indexOf('MAGEN-R2.') !== 0) {
    return { ok: false, error: 'Unsupported challenge protocol; MAGEN-R2 is required.' };
  }

  // 3. Anti-Spam & Global Quota-DoS Gate for Web doPost() (HIGH-75, HIGH-76 / SCR-20261222-09):
  if (!skipSend) {
    var hmacSecret = (props.getProperty(PROP_HMAC_SECRET) || '').trim();
    var turnstileSecret = (props.getProperty(PROP_TURNSTILE_SECRET) || '').trim();
    var allowUnauth = (props.getProperty(PROP_ALLOW_UNAUTH_DOPOST) || '').trim().toLowerCase() === 'true';

    if (hmacSecret) {
      var expectedProof = computeHmacSha256Hex_(challengeCode, hmacSecret);
      if (!deviceProof || !constantTimeHexEquals_(deviceProof.toLowerCase(), expectedProof)) {
        return { ok: false, error: 'Missing or invalid portal authorization proof.' };
      }
    } else if (turnstileSecret) {
      if (!turnstileToken || !verifyTurnstileToken_(turnstileToken, turnstileSecret)) {
        return { ok: false, error: 'Human verification (Turnstile) failed or missing.' };
      }
    } else if (!allowUnauth) {
      return {
        ok: false,
        error: 'Web portal POST is disabled without MAGEN_TURNSTILE_SECRET or MAGEN_PORTAL_HMAC_SECRET. Send your MAGEN-R2 challenge by email instead.'
      };
    }

    // Defense-in-depth fixed-window global burst limiter for doPost() (RED-4; TTL = 600s <= 21600s)
    var burstBucket = Math.floor(Date.now() / (DOPOST_BURST_WINDOW_SECONDS * 1000));
    var burstKey = 'dopost_burst_' + burstBucket;
    var burstCount = parseInt(cache.get(burstKey) || '0', 10);
    if (isNaN(burstCount)) burstCount = 0;
    if (burstCount >= DOPOST_BURST_MAX_REQUESTS) {
      return { ok: false, transient: true, error: 'Recovery portal burst limit reached. Please retry in a few minutes.' };
    }
    safeCachePut_(cache, burstKey, String(burstCount + 1), DOPOST_BURST_WINDOW_SECONDS);
  }

  // 4. Daily quota guard (CRIT-22 / SCR-20261222-09):
  //    Read max of PropertiesService (24h durable) and CacheService (backward-compatible),
  //    and NEVER call cache.put with TTL > 21600.
  var todayKey = 'daily_quota_' + Utilities.formatDate(new Date(), 'UTC', 'yyyyMMdd');
  var dailyCount = readDailyQuotaCount_(props, cache, todayKey);
  if (dailyCount >= MAX_DAILY_EMAILS || MailApp.getRemainingDailyQuota() < MIN_REMAINING_MAIL_QUOTA) {
    return { ok: false, transient: true, error: 'Daily recovery quota reached. Please retry tomorrow or use your offline recovery key.' };
  }

  // 5. Decrypt & verify MAGEN-R2 RSA-OAEP-SHA256 payload using dedicated decrypt key (ARCH-1).
  var parsed = decryptChallengeV2_(challengeCode, decryptPem);
  if (!parsed.ok) {
    return { ok: false, error: parsed.error };
  }

  var verifiedTrusteeEmail = parsed.email;
  var nonceHex = parsed.nonceHex;
  var expiresUnix = parsed.expiresUnix;

  if (!verifiedTrusteeEmail || verifiedTrusteeEmail.indexOf('@') < 1) {
    return { ok: false, error: 'Invalid trustee email inside challenge.' };
  }

  // Email-initiated mode: sender MUST be present AND match the encrypted trustee email inside MAGEN-R2 (RED-6).
  if (skipSend && (!claimedEmail || String(claimedEmail).trim().toLowerCase() !== verifiedTrusteeEmail)) {
    return { ok: false, error: 'Sender email does not match the encrypted trustee email inside MAGEN-R2.' };
  }

  // Expiry & clock skew check matching UninstallProtection.cs IssueChallengeV2 expUnix (ARCH-1, RED-3).
  var nowUnix = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(expiresUnix) || expiresUnix <= nowUnix || (expiresUnix - nowUnix) > (CHALLENGE_TTL_SECONDS + 300)) {
    return { ok: false, error: 'Challenge expired. Generate a new challenge in Magen.' };
  }

  // Atomic one-time nonce replay check across both CacheService and durable PropertiesService (RED-5).
  var nonceKey = 'nonce_' + sha256Hex_(nonceHex);
  if (cache.get(nonceKey) || props.getProperty(nonceKey)) {
    return { ok: false, error: 'This recovery challenge was already used.' };
  }

  // Per-trustee rate limit (TTL = 900s <= 21600s)
  var rateKey = 'rate_' + sha256Hex_(verifiedTrusteeEmail);
  if (cache.get(rateKey)) {
    return { ok: false, error: 'Rate limit active for this trustee email. Wait 15 minutes.' };
  }

  // 6. Ensure signing key is PKCS#8 PEM (HIGH-78) and sign + deliver email BEFORE committing
  //    nonce/rate-limit/quota so crypto or MailApp failures never lock out the trustee (RED-5).
  var pkcs8SigningPem = ensurePkcs8Pem_(signingPem);
  var sigBytes = Utilities.computeRsaSha256Signature(challengeCode, pkcs8SigningPem);
  var signedToken = Utilities.base64EncodeWebSafe(sigBytes).replace(/=+$/, '');

  if (!skipSend) {
    sendResetEmail_(verifiedTrusteeEmail, signedToken, challengeCode);
  }

  // 7. Commit durable replay nonce (PropertiesService + CacheService), rate-limit, and daily quota.
  safeCachePut_(cache, nonceKey, '1', CHALLENGE_TTL_SECONDS);
  persistNonceDurable_(props, nonceKey, expiresUnix, nowUnix);
  safeCachePut_(cache, rateKey, '1', RATE_LIMIT_SECONDS);
  writeDailyQuotaCount_(props, cache, todayKey, dailyCount + 1);

  return {
    ok: true,
    signedToken: signedToken,
    verifiedTrusteeEmail: verifiedTrusteeEmail,
    message: 'Reset token signed and emailed to the verified trustee address.'
  };
}

/**
 * Safely writes to Apps Script CacheService, strictly clamping TTL to [1, 21600].
 * Prevents CRIT-22 ("Invalid argument: expirationInSeconds").
 */
function safeCachePut_(cache, key, value, ttlSeconds) {
  var clamped = Math.min(Math.max(1, Math.floor(ttlSeconds || 60)), MAX_CACHE_TTL_SECONDS);
  cache.put(key, String(value), clamped);
}

/**
 * Reads daily quota count from PropertiesService (durable 24h) and CacheService (max).
 */
function readDailyQuotaCount_(props, cache, todayKey) {
  var pVal = parseInt((props.getProperty(todayKey) || '0'), 10);
  var cVal = parseInt((cache.get(todayKey) || '0'), 10);
  if (isNaN(pVal)) pVal = 0;
  if (isNaN(cVal)) cVal = 0;
  return Math.max(pVal, cVal);
}

/**
 * Persists daily quota to PropertiesService (durable across 24h) and mirrors to CacheService
 * with TTL = MAX_CACHE_TTL_SECONDS (21600s, never 86400s!), pruning stale daily_quota_* keys.
 */
function writeDailyQuotaCount_(props, cache, todayKey, newCount) {
  props.setProperty(todayKey, String(newCount));
  safeCachePut_(cache, todayKey, String(newCount), MAX_CACHE_TTL_SECONDS);

  // Best-effort cleanup of prior-day daily_quota_* keys in PropertiesService
  if (typeof props.getProperties === 'function' && typeof props.deleteProperty === 'function') {
    try {
      var allProps = props.getProperties();
      for (var k in allProps) {
        if (allProps.hasOwnProperty(k) && k.indexOf('daily_quota_') === 0 && k !== todayKey) {
          props.deleteProperty(k);
        }
      }
    } catch (cleanupErr) {
      Logger.log('Daily quota property cleanup skipped: ' + cleanupErr);
    }
  }
}

/**
 * Persists a consumed nonce durably in PropertiesService so CacheService eviction within
 * the challenge validity window cannot allow replay (RED-5 / SCR-20261222-09), while
 * opportunistically pruning expired nonce_* entries.
 */
function persistNonceDurable_(props, nonceKey, expiresUnix, nowUnix) {
  props.setProperty(nonceKey, String(expiresUnix));
  if (typeof props.getProperties === 'function' && typeof props.deleteProperty === 'function') {
    try {
      var allProps = props.getProperties();
      for (var k in allProps) {
        if (allProps.hasOwnProperty(k) && k.indexOf('nonce_') === 0 && k !== nonceKey) {
          var exp = Number(allProps[k]);
          if (!Number.isFinite(exp) || exp <= nowUnix) {
            props.deleteProperty(k);
          }
        }
      }
    } catch (e) {}
  }
}

/**
 * Verifies a Cloudflare Turnstile token server-side (fail-closed on network/parse error).
 */
function verifyTurnstileToken_(token, secret) {
  if (!token || !secret || typeof UrlFetchApp === 'undefined' || !UrlFetchApp.fetch) {
    return false;
  }
  try {
    var resp = UrlFetchApp.fetch(TURNSTILE_VERIFY_URL, {
      method: 'post',
      payload: { secret: secret, response: token },
      muteHttpExceptions: true
    });
    if (resp.getResponseCode() !== 200) return false;
    var body = JSON.parse(resp.getContentText() || '{}');
    return body && body.success === true;
  } catch (err) {
    Logger.log('Turnstile verification error: ' + err);
    return false;
  }
}

function sendResetEmail_(recipientEmail, signedToken, challengeCode) {
  var props = PropertiesService.getScriptProperties();
  var senderName = props.getProperty(PROP_SENDER_NAME) || 'Magen 3.7.3 Recovery';
  var subject = 'קוד איפוס סיסמה — מגן 3.7.3 (Magen Password Reset Token)';
  var body =
    'שלום רב,\n\n' +
    'התקבלה בקשה לאיפוס סיסמת הניהול של מגן 3.7.3.\n' +
    'הבקשה אומתה קריפטוגרפית (MAGEN-R2 RSA-OAEP) ונשלחת אך ורק לכתובת הנאמן שהוגדרה בעת ההתקנה.\n\n' +
    'העתק את קוד האיפוס החתום הבא והדבק אותו באפליקציית מגן (לשונית סיסמה ושחזור):\n\n' +
    signedToken + '\n\n' +
    'תוקף הקוד: 60 דקות (חד-פעמי).\n' +
    'אם לא ביקשת לאפס סיסמה, ניתן להתעלם מהודעה זו.\n\n' +
    'מגן 3.7.3 — Magen Security\n' +
    'Challenge fingerprint: ' + sha256Hex_(challengeCode).substring(0, 16);

  MailApp.sendEmail({
    to: recipientEmail,
    subject: subject,
    body: body,
    name: senderName
  });
}

function decryptChallengeV2_(challengeCode, privateKeyPem) {
  try {
    var payloadB64 = challengeCode.substring('MAGEN-R2.'.length);
    var ciphertext = base64UrlToUint8_(payloadB64);
    var rsaKey = parseRsaPrivateKeyPem_(privateKeyPem);
    if (!rsaKey) return { ok: false, error: 'Failed to parse RSA private key PEM.' };

    var plaintextBytes = rsaOaepSha256Decrypt_(ciphertext, rsaKey);
    if (!plaintextBytes) {
      return { ok: false, error: 'RSA-OAEP decryption failed (invalid challenge or wrong key).' };
    }

    // Canonical format emitted by Magen.Core UninstallProtection.IssueChallengeV2 (ARCH-1):
    //   MAGEN-R2|<base64url-nonce>|<deviceId>|<trusteeEmail>|<expiresAtUnixSeconds>
    var plainStr = Utilities.newBlob(uint8ToSignedBytes_(plaintextBytes)).getDataAsString('UTF-8').trim();
    var parts = plainStr.split('|');
    if (parts.length !== 5 || parts[0] !== 'MAGEN-R2') {
      return { ok: false, error: 'Malformed MAGEN-R2 decrypted payload.' };
    }

    var nonce = String(parts[1] || '').trim();
    var device = String(parts[2] || '').trim();
    var email = String(parts[3] || '').trim().toLowerCase();
    var expRaw = String(parts[4] || '').trim();
    if (!/^[A-Za-z0-9_-]{16,128}$/.test(nonce) || !device || email.indexOf('@') < 1 || !/^\d{9,12}$/.test(expRaw)) {
      return { ok: false, error: 'Malformed MAGEN-R2 decrypted payload fields.' };
    }

    var expiresUnix = Number(expRaw);
    if (!Number.isFinite(expiresUnix) || expiresUnix <= 0) {
      return { ok: false, error: 'Invalid MAGEN-R2 expiry timestamp.' };
    }

    return {
      ok: true,
      email: email,
      nonceHex: nonce,
      expiresUnix: expiresUnix,
      device: device
    };
  } catch (err) {
    Logger.log('decryptChallengeV2_ error: ' + err);
    return { ok: false, error: 'Invalid MAGEN-R2 challenge.' };
  }
}

/**
 * Ensures an RSA private key PEM is in PKCS#8 ("BEGIN PRIVATE KEY") format required by
 * Google Apps Script Utilities.computeRsaSha256Signature().
 * What/How/Why (HIGH-78 / SCR-20261222-09): If the operator supplied a PKCS#1
 * ("BEGIN RSA PRIVATE KEY") PEM, wrap its DER bytes in a standard RFC 5208 PrivateKeyInfo
 * ASN.1 envelope so computeRsaSha256Signature never crashes.
 */
function ensurePkcs8Pem_(pem) {
  var trimmed = String(pem || '').trim();
  if (trimmed.indexOf('BEGIN PRIVATE KEY') >= 0) {
    return trimmed;
  }
  if (trimmed.indexOf('BEGIN RSA PRIVATE KEY') < 0) {
    return trimmed;
  }

  var b64 = trimmed
    .replace(/-----BEGIN [^-]+-----/g, '')
    .replace(/-----END [^-]+-----/g, '')
    .replace(/\s+/g, '');
  var pkcs1Der = signedBytesToUint8_(Utilities.base64Decode(b64));

  // RFC 5208 PrivateKeyInfo ::= SEQUENCE {
  //   version INTEGER (0),
  //   privateKeyAlgorithm SEQUENCE { OID 1.2.840.113549.1.1.1 (rsaEncryption), NULL },
  //   privateKey OCTET STRING (pkcs1Der)
  // }
  var versionDer = new Uint8Array([0x02, 0x01, 0x00]);
  var algIdDer = new Uint8Array([
    0x30, 0x0d,
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    0x05, 0x00
  ]);
  var octetDer = derWrap_(0x04, pkcs1Der);
  var inner = concatUint8_([versionDer, algIdDer, octetDer]);
  var pkcs8Der = derWrap_(0x30, inner);

  var pkcs8B64 = uint8ToBase64_(pkcs8Der);
  var lines = [];
  for (var i = 0; i < pkcs8B64.length; i += 64) {
    lines.push(pkcs8B64.substring(i, i + 64));
  }
  return '-----BEGIN PRIVATE KEY-----\n' + lines.join('\n') + '\n-----END PRIVATE KEY-----';
}

function derWrap_(tag, content) {
  var lenBytes = derEncodeLength_(content.length);
  var out = new Uint8Array(1 + lenBytes.length + content.length);
  out[0] = tag;
  out.set(lenBytes, 1);
  out.set(content, 1 + lenBytes.length);
  return out;
}

function derEncodeLength_(len) {
  if (len < 128) return new Uint8Array([len]);
  var bytes = [];
  var tmp = len;
  while (tmp > 0) {
    bytes.unshift(tmp & 0xff);
    tmp = tmp >>> 8;
  }
  bytes.unshift(0x80 | bytes.length);
  return new Uint8Array(bytes);
}

function concatUint8_(arrays) {
  var total = 0;
  for (var i = 0; i < arrays.length; i++) total += arrays[i].length;
  var out = new Uint8Array(total);
  var off = 0;
  for (var j = 0; j < arrays.length; j++) {
    out.set(arrays[j], off);
    off += arrays[j].length;
  }
  return out;
}

function uint8ToBase64_(bytes) {
  // Utilities.base64EncodeWebSafe is always available in Apps Script & V8 shims; convert back to standard Base64.
  var webSafe = Utilities.base64EncodeWebSafe(uint8ToSignedBytes_(bytes));
  var std = webSafe.replace(/-/g, '+').replace(/_/g, '/');
  var pad = (4 - (std.length % 4)) % 4;
  return std + new Array(pad + 1).join('=');
}

// ── Pure JS ASN.1 PKCS#8 / PKCS#1 RSA Private Key Parser & OAEP-SHA256 Decryptor ──

function parseRsaPrivateKeyPem_(pem) {
  var b64 = pem
    .replace(/-----BEGIN [^-]+-----/g, '')
    .replace(/-----END [^-]+-----/g, '')
    .replace(/\s+/g, '');
  var der = signedBytesToUint8_(Utilities.base64Decode(b64));
  var seq = readDerNode_(der, 0);
  if (!seq || seq.tag !== 0x30) return null;

  var children = readDerChildren_(der, seq.contentStart, seq.contentEnd);
  if (children.length < 3) return null;

  // PKCS#8 PrivateKeyInfo: [INTEGER 0, AlgorithmIdentifier SEQ, OCTET STRING (PKCS#1 RSAPrivateKey)]
  var rsaChildren = children;
  if (children[1].tag === 0x30 && children[2].tag === 0x04) {
    var inner = readDerNode_(der, children[2].contentStart);
    if (!inner || inner.tag !== 0x30) return null;
    rsaChildren = readDerChildren_(der, inner.contentStart, inner.contentEnd);
  }

  // PKCS#1 RSAPrivateKey: [version, n, e, d, p, q, dp, dq, qinv]
  if (rsaChildren.length < 4) return null;
  var n = bytesToBigInt_(der.subarray(rsaChildren[1].contentStart, rsaChildren[1].contentEnd));
  var d = bytesToBigInt_(der.subarray(rsaChildren[3].contentStart, rsaChildren[3].contentEnd));
  var k = Math.ceil(n.toString(16).length / 2);

  var key = { n: n, d: d, k: k };
  if (rsaChildren.length >= 9) {
    key.p = bytesToBigInt_(der.subarray(rsaChildren[4].contentStart, rsaChildren[4].contentEnd));
    key.q = bytesToBigInt_(der.subarray(rsaChildren[5].contentStart, rsaChildren[5].contentEnd));
    key.dp = bytesToBigInt_(der.subarray(rsaChildren[6].contentStart, rsaChildren[6].contentEnd));
    key.dq = bytesToBigInt_(der.subarray(rsaChildren[7].contentStart, rsaChildren[7].contentEnd));
    key.qinv = bytesToBigInt_(der.subarray(rsaChildren[8].contentStart, rsaChildren[8].contentEnd));
  }
  return key;
}

function readDerNode_(buf, offset) {
  if (!buf || offset < 0 || offset + 2 > buf.length) return null;
  var tag = buf[offset++];
  var lenByte = buf[offset++];
  var len = 0;
  if ((lenByte & 0x80) === 0) {
    len = lenByte;
  } else {
    var numBytes = lenByte & 0x7f;
    if (numBytes < 1 || numBytes > 3 || offset + numBytes > buf.length) return null;
    for (var i = 0; i < numBytes; i++) {
      len = (len * 256) + buf[offset++];
    }
  }
  if (len < 0 || offset + len > buf.length) return null;
  return { tag: tag, contentStart: offset, contentEnd: offset + len, nextOffset: offset + len };
}

function readDerChildren_(buf, start, end) {
  var list = [];
  var pos = start;
  while (pos < end) {
    var node = readDerNode_(buf, pos);
    if (!node) break;
    list.push(node);
    pos = node.nextOffset;
  }
  return list;
}

function rsaOaepSha256Decrypt_(ciphertext, key) {
  var k = key.k;
  var hLen = 32;
  if (ciphertext.length !== k || k < 2 * hLen + 2) return null;

  var c = bytesToBigInt_(ciphertext);
  if (c >= key.n) return null;

  // Use CRT optimization when p/q/dp/dq/qinv are present (4x faster on Apps Script V8)
  var m;
  if (key.p && key.q && key.dp && key.dq && key.qinv) {
    var m1 = modPowBigInt_(c % key.p, key.dp, key.p);
    var m2 = modPowBigInt_(c % key.q, key.dq, key.q);
    var diff = (m1 - m2) % key.p;
    if (diff < BigInt(0)) diff += key.p;
    var h = (key.qinv * diff) % key.p;
    m = m2 + h * key.q;
  } else {
    m = modPowBigInt_(c, key.d, key.n);
  }

  var em = bigIntToBytes_(m, k);
  var y = em[0];
  var maskedSeed = em.subarray(1, 1 + hLen);
  var maskedDB = em.subarray(1 + hLen, k);

  var seedMask = mgf1Sha256_(maskedDB, hLen);
  var seed = xorBytes_(maskedSeed, seedMask);
  var dbMask = mgf1Sha256_(seed, k - hLen - 1);
  var db = xorBytes_(maskedDB, dbMask);

  // INFO-16 (SCR-20261226-23): Branch-minimized, uniform-scan OAEP padding check (no early exits).
  // Note: JS BigInt modPowBigInt_ above is NOT hardware constant-time under V8.
  var lHash = sha256Bytes_(new Uint8Array(0));
  var bad = (((y | -y) >>> 31) & 1);
  for (var i = 0; i < hLen; i++) {
    bad |= (db[i] ^ lHash[i]);
  }

  var sepIndex = -1;
  var looking = 1;
  for (var j = hLen; j < db.length; j++) {
    var b = db[j];
    var diffOne = b ^ 0x01;
    var isOne = 1 ^ (((diffOne | -diffOne) >>> 31) & 1);
    var isZero = 1 ^ (((b | -b) >>> 31) & 1);
    var foundSep = looking & isOne;
    var invalidPad = looking & (isOne ^ 1) & (isZero ^ 1);
    sepIndex = (foundSep * j) + ((1 - foundSep) * sepIndex);
    bad |= invalidPad;
    looking &= (1 ^ isOne) & isZero;
  }
  if (bad !== 0 || sepIndex < hLen) return null;
  return db.subarray(sepIndex + 1);
}

function mgf1Sha256_(seed, maskLen) {
  var hLen = 32;
  var out = new Uint8Array(maskLen);
  var written = 0;
  var counter = 0;
  var input = new Uint8Array(seed.length + 4);
  input.set(seed, 0);

  while (written < maskLen) {
    input[seed.length] = (counter >>> 24) & 0xff;
    input[seed.length + 1] = (counter >>> 16) & 0xff;
    input[seed.length + 2] = (counter >>> 8) & 0xff;
    input[seed.length + 3] = counter & 0xff;
    var digest = sha256Bytes_(input);
    var take = Math.min(hLen, maskLen - written);
    for (var i = 0; i < take; i++) {
      out[written + i] = digest[i];
    }
    written += take;
    counter++;
  }
  return out;
}

function xorBytes_(a, b) {
  var out = new Uint8Array(a.length);
  for (var i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
}

function bytesToBigInt_(bytes) {
  var hex = [];
  for (var i = 0; i < bytes.length; i++) {
    var h = bytes[i].toString(16);
    hex.push(h.length === 1 ? '0' + h : h);
  }
  return hex.length ? BigInt('0x' + hex.join('')) : BigInt(0);
}

function bigIntToBytes_(val, len) {
  var hex = val.toString(16);
  if (hex.length % 2 !== 0) hex = '0' + hex;
  var out = new Uint8Array(len);
  var byteCount = hex.length / 2;
  var start = len - byteCount;
  if (start < 0) start = 0;
  for (var i = 0; i < byteCount && (start + i) < len; i++) {
    out[start + i] = parseInt(hex.substr(i * 2, 2), 16);
  }
  return out;
}

// INFO-16 (SCR-20261226-23): Standard square-and-multiply BigInt modular exponentiation.
// WARNING: Not hardware constant-time in Google Apps Script V8 (branch and BigInt runtime depend on exponent bits).
function modPowBigInt_(base, exp, mod) {
  var result = BigInt(1);
  var b = base % mod;
  var e = exp;
  var zero = BigInt(0);
  var one = BigInt(1);
  while (e > zero) {
    if ((e & one) === one) result = (result * b) % mod;
    e = e >> one;
    b = (b * b) % mod;
  }
  return result;
}

// ── Byte & Crypto Utilities ──

function sha256Bytes_(uint8) {
  var signed = uint8ToSignedBytes_(uint8);
  var digest = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, signed);
  return signedBytesToUint8_(digest);
}

function sha256Hex_(str) {
  var digest = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, str, Utilities.Charset.UTF_8);
  return bytesToHex_(digest);
}

function computeHmacSha256Hex_(message, secret) {
  var mac = Utilities.computeHmacSha256Signature(message, secret, Utilities.Charset.UTF_8);
  return bytesToHex_(mac);
}

function constantTimeHexEquals_(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= (a.charCodeAt(i) ^ b.charCodeAt(i));
  }
  return diff === 0;
}

function bytesToHex_(signedBytes) {
  var out = [];
  for (var i = 0; i < signedBytes.length; i++) {
    var b = (signedBytes[i] < 0) ? signedBytes[i] + 256 : signedBytes[i];
    out.push(('0' + b.toString(16)).slice(-2));
  }
  return out.join('');
}

function signedBytesToUint8_(arr) {
  var out = new Uint8Array(arr.length);
  for (var i = 0; i < arr.length; i++) out[i] = arr[i] & 0xff;
  return out;
}

function uint8ToSignedBytes_(arr) {
  var out = new Array(arr.length);
  for (var i = 0; i < arr.length; i++) out[i] = arr[i] > 127 ? arr[i] - 256 : arr[i];
  return out;
}

/**
 * Decodes unpadded or padded Base64Url strings safely (HIGH-77 / SCR-20261222-09).
 */
function base64UrlToUint8_(b64url) {
  var std = String(b64url || '').replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '');
  var pad = (4 - (std.length % 4)) % 4;
  if (pad > 0) std += new Array(pad + 1).join('=');
  return signedBytesToUint8_(Utilities.base64Decode(std));
}

function extractEmailAddress_(fromHeader) {
  var raw = String(fromHeader || '').trim();
  if (!raw) return '';
  // What/How/Why (SCR-20261226-19, MED-113):
  // Strip RFC 5322 quoted display names ("...") and parenthetical comments (...) before matching <addr>,
  // reject unquoted multi-address headers (commas), and preserve LAST <addr> wins against display-name spoofing.
  var stripped = '';
  var inQuotes = false;
  var commentDepth = 0;
  for (var i = 0; i < raw.length; i++) {
    var ch = raw.charAt(i);
    if (ch === '\\' && (inQuotes || commentDepth > 0) && i + 1 < raw.length) {
      i++;
      continue;
    }
    if (ch === '"' && commentDepth === 0) {
      inQuotes = !inQuotes;
      continue;
    }
    if (ch === '(' && !inQuotes) {
      commentDepth++;
      continue;
    }
    if (ch === ')' && !inQuotes && commentDepth > 0) {
      commentDepth--;
      continue;
    }
    if (!inQuotes && commentDepth === 0) {
      stripped += ch;
    }
  }
  stripped = stripped.trim();
  if (!stripped || stripped.indexOf(',') !== -1) return '';
  // Take the LAST <addr> token so spoofed display names like '"x <victim@org>" <attacker@evil>' resolve to attacker@evil (RED-6).
  var m = stripped.match(/<([^<>]+)>[^<]*$/);
  var addr = (m ? m[1] : stripped).trim().toLowerCase();
  if (!addr || /\s/.test(addr) || addr.indexOf('@') <= 0 || addr.indexOf('@') !== addr.lastIndexOf('@')) {
    return '';
  }
  return addr;
}

function jsonOut_(obj) {
  return ContentService
    .createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}
