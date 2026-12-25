# Magen 3.7.3 — Recovery Portal Deployment (100% Free, Zero-Trust MAGEN-R2)

This directory contains the hardened **Magen 3.7.3** trustee password-recovery backend (`apps-script/Code.gs`) and static web portal (`index.html`), updated for **Wave 09 (`SCR-20261222-09`)**.

## Security Guarantees
- **MAGEN-R2 Only (`HIGH-77`):** Legacy `MAGEN-R1` is permanently disabled in both `doPost()` and `pollRecoveryInbox()` (zero signing oracle).
- **Cryptographic Key Separation (`HIGH-78`):** Separate RSA private keys for OAEP-SHA256 decryption (`MAGEN_RSA_DECRYPT_PRIVATE_KEY_PEM`) and PKCS#1 v1.5 SHA-256 signing (`MAGEN_RSA_SIGNING_PRIVATE_KEY_PEM`), with automatic PKCS#1 -> PKCS#8 wrapping (`ensurePkcs8Pem_`).
- **Apps Script CacheService Compliance (`CRIT-22`):** Every `CacheService.put()` TTL is strictly `<= 21600` seconds (6 hours), and the 24-hour daily email quota counter is stored durably in `PropertiesService.getScriptProperties()`.
- **Fail-Closed Web `doPost()` Anti-Spam/DoS (`HIGH-75`, `HIGH-76`):** `doPost()` refuses unauthenticated requests unless protected by **Cloudflare Turnstile** (`MAGEN_TURNSTILE_SECRET`) or **HMAC-SHA256 `deviceProof`** (`MAGEN_PORTAL_HMAC_SECRET`).

## Deployment Steps (Recommended: Email-Initiated Zero-DoS Mode)

1. Generate **two separate 2048-bit RSA key pairs** in PKCS#8 PEM format (one for OAEP decryption, one for reset-token signing):
   - Embed the decryption public key + signing public key (or run `python scripts/generate_recovery_keypair.py` for single-key backward-compatible setups).
2. Open [script.google.com](https://script.google.com) -> **New Project** -> paste `apps-script/Code.gs`.
3. In **Project Settings -> Script Properties**, set:
   - `MAGEN_RSA_DECRYPT_PRIVATE_KEY_PEM` = PKCS#8 private key PEM for decrypting `MAGEN-R2.` challenges.
   - `MAGEN_RSA_SIGNING_PRIVATE_KEY_PEM` = Dedicated PKCS#8 private key PEM for signing reset tokens.
     *(Legacy fallback: `MAGEN_RSA_PRIVATE_KEY_PEM` is still accepted if separate keys are not yet migrated.)*
   - `MAGEN_RECOVERY_SENDER_NAME` = `Magen 3.7.3 Recovery` (optional).
4. **Choose your recovery channel:**
   - **Option A — Email-Initiated Recovery (Recommended, Zero Web DoS):**
     Run `setupInboxPollingTrigger()` once in the Apps Script editor. Trustees email their `MAGEN-R2.` challenge directly to the recovery inbox; `pollRecoveryInbox()` verifies the sender matches the RSA-OAEP encrypted trustee email and replies with the signed token within 1 minute.
   - **Option B — Web Portal (`index.html` + `doPost()`):**
     - Set `MAGEN_TURNSTILE_SECRET` (Cloudflare Turnstile secret key) in Script Properties, **or** set `MAGEN_PORTAL_HMAC_SECRET` for programmatic clients that compute `deviceProof = HMAC-SHA256(challengeCode, secret)`.
     - Deploy as **Web App** (`Execute as: Me`, `Who has access: Anyone`).
     - Update `APPS_SCRIPT_WEB_APP_URL` and `PORTAL_AUTH_MODE` (`"turnstile"` or `"hmac"`) in `recovery-portal/index.html`, and host `index.html` on GitHub Pages / Cloudflare Pages.
     - **Important:** Do NOT leave both `MAGEN_TURNSTILE_SECRET` and `MAGEN_PORTAL_HMAC_SECRET` unset if you intend to use `doPost()` — the backend fails closed by design to prevent Gmail daily-quota DoS.

> **Client Compatibility Note (`ARCH-2`):** `Magen.Core` (`UninstallProtection.cs`) currently uses a single-key verifier (`%ProgramData%\Magen\secrets\recovery_public.pem`). Keep `MAGEN_RSA_PRIVATE_KEY_PEM` (single key) unless your client build explicitly distributes a matching `recovery_signing_public.pem` for `MAGEN_RSA_SIGNING_PRIVATE_KEY_PEM`.
