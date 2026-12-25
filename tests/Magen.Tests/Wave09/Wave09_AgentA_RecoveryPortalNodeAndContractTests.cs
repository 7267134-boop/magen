namespace Magen.Tests.Wave09;

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xunit;

/// <summary>
/// Wave 09 — Track A (CRIT-22, HIGH-75, HIGH-76, HIGH-77, HIGH-78)
/// Live Node.js V8 harness against recovery-portal/apps-script/Code.gs + C# cross-runtime crypto verification.
/// </summary>
public sealed class Wave09_AgentA_RecoveryPortalNodeAndContractTests
{
    private static readonly string RepoRoot = Wave09TestHelpers.FindRepoRoot();
    private static readonly string CodeGsPath = Path.Combine(RepoRoot, "recovery-portal", "apps-script", "Code.gs");
    private static readonly string PortalHtmlPath = Path.Combine(RepoRoot, "recovery-portal", "index.html");
    private static readonly string PortalReadmePath = Path.Combine(RepoRoot, "recovery-portal", "README.md");

    private static string BuildCodeGsHarness(string driverJs, string? propsJson = null, string? turnstileResponseJson = null)
    {
        var codeGsPathJs = Wave09TestHelpers.JsEscape(CodeGsPath);
        var propsLiteral = propsJson ?? "{}";
        var turnstileLiteral = turnstileResponseJson ?? "{\"success\":true}";

        return $$"""
const fs = require('fs');
const vm = require('vm');
const crypto = require('crypto');

const src = fs.readFileSync("{{codeGsPathJs}}", 'utf8');
const propsStore = Object.assign({}, {{propsLiteral}});
const cacheStore = new Map();
const sentEmails = [];
const fetchCalls = [];
let cachePutCalls = [];
let mailThreads = [];

const scriptCache = {
  get(key) {
    const entry = cacheStore.get(String(key));
    return entry ? entry.value : null;
  },
  put(key, value, ttlSeconds) {
    const ttl = Number(ttlSeconds);
    if (!Number.isFinite(ttl) || ttl <= 0 || ttl > 21600) {
      throw new Error(`CacheService.put TTL out of Apps Script range (1..21600): ${ttlSeconds}`);
    }
    cachePutCalls.push({ key: String(key), value: String(value), ttl });
    cacheStore.set(String(key), { value: String(value), ttl });
  },
  remove(key) { cacheStore.delete(String(key)); }
};

const scriptProps = {
  getProperty(k) { return Object.prototype.hasOwnProperty.call(propsStore, k) ? String(propsStore[k]) : null; },
  setProperty(k, v) { propsStore[String(k)] = String(v); },
  deleteProperty(k) { delete propsStore[String(k)]; },
  getProperties() { return Object.assign({}, propsStore); }
};

function toBytes(input) {
  if (Buffer.isBuffer(input)) return input;
  if (input instanceof Uint8Array) return Buffer.from(input);
  if (Array.isArray(input)) return Buffer.from(input.map(x => ((x % 256) + 256) % 256));
  return Buffer.from(String(input), 'utf8');
}

const sandbox = {
  console,
  Buffer,
  Uint8Array,
  Math,
  Date,
  JSON,
  Array,
  Object,
  String,
  Number,
  BigInt,
  Boolean,
  Logger: { log() {} },
  RegExp,
  Error,
  parseInt,
  parseFloat,
  isNaN,
  isFinite,
  encodeURIComponent,
  decodeURIComponent,
  crypto,
  PropertiesService: { getScriptProperties: () => scriptProps },
  CacheService: { getScriptCache: () => scriptCache },
  LockService: {
    getScriptLock: () => ({
      tryLock: () => true,
      waitLock: () => true,
      releaseLock: () => {}
    })
  },
  MailApp: {
    getRemainingDailyQuota() { return 100; },
    sendEmail(arg1, arg2, arg3) {
      if (typeof arg1 === 'object' && arg1 !== null) {
        sentEmails.push(arg1);
      } else {
        sentEmails.push({ to: arg1, subject: arg2, body: arg3 });
      }
    }
  },
  GmailApp: {
    search(q) { return mailThreads; },
    getUserLabelByName(n) { return { name: n }; },
    createLabel(n) { return { name: n }; }
  },
  UrlFetchApp: {
    fetch(url, opts) {
      fetchCalls.push({ url, opts });
      return {
        getResponseCode: () => 200,
        getContentText: () => JSON.stringify({{turnstileLiteral}})
      };
    }
  },
  ContentService: {
    MimeType: { JSON: 'application/json' },
    createTextOutput(text) {
      return {
        _text: String(text),
        _mime: 'text/plain',
        setMimeType(m) { this._mime = m; return this; },
        getContent() { return this._text; }
      };
    }
  },
  Utilities: {
    DigestAlgorithm: { SHA_256: 'sha256' },
    Charset: { UTF_8: 'utf8' },
    base64Encode(data) { return toBytes(data).toString('base64'); },
    base64EncodeWebSafe(data) {
      return toBytes(data).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    },
    base64Decode(str) { return Array.from(Buffer.from(String(str), 'base64')); },
    base64DecodeWebSafe(str) {
      let s = String(str).replace(/-/g, '+').replace(/_/g, '/');
      while (s.length % 4 !== 0) s += '=';
      return Array.from(Buffer.from(s, 'base64'));
    },
    computeDigest(alg, data) {
      return Array.from(crypto.createHash('sha256').update(toBytes(data)).digest());
    },
    computeHmacSha256Signature(data, key) {
      return Array.from(crypto.createHmac('sha256', toBytes(key)).update(toBytes(data)).digest());
    },
    computeRsaSha256Signature(data, pem) {
      const signer = crypto.createSign('RSA-SHA256');
      signer.update(toBytes(data));
      signer.end();
      const keyObj = crypto.createPrivateKey(pem);
      return Array.from(signer.sign(keyObj));
    },
    formatDate(date, tz, fmt) {
      return date.toISOString().slice(0, 10).replace(/-/g, '');
    },
    newBlob(bytes) {
      const b = toBytes(bytes);
      return { getDataAsString: () => b.toString('utf8'), getBytes: () => Array.from(b) };
    }
  },
  __test: {
    propsStore,
    cacheStore,
    sentEmails,
    fetchCalls,
    cachePutCalls,
    setMailThreads: (t) => { mailThreads = t; }
  }
};

vm.createContext(sandbox);
vm.runInContext(src, sandbox);
vm.runInContext({{JsonSerializer.Serialize(driverJs)}}, sandbox);
""";
    }

    private static string CreateMagenR2Challenge(RSA publicKey, string trusteeEmail, string deviceHash, string nonceHex, long expiresUnix)
    {
        // Canonical pipe-delimited format matching Magen.Core.UninstallProtection.IssueChallengeV2 (ARCH-1).
        var cleanNonce = nonceHex.Length >= 16 ? nonceHex : nonceHex.PadRight(16, '0');
        var inner = $"MAGEN-R2|{cleanNonce}|{deviceHash}|{trusteeEmail.Trim().ToLowerInvariant()}|{expiresUnix}";
        var plainBytes = Encoding.UTF8.GetBytes(inner);
        var encrypted = publicKey.Encrypt(plainBytes, RSAEncryptionPadding.OaepSHA256);
        var b64Url = Convert.ToBase64String(encrypted).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return "MAGEN-R2." + b64Url;
    }

    // ── CRIT-22: CacheService TTL <= 21600 & Durable PropertiesService Daily Quota ──

    [Theory]
    [InlineData(1, 1)]
    [InlineData(60, 60)]
    [InlineData(600, 600)]
    [InlineData(3600, 3600)]
    [InlineData(21600, 21600)]
    [InlineData(21601, 21600)]
    [InlineData(43200, 21600)]
    [InlineData(86400, 21600)]
    [InlineData(86401, 21600)]
    [InlineData(172800, 21600)]
    [InlineData(604800, 21600)]
    [InlineData(999999, 21600)]
    [InlineData(0, 60)]
    [InlineData(-100, 1)]
    public void Crit22_SafeCachePut_ClampsAllTtlsIntoAppsScriptRange(int requestedTtl, int expectedClampedTtl)
    {
        var script = BuildCodeGsHarness($$"""
            safeCachePut_(CacheService.getScriptCache(), 'test_key', 'val', {{requestedTtl}});
            const last = __test.cachePutCalls[__test.cachePutCalls.length - 1];
            console.log(JSON.stringify(last));
        """);
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, $"Node failed: {stderr}");
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.Equal(expectedClampedTtl, doc.RootElement.GetProperty("ttl").GetInt32());
    }

    [Fact]
    public void Crit22_DailyQuota_SurvivesCacheEviction_ViaPropertiesService()
    {
        var script = BuildCodeGsHarness("""
            const props = PropertiesService.getScriptProperties();
            const cache = CacheService.getScriptCache();
            const todayKey = 'daily_quota_20261222';
            writeDailyQuotaCount_(props, cache, todayKey, 1);
            writeDailyQuotaCount_(props, cache, todayKey, 2);
            // Simulate complete Apps Script CacheService eviction!
            __test.cacheStore.clear();
            const afterEvict = readDailyQuotaCount_(props, cache, todayKey);
            writeDailyQuotaCount_(props, cache, todayKey, afterEvict + 1);
            const finalCount = readDailyQuotaCount_(props, cache, todayKey);
            console.log(JSON.stringify({ afterEvict, finalCount, maxTtl: Math.max(...__test.cachePutCalls.map(c => c.ttl)) }));
        """);
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, $"Node failed: {stderr}");
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.Equal(2, doc.RootElement.GetProperty("afterEvict").GetInt32());
        Assert.Equal(3, doc.RootElement.GetProperty("finalCount").GetInt32());
        Assert.True(doc.RootElement.GetProperty("maxTtl").GetInt32() <= 21600);
    }

    [Fact]
    public void Crit22_DailyQuota_PrunesStaleHistoricalKeys()
    {
        var staleProps = new Dictionary<string, string>();
        for (int i = 1; i <= 35; i++)
        {
            staleProps[$"daily_quota_202501{i:00}"] = "3";
        }
        var script = BuildCodeGsHarness("""
            const props = PropertiesService.getScriptProperties();
            const cache = CacheService.getScriptCache();
            writeDailyQuotaCount_(props, cache, 'daily_quota_20261222', 1);
            const remainingStale = Object.keys(__test.propsStore).filter(k => k.startsWith('daily_quota_202501'));
            console.log(JSON.stringify({ remainingStaleCount: remainingStale.length }));
        """, JsonSerializer.Serialize(staleProps));
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, $"Node failed: {stderr}");
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.Equal(0, doc.RootElement.GetProperty("remainingStaleCount").GetInt32());
    }

    [Fact]
    public void Crit22_CodeGs_ContainsZeroTtl86400Calls()
    {
        var text = File.ReadAllText(CodeGsPath, Encoding.UTF8);
        Assert.DoesNotContain("86400)", text);
        Assert.Contains("MAX_CACHE_TTL_SECONDS", text);
        Assert.Contains("21600", text);
        Assert.Contains("safeCachePut_", text);
    }

    // ── HIGH-75 & HIGH-76: Fail-Closed doPost Auth + Turnstile + Global Burst Limiter ──

    [Fact]
    public void High75_DoPost_FailsClosed_WhenNeitherHmacNorTurnstileConfigured()
    {
        using var rsa = RSA.Create(2048);
        var challenge = CreateMagenR2Challenge(rsa, "trustee@example.com", "dev123", "aabbccdd", DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 600);
        var props = new Dictionary<string, string>
        {
            ["MAGEN_RSA_PRIVATE_KEY_PEM"] = rsa.ExportPkcs8PrivateKeyPem()
        };
        var script = BuildCodeGsHarness($$"""
            const out = doPost({ postData: { contents: JSON.stringify({ challengeCode: "{{challenge}}" }) } });
            console.log(out.getContent());
        """, JsonSerializer.Serialize(props));
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, $"Node failed: {stderr}");
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.False(doc.RootElement.GetProperty("ok").GetBoolean());
    }

    [Theory]
    [InlineData("")]
    [InlineData("invalid-hex")]
    [InlineData("0000000000000000000000000000000000000000000000000000000000000000")]
    [InlineData("deadbeef")]
    [InlineData("wrong-hmac-proof")]
    public void High75_DoPost_RejectsMissingOrInvalidDeviceProof_WhenHmacConfigured(string badProof)
    {
        using var rsa = RSA.Create(2048);
        var challenge = CreateMagenR2Challenge(rsa, "trustee@example.com", "dev123", "11223344", DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 600);
        var props = new Dictionary<string, string>
        {
            ["MAGEN_RSA_PRIVATE_KEY_PEM"] = rsa.ExportPkcs8PrivateKeyPem(),
            ["MAGEN_PORTAL_HMAC_SECRET"] = "super-secret-hmac-key-2026"
        };
        var script = BuildCodeGsHarness($$"""
            const out = doPost({ postData: { contents: JSON.stringify({ challengeCode: "{{challenge}}", deviceProof: "{{badProof}}" }) } });
            console.log(out.getContent());
        """, JsonSerializer.Serialize(props));
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, $"Node failed: {stderr}");
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.False(doc.RootElement.GetProperty("ok").GetBoolean());
    }

    [Fact]
    public void High75_DoPost_AcceptsValidHmacDeviceProof_AndSendsEmail()
    {
        using var rsa = RSA.Create(2048);
        var challenge = CreateMagenR2Challenge(rsa, "trustee@example.com", "dev123", "55667788", DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 600);
        const string secret = "super-secret-hmac-key-2026";
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        var proofHex = Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes(challenge))).ToLowerInvariant();
        var props = new Dictionary<string, string>
        {
            ["MAGEN_RSA_PRIVATE_KEY_PEM"] = rsa.ExportPkcs8PrivateKeyPem(),
            ["MAGEN_PORTAL_HMAC_SECRET"] = secret
        };
        var script = BuildCodeGsHarness($$"""
            const out = doPost({ postData: { contents: JSON.stringify({ challengeCode: "{{challenge}}", deviceProof: "{{proofHex}}" }) } });
            console.log(JSON.stringify({ resp: JSON.parse(out.getContent()), emails: __test.sentEmails.length }));
        """, JsonSerializer.Serialize(props));
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, $"Node failed: {stderr}");
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.True(doc.RootElement.GetProperty("resp").GetProperty("ok").GetBoolean());
        Assert.Equal(1, doc.RootElement.GetProperty("emails").GetInt32());
    }

    [Theory]
    [InlineData(true, "valid-cf-token", true)]
    [InlineData(false, "invalid-cf-token", false)]
    [InlineData(true, "", false)]
    public void High76_DoPost_TurnstileVerification_EnforcesResult(bool cfSuccess, string token, bool expectedOk)
    {
        using var rsa = RSA.Create(2048);
        var challenge = CreateMagenR2Challenge(rsa, "trustee@example.com", "dev123", "99aabbcc", DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 600);
        var props = new Dictionary<string, string>
        {
            ["MAGEN_RSA_PRIVATE_KEY_PEM"] = rsa.ExportPkcs8PrivateKeyPem(),
            ["MAGEN_TURNSTILE_SECRET"] = "0x4AAAAAAA_turnstile_secret"
        };
        var cfJson = cfSuccess ? "{\"success\":true}" : "{\"success\":false}";
        var script = BuildCodeGsHarness($$"""
            const out = doPost({ postData: { contents: JSON.stringify({ challengeCode: "{{challenge}}", turnstileToken: "{{token}}" }) } });
            console.log(out.getContent());
        """, JsonSerializer.Serialize(props), cfJson);
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, $"Node failed: {stderr}");
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.Equal(expectedOk, doc.RootElement.GetProperty("ok").GetBoolean());
    }

    [Fact]
    public void High76_GlobalBurstLimiter_BlocksAfterThreshold()
    {
        using var rsa = RSA.Create(2048);
        const string secret = "burst-limit-test-secret";
        var challenge = CreateMagenR2Challenge(rsa, "burst@example.com", "dev01", "aabb1122", DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 600);
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        var proofHex = Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes(challenge))).ToLowerInvariant();
        var props = new Dictionary<string, string>
        {
            ["MAGEN_RSA_PRIVATE_KEY_PEM"] = rsa.ExportPkcs8PrivateKeyPem(),
            ["MAGEN_PORTAL_HMAC_SECRET"] = secret
        };
        var script = BuildCodeGsHarness($$"""
            CacheService.getScriptCache().put('dopost_burst_' + Math.floor(Date.now() / (DOPOST_BURST_WINDOW_SECONDS * 1000)), String(DOPOST_BURST_MAX_REQUESTS), 600);
            const out = doPost({ postData: { contents: JSON.stringify({ challengeCode: "{{challenge}}", deviceProof: "{{proofHex}}" }) } });
            console.log(out.getContent());
        """, JsonSerializer.Serialize(props));
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, $"Node failed: {stderr}");
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.False(doc.RootElement.GetProperty("ok").GetBoolean());
        Assert.Contains("burst limit", doc.RootElement.GetProperty("error").GetString() ?? "", StringComparison.OrdinalIgnoreCase);
    }

    // ── HIGH-77: Unconditional MAGEN-R1 Removal + Base64Url Padding ──

    [Theory]
    [InlineData("MAGEN-R1.eyJlbWFpbCI6InRlc3RAZXhhbXBsZS5jb20ifQ")]
    [InlineData("MAGEN-R1.abc123")]
    [InlineData("magen-r1.eyJlbWFpbCI6InRlc3RAZXhhbXBsZS5jb20ifQ")]
    [InlineData("  MAGEN-R1.eyJlbWFpbCI6InRlc3RAZXhhbXBsZS5jb20ifQ  ")]
    [InlineData("MAGEN-R1.")]
    [InlineData("MAGEN-R0.abc")]
    [InlineData("MAGEN-R3.abc")]
    [InlineData("not-a-challenge")]
    [InlineData("")]
    public void High77_DoPost_RejectsAllLegacyMagenR1AndInvalidChallenges(string challenge)
    {
        using var rsa = RSA.Create(2048);
        const string secret = "hmac-secret-r1-test";
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        var proofHex = Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes(challenge.Trim()))).ToLowerInvariant();
        var props = new Dictionary<string, string>
        {
            ["MAGEN_RSA_PRIVATE_KEY_PEM"] = rsa.ExportPkcs8PrivateKeyPem(),
            ["MAGEN_PORTAL_HMAC_SECRET"] = secret
        };
        var script = BuildCodeGsHarness($$"""
            const out = doPost({ postData: { contents: JSON.stringify({ challengeCode: "{{Wave09TestHelpers.JsEscape(challenge)}}", deviceProof: "{{proofHex}}" }) } });
            console.log(JSON.stringify({ resp: JSON.parse(out.getContent()), emails: __test.sentEmails.length }));
        """, JsonSerializer.Serialize(props));
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, $"Node failed: {stderr}");
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.False(doc.RootElement.GetProperty("resp").GetProperty("ok").GetBoolean());
        Assert.Equal(0, doc.RootElement.GetProperty("emails").GetInt32());
    }

    [Theory]
    [InlineData("MAGEN-R1.eyJlbWFpbCI6InRydXN0ZWVAZXhhbXBsZS5jb20ifQ")]
    [InlineData("Subject: MAGEN-R1.abcdef123456")]
    public void High77_PollRecoveryInbox_NeverProcessesMagenR1(string bodyText)
    {
        using var rsa = RSA.Create(2048);
        var props = new Dictionary<string, string>
        {
            ["MAGEN_RSA_PRIVATE_KEY_PEM"] = rsa.ExportPkcs8PrivateKeyPem()
        };
        var script = BuildCodeGsHarness($$"""
            let labeled = false;
            __test.setMailThreads([{
              getMessages: () => [{
                isUnread: () => true,
                markRead: () => {},
                getPlainBody: () => "{{Wave09TestHelpers.JsEscape(bodyText)}}",
                getSubject: () => "Recovery",
                getFrom: () => "user@example.com"
              }],
              addLabel: () => { labeled = true; },
              markRead: () => {}
            }]);
            pollRecoveryInbox();
            console.log(JSON.stringify({ emails: __test.sentEmails.length, labeled }));
        """, JsonSerializer.Serialize(props));
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, $"Node failed: {stderr}");
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.Equal(0, doc.RootElement.GetProperty("emails").GetInt32());
    }

    [Theory]
    [InlineData("a")]
    [InlineData("ab")]
    [InlineData("abc")]
    [InlineData("abcd")]
    [InlineData("hello-world_123")]
    [InlineData("{\"email\":\"a@b.co\",\"n\":1}")]
    [InlineData("שלום עולם")]
    [InlineData("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")]
    public void High77_Base64UrlToUint8_HandlesAllPaddingRemaindersAndUrlSafeChars(string input)
    {
        var rawBytes = Encoding.UTF8.GetBytes(input);
        var b64UrlNoPad = Convert.ToBase64String(rawBytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var script = BuildCodeGsHarness($$"""
            const u8 = base64UrlToUint8_("{{b64UrlNoPad}}");
            console.log(Buffer.from(u8).toString('utf8'));
        """);
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, $"Node failed: {stderr}");
        Assert.Equal(input, stdout.TrimEnd('\r', '\n'));
    }

    // ── HIGH-78: RSA Key Separation + PKCS#1 -> PKCS#8 Wrapping + C# Cross-Runtime Verification ──

    [Theory]
    [InlineData("trustee1@example.com", "dev-alpha-01", "a1b2c3d4e5f60708")]
    [InlineData("rabbi@yeshiva.org.il", "dev-beta-02", "1122334455667788")]
    [InlineData("parent.guard@gmail.com", "dev-gamma-03", "ffeeddccbbaa9988")]
    public void High78_SeparateDecryptAndSigningKeys_CrossRuntimeCSharpToNodeAndBack(string email, string deviceHash, string nonceHex)
    {
        using var decryptRsa = RSA.Create(2048);
        using var signRsa = RSA.Create(2048);

        var challenge = CreateMagenR2Challenge(decryptRsa, email, deviceHash, nonceHex, DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 600);
        const string secret = "hmac-key-separation-test";
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        var proofHex = Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes(challenge))).ToLowerInvariant();

        var props = new Dictionary<string, string>
        {
            ["MAGEN_RSA_DECRYPT_PRIVATE_KEY_PEM"] = decryptRsa.ExportPkcs8PrivateKeyPem(),
            ["MAGEN_RSA_SIGNING_PRIVATE_KEY_PEM"] = signRsa.ExportPkcs8PrivateKeyPem(),
            ["MAGEN_PORTAL_HMAC_SECRET"] = secret
        };

        var script = BuildCodeGsHarness($$"""
            const out = doPost({ postData: { contents: JSON.stringify({ challengeCode: "{{challenge}}", deviceProof: "{{proofHex}}" }) } });
            console.log(JSON.stringify({ resp: JSON.parse(out.getContent()), emails: __test.sentEmails }));
        """, JsonSerializer.Serialize(props));

        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, $"Node failed: {stderr}");
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.True(doc.RootElement.GetProperty("resp").GetProperty("ok").GetBoolean());
        var emails = doc.RootElement.GetProperty("emails");
        Assert.Equal(1, emails.GetArrayLength());
        Assert.Equal(email, emails[0].GetProperty("to").GetString());
        var body = emails[0].GetProperty("body").GetString() ?? "";
        Assert.Contains("MAGEN-", body);
        // TEST-4: Cryptographically prove the token was signed by signRsa and NOT by decryptRsa!
        var sigLine = body.Split('\n').Select(l => l.Trim()).FirstOrDefault(l => l.Length >= 300 && !l.Contains(' ') && !l.StartsWith("MAGEN-"));
        Assert.False(string.IsNullOrWhiteSpace(sigLine), "Signed RSA token not found in email body");
        var std = sigLine!.Replace('-', '+').Replace('_', '/');
        std += new string('=', (4 - (std.Length % 4)) % 4);
        var sigBytes = Convert.FromBase64String(std);
        var challengeBytes = Encoding.UTF8.GetBytes(challenge);
        Assert.True(signRsa.VerifyData(challengeBytes, sigBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.False(decryptRsa.VerifyData(challengeBytes, sigBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }

    [Fact]
    public void High78_EnsurePkcs8Pem_WrapsPkcs1IntoValidPkcs8_ForBothNodeAndCSharp()
    {
        using var rsa = RSA.Create(2048);
        var pkcs1Pem = rsa.ExportRSAPrivateKeyPem();
        Assert.Contains("BEGIN RSA PRIVATE KEY", pkcs1Pem);

        var script = BuildCodeGsHarness($$"""
            const wrapped = ensurePkcs8Pem_({{JsonSerializer.Serialize(pkcs1Pem)}});
            const keyObj = crypto.createPrivateKey(wrapped);
            const sig = crypto.createSign('RSA-SHA256').update('magen-w09-test').end().sign(keyObj);
            console.log(JSON.stringify({ isPkcs8: wrapped.includes('BEGIN PRIVATE KEY'), sigB64: sig.toString('base64') }));
        """);
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, $"Node failed: {stderr}");
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.True(doc.RootElement.GetProperty("isPkcs8").GetBoolean());
        var sigBytes = Convert.FromBase64String(doc.RootElement.GetProperty("sigB64").GetString()!);
        Assert.True(rsa.VerifyData(Encoding.UTF8.GetBytes("magen-w09-test"), sigBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }

    [Fact]
    public void TrackA_PortalHtmlAndReadme_AlignedWithMagenR2OnlyAndAuthModes()
    {
        var html = File.ReadAllText(PortalHtmlPath, Encoding.UTF8);
        var readme = File.ReadAllText(PortalReadmePath, Encoding.UTF8);

        Assert.Contains("MAGEN-R2.", html);
        Assert.Contains("turnstileToken", html);
        Assert.Contains("deviceProof", html);
        Assert.DoesNotContain("startsWith('MAGEN-R1.')", html);

        Assert.Contains("MAGEN_RSA_DECRYPT_PRIVATE_KEY_PEM", readme);
        Assert.Contains("MAGEN_RSA_SIGNING_PRIVATE_KEY_PEM", readme);
        Assert.Contains("MAGEN_TURNSTILE_SECRET", readme);
        Assert.Contains("MAGEN_PORTAL_HMAC_SECRET", readme);
    }
}
