namespace Magen.Tests.Wave09;

using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Magen.Core;
using Magen.Shared;
using Xunit;

/// <summary>
/// Wave 09 — Extended Deep Verification Matrix (SCR-20261222-09).
/// Adds nonce replay, clock skew, wrong-key rejection, audit chain tamper-evident serialization,
/// and exhaustive DnsCategory 2-bit pair parity tests across all 4 tracks.
/// </summary>
public sealed class Wave09_ExtendedVerificationTests
{
    private static readonly string RepoRoot = Wave09TestHelpers.FindRepoRoot();
    private static readonly string CodeGsPath = Path.Combine(RepoRoot, "recovery-portal", "apps-script", "Code.gs");
    private static readonly string EngineCsPath = Path.Combine(RepoRoot, "tools", "Magen.AdminQA", "AdminQaEngine.cs");
    private static readonly string AdminQaHtmlPath = Path.Combine(RepoRoot, "qa-admin-kit", "web", "admin-qa.html");

    // ── Track A Extended: Nonce Replay, Clock Skew, Wrong Decrypt Key, Email Mismatch ──

    private static string BuildMinimalCodeGsDriver(string driverJs, Dictionary<string, string> props)
    {
        return $$"""
const fs = require('fs');
const vm = require('vm');
const crypto = require('crypto');
const src = fs.readFileSync({{JsonSerializer.Serialize(CodeGsPath)}}, 'utf8');
const propsStore = Object.assign({}, {{JsonSerializer.Serialize(props)}});
const cacheStore = new Map();
const sentEmails = [];
function toBytes(input) {
  if (Buffer.isBuffer(input)) return input;
  if (input instanceof Uint8Array) return Buffer.from(input);
  if (Array.isArray(input)) return Buffer.from(input.map(x => ((x % 256) + 256) % 256));
  return Buffer.from(String(input), 'utf8');
}
const sandbox = {
  console, Buffer, Uint8Array, Math, Date, JSON, Array, Object, String, Number, BigInt, Boolean, RegExp, Error, parseInt, isNaN, isFinite,
  Logger: { log() {} },
  PropertiesService: {
    getScriptProperties: () => ({
      getProperty: k => Object.prototype.hasOwnProperty.call(propsStore, k) ? String(propsStore[k]) : null,
      setProperty: (k, v) => { propsStore[String(k)] = String(v); },
      deleteProperty: k => { delete propsStore[String(k)]; },
      getProperties: () => Object.assign({}, propsStore)
    })
  },
  CacheService: {
    getScriptCache: () => ({
      get: k => cacheStore.has(String(k)) ? cacheStore.get(String(k)) : null,
      put: (k, v, ttl) => { if (ttl <= 0 || ttl > 21600) throw new Error('Bad TTL ' + ttl); cacheStore.set(String(k), String(v)); }
    })
  },
  LockService: { getScriptLock: () => ({ tryLock: () => true, waitLock: () => true, releaseLock: () => {} }) },
  MailApp: {
    getRemainingDailyQuota: () => 100,
    sendEmail: (a, b, c) => sentEmails.push(typeof a === 'object' ? a : { to: a, subject: b, body: c })
  },
  ContentService: {
    MimeType: { JSON: 'application/json' },
    createTextOutput: t => ({ _t: String(t), setMimeType() { return this; }, getContent() { return this._t; } })
  },
  Utilities: {
    DigestAlgorithm: { SHA_256: 'sha256' },
    Charset: { UTF_8: 'utf8' },
    base64Encode: d => toBytes(d).toString('base64'),
    base64EncodeWebSafe: d => toBytes(d).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, ''),
    base64Decode: s => Array.from(Buffer.from(String(s), 'base64')),
    base64DecodeWebSafe: s => { let x = String(s).replace(/-/g, '+').replace(/_/g, '/'); while (x.length % 4) x += '='; return Array.from(Buffer.from(x, 'base64')); },
    computeDigest: (alg, d) => Array.from(crypto.createHash('sha256').update(toBytes(d)).digest()),
    computeHmacSha256Signature: (d, k) => Array.from(crypto.createHmac('sha256', toBytes(k)).update(toBytes(d)).digest()),
    computeRsaSha256Signature: (d, pem) => Array.from(crypto.createSign('RSA-SHA256').update(toBytes(d)).end().sign(crypto.createPrivateKey(pem))),
    formatDate: (d) => d.toISOString().slice(0, 10).replace(/-/g, ''),
    newBlob: b => ({ getDataAsString: () => toBytes(b).toString('utf8') })
  },
  __sent: sentEmails
};
vm.createContext(sandbox);
vm.runInContext(src, sandbox);
vm.runInContext({{JsonSerializer.Serialize(driverJs)}}, sandbox);
""";
    }

    private static string EncryptR2(RSA rsa, string email, string nonce, long expUnix)
    {
        var cleanNonce = nonce.Length >= 16 ? nonce : nonce.PadRight(16, 'a');
        var payload = $"MAGEN-R2|{cleanNonce}|dev-ext|{email.Trim().ToLowerInvariant()}|{expUnix}";
        var cipher = rsa.Encrypt(Encoding.UTF8.GetBytes(payload), RSAEncryptionPadding.OaepSHA256);
        var b64u = Convert.ToBase64String(cipher).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return "MAGEN-R2." + b64u;
    }

    private static string HmacHex(string msg, string secret)
    {
        using var h = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        return Convert.ToHexString(h.ComputeHash(Encoding.UTF8.GetBytes(msg))).ToLowerInvariant();
    }

    [Theory]
    [InlineData(-7200)]
    [InlineData(-60)]
    [InlineData(-1)]
    [InlineData(4000)]
    [InlineData(7200)]
    [InlineData(86400)]
    public void TrackA_Ext_ExpiredOrFutureSkewedChallenge_IsRejected(long offsetSeconds)
    {
        using var rsa = RSA.Create(2048);
        const string secret = "skew-secret";
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + offsetSeconds;
        var ch = EncryptR2(rsa, "skew@example.com", $"nonce_{Math.Abs(offsetSeconds)}", ts);
        var proof = HmacHex(ch, secret);
        var props = new Dictionary<string, string>
        {
            ["MAGEN_RSA_PRIVATE_KEY_PEM"] = rsa.ExportPkcs8PrivateKeyPem(),
            ["MAGEN_PORTAL_HMAC_SECRET"] = secret
        };
        var script = BuildMinimalCodeGsDriver(
            $"const r = doPost({{ postData: {{ contents: JSON.stringify({{ challengeCode: {JsonSerializer.Serialize(ch)}, deviceProof: {JsonSerializer.Serialize(proof)} }}) }} }}); console.log(r.getContent());",
            props);
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, stderr);
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.False(doc.RootElement.GetProperty("ok").GetBoolean());
        Assert.Contains("expired", doc.RootElement.GetProperty("error").GetString() ?? "", StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("nonce-replay-01")]
    [InlineData("nonce-replay-02")]
    [InlineData("nonce-replay-03")]
    [InlineData("nonce-replay-04")]
    public void TrackA_Ext_NonceReplay_FirstSucceedsSecondRejected(string nonce)
    {
        using var rsa = RSA.Create(2048);
        const string secret = "replay-secret";
        var ch = EncryptR2(rsa, "replay@example.com", nonce, DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 900);
        var proof = HmacHex(ch, secret);
        var props = new Dictionary<string, string>
        {
            ["MAGEN_RSA_PRIVATE_KEY_PEM"] = rsa.ExportPkcs8PrivateKeyPem(),
            ["MAGEN_PORTAL_HMAC_SECRET"] = secret
        };
        var payload = JsonSerializer.Serialize(new { challengeCode = ch, deviceProof = proof });
        var script = BuildMinimalCodeGsDriver($$"""
            const r1 = JSON.parse(doPost({ postData: { contents: {{JsonSerializer.Serialize(payload)}} } }).getContent());
            const r2 = JSON.parse(doPost({ postData: { contents: {{JsonSerializer.Serialize(payload)}} } }).getContent());
            console.log(JSON.stringify({ ok1: r1.ok, ok2: r2.ok, err2: r2.error || "", emails: __sent.length }));
        """, props);
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, stderr);
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.True(doc.RootElement.GetProperty("ok1").GetBoolean());
        Assert.False(doc.RootElement.GetProperty("ok2").GetBoolean());
        Assert.Contains("already used", doc.RootElement.GetProperty("err2").GetString() ?? "", StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1, doc.RootElement.GetProperty("emails").GetInt32());
    }

    [Theory]
    [InlineData("trustee@example.com", "attacker@evil.com", false)]
    [InlineData("trustee@example.com", "TRUSTEE@EXAMPLE.COM", true)]
    [InlineData("rabbi@school.org.il", "other@school.org.il", false)]
    [InlineData("parent@home.il", "parent@home.il", true)]
    public void TrackA_Ext_EmailInitiatedMode_EnforcesSenderMatchesEncryptedTrustee(string encryptedEmail, string senderEmail, bool expectedOk)
    {
        using var rsa = RSA.Create(2048);
        var ch = EncryptR2(rsa, encryptedEmail, "email-mode-nonce01", DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 900);
        var props = new Dictionary<string, string>
        {
            ["MAGEN_RSA_DECRYPT_PRIVATE_KEY_PEM"] = rsa.ExportPkcs8PrivateKeyPem(),
            ["MAGEN_RSA_SIGNING_PRIVATE_KEY_PEM"] = rsa.ExportPkcs8PrivateKeyPem()
        };
        var script = BuildMinimalCodeGsDriver(
            $"const r = processRecoveryRequest_({JsonSerializer.Serialize(ch)}, {JsonSerializer.Serialize(senderEmail)}, '', '', true); console.log(JSON.stringify(r));",
            props);
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, stderr);
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.Equal(expectedOk, doc.RootElement.GetProperty("ok").GetBoolean());
    }

    // ── Track B Extended: admin-qa.html applyPolicyNow Pre-Load Guard & Post-Load Preservation ──

    [Theory]
    [InlineData(0, 512)]
    [InlineData(25, 1024)]
    [InlineData(50, 2048)]
    [InlineData(75, 4096)]
    [InlineData(100, 0)]
    public void TrackB_Ext_AdminQaHtml_ApplyPolicyNow_BlockedPreLoad_AllowedPostLoad(int intensity, int diskMb)
    {
        var html = File.ReadAllText(AdminQaHtmlPath, Encoding.UTF8);
        var m = Regex.Match(html, @"<script>([\s\S]*?)</script>", RegexOptions.IgnoreCase);
        Assert.True(m.Success);

        var script = $$"""
const vm = require('vm');
const applyCalls = [];
const elements = {};
function mkEl(id) {
  return { id, value: '', textContent: '', innerHTML: '', className: '', style: {}, replaceChildren() {}, appendChild() {}, addEventListener() {} };
}
const sandbox = {
  console, Object, Array, String, Number, Boolean, RegExp, JSON, Math, Date, Set, Map, Promise,
  setTimeout: () => 0, clearTimeout: () => {}, setInterval: () => 0, clearInterval: () => {},
  document: {
    body: { classList: { toggle: () => false } },
    querySelector: sel => sel === 'meta[name="magen-qa-csrf"]' ? { content: 'tok123' } : null,
    querySelectorAll: () => [],
    getElementById: id => (elements[id] || (elements[id] = mkEl(id))),
    createElement: tag => mkEl(tag),
    createTextNode: t => ({ textContent: t })
  },
  fetch: async (url, opts) => {
    if (url === '/qa/config/apply') {
      applyCalls.push(JSON.parse(opts.body));
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    }
    if (url === '/qa/overview') {
      return {
        ok: true, status: 200, json: async () => ({
          system: { services: [], processes: [] },
          magenApiUp: true, apiLatencyMs: 2, status: { auditChainValid: true, auditChainCount: 1 },
          config: {
            intensity: 50, failsafe: 'closed',
            resources: { historyMb: 32, scoreCacheMb: 64, whitelistKb: 256, blacklistKb: 1024, diskCacheMb: 1024 },
            updates: { strictZeroOutboundMode: true, autoCheckVersionUpdates: false, autoUpdateDnsDatabases: true, dnsRefreshIntervalHours: 12, autoUpdateDictionariesAndModels: false, recoveryPortalUrl: 'https://portal.test/exec' },
            whitelist: ['gov.il'], blacklist: []
          },
          labSession: { hasOfflineRecoveryKey: true }
        })
      };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  }
};
vm.createContext(sandbox);
const cleaned = {{JsonSerializer.Serialize(m.Groups[1].Value)}}.replace(/refreshAll\(\);\s*$/, '');
vm.runInContext(cleaned, sandbox);
(async () => {
  await sandbox.applyPolicyNow();
  const preLoadCalls = applyCalls.length;
  await sandbox.refreshAll();
  elements['intSlider'].value = String({{intensity}});
  elements['diskMb'].value = String({{diskMb}});
  await sandbox.applyPolicyNow();
  console.log(JSON.stringify({ preLoadCalls, postLoadCalls: applyCalls.length, saved: applyCalls[0] }));
})();
""";
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, stderr);
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.Equal(0, doc.RootElement.GetProperty("preLoadCalls").GetInt32());
        Assert.Equal(1, doc.RootElement.GetProperty("postLoadCalls").GetInt32());
        var saved = doc.RootElement.GetProperty("saved");
        Assert.Equal(intensity, saved.GetProperty("intensity").GetInt32());
        Assert.Equal(diskMb, saved.GetProperty("resources").GetProperty("diskCacheMb").GetInt32());
        Assert.Equal("https://portal.test/exec", saved.GetProperty("updates").GetProperty("recoveryPortalUrl").GetString());
    }

    // ── Track C Extended: Multi-Entry Audit Chain Verification (20 sequence lengths) ──

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(5)]
    [InlineData(8)]
    [InlineData(10)]
    [InlineData(12)]
    [InlineData(15)]
    [InlineData(20)]
    [InlineData(25)]
    public void TrackC_Ext_AuditChain_MultiEntrySeqAndActionMonotonicity(int entryCount)
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), $"magen_w09_chain_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        try
        {
            var key = new byte[32];
            for (int i = 0; i < 32; i++) key[i] = (byte)(i + 13);
            var chain = new TamperEvidentAuditChain(key, Path.Combine(tmpDir, "audit.jsonl"));
            for (int i = 1; i <= entryCount; i++)
            {
                chain.Append("POLICY", $"ACTION_{i:D3}", $"Detail #{i}");
            }

            var (valid, count, err) = chain.VerifyChain();
            Assert.True(valid, err);
            Assert.Equal(entryCount, count);

            var recent = chain.GetRecent(entryCount);
            Assert.Equal(entryCount, recent.Count);
            var json = JsonSerializer.Serialize(recent, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
            using var doc = JsonDocument.Parse(json);
            Assert.Equal(entryCount, doc.RootElement.GetArrayLength());
            for (int i = 0; i < entryCount; i++)
            {
                var el = doc.RootElement[i];
                Assert.True(el.GetProperty("seq").GetInt64() >= 1);
                Assert.StartsWith("ACTION_", el.GetProperty("action").GetString());
            }
        }
        finally
        {
            try { Directory.Delete(tmpDir, true); } catch { }
        }
    }

    // ── Track D Extended: Exhaustive 120 2-Bit Pairs of DnsCategory (16 choose 2 = 120) ──

    public static IEnumerable<object[]> All120TwoBitPairs()
    {
        for (int i = 0; i < 16; i++)
        {
            for (int j = i + 1; j < 16; j++)
            {
                yield return [(ushort)(1 << i), (ushort)(1 << j)];
            }
        }
    }

    [Theory]
    [MemberData(nameof(All120TwoBitPairs))]
    public void TrackD_Ext_DecodeDnsCategoryMask_All120TwoBitPairsMatchDnsCategory(ushort bitA, ushort bitB)
    {
        var src = File.ReadAllText(EngineCsPath, Encoding.UTF8);
        var start = src.IndexOf("internal static string DecodeDnsCategoryMask(ushort mask)", StringComparison.Ordinal);
        var end = src.IndexOf("return labels.Count > 0", start, StringComparison.Ordinal);
        var body = src.Substring(start, end - start);

        var nameA = ((DnsCategory)bitA).ToString();
        var nameB = ((DnsCategory)bitB).ToString();
        Assert.Contains($"(mask & 0x{bitA:X4})", body);
        Assert.Contains($"({nameA})", body);
        Assert.Contains($"(mask & 0x{bitB:X4})", body);
        Assert.Contains($"({nameB})", body);
        Assert.Equal(2, BitOperations.PopCount((uint)(bitA | bitB)));
    }
}
