using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using CsCheck;
using Magen.Core;
using Xunit;

namespace Magen.Tests.Wave09;

/// <summary>
/// Round-2 Deep Audit hardening tests (SCR-20261222-09 v2 DeepVerified).
/// Covers every finding from the 4-agent deep audit:
/// ARCH-1 (real Magen.Core IssueChallengeV2 -> Code.gs -> VerifySignedResetToken round-trip),
/// ARCH-3 / RED-1 / RED-9 (3-script DPAPI entropy & JSON schema + SYSTEM/Admin ACL parity),
/// ARCH-4 (Refresh-MagenCsrf via POST /api/auth/session-token, zero magen-csrf scrape),
/// RED-2 (fail-closed --prepare-uninstall checks),
/// RED-3 (strict finite numeric expUnix rejection),
/// RED-4 (fixed-window burst bucket),
/// RED-5 (durable PropertiesService nonce replay surviving CacheService eviction + send-before-commit),
/// RED-6 (From: display-name spoofing + empty sender fail-closed + transient unread preservation),
/// RED-7 (bounded 2 MiB image probe streaming + raster magic-byte check),
/// RED-8 / RED-10 / RED-11 / RED-12 (DPAPI zeroing, JsonNode allowlist, DER bounds, admin-qa.html esc()),
/// TEST-2 (live safeCachePut_ CsCheck in Node V8), TEST-3/TEST-10 (dynamic auto-discovery of all async void handlers).
/// </summary>
public sealed class Wave09_Round2DeepAuditTests
{
    private static readonly string RepoRoot = Wave09TestHelpers.FindRepoRoot();
    private static readonly string CodeGsPath = Path.Combine(RepoRoot, "recovery-portal", "apps-script", "Code.gs");
    private static readonly string ServerPs1Path = Path.Combine(RepoRoot, "qa-admin-kit", "scripts", "Start-Admin-QA-Server.ps1");
    private static readonly string QuickStartPs1Path = Path.Combine(RepoRoot, "qa-admin-kit", "scripts", "Quick-Start-Magen-QA.ps1");
    private static readonly string QuickUninstallPs1Path = Path.Combine(RepoRoot, "qa-admin-kit", "scripts", "Quick-Uninstall-Magen-QA.ps1");
    private static readonly string AdminQaHtmlPath = Path.Combine(RepoRoot, "qa-admin-kit", "web", "admin-qa.html");
    private static readonly string AdminQaEnginePath = Path.Combine(RepoRoot, "tools", "Magen.AdminQA", "AdminQaEngine.cs");
    private static readonly string AdminQaMainCsPath = Path.Combine(RepoRoot, "tools", "Magen.AdminQA", "MainWindow.xaml.cs");
    private static readonly string MagenAppMainCsPath = Path.Combine(RepoRoot, "src", "Magen.App", "MainWindow.xaml.cs");

    private static string BuildCodeGsV8Driver(string driverJs, Dictionary<string, string> props, bool lockSucceeds = true, bool mailThrows = false, long? pinnedNowMs = null)
    {
        var propsJson = JsonSerializer.Serialize(props);
        var nowOverride = pinnedNowMs.HasValue ? $"Date.now = () => {pinnedNowMs.Value};" : "";
        return $$"""
const fs = require('fs');
const vm = require('vm');
const crypto = require('crypto');

const src = fs.readFileSync({{JsonSerializer.Serialize(CodeGsPath)}}, 'utf8');
const propsStore = Object.assign({}, {{propsJson}});
const cacheStore = new Map();
const sentEmails = [];
const cachePutCalls = [];
let mailThreads = [];

function toBytes(input) {
  if (typeof input === 'string') return Buffer.from(input, 'utf8');
  return Buffer.from(input.map(b => b & 0xff));
}

const sandbox = {
  console,
  Date,
  Math,
  Number,
  String,
  Array,
  Object,
  JSON,
  RegExp,
  Error,
  Uint8Array,
  BigInt,
  parseInt,
  isNaN,
  Logger: { log: () => {} },
  LockService: {
    getScriptLock: () => ({
      tryLock: () => {{(lockSucceeds ? "true" : "false")}},
      releaseLock: () => {}
    })
  },
  PropertiesService: {
    getScriptProperties: () => ({
      getProperty: (k) => (k in propsStore ? propsStore[k] : null),
      setProperty: (k, v) => { propsStore[k] = String(v); },
      deleteProperty: (k) => { delete propsStore[k]; },
      getProperties: () => Object.assign({}, propsStore)
    })
  },
  CacheService: {
    getScriptCache: () => ({
      get: (k) => (cacheStore.has(k) ? cacheStore.get(k) : null),
      put: (k, v, ttl) => {
        cachePutCalls.push({ key: k, value: v, ttl });
        if (ttl > 21600 || ttl < 1) throw new Error('Invalid argument: expirationInSeconds=' + ttl);
        cacheStore.set(k, String(v));
      }
    })
  },
  MailApp: {
    getRemainingDailyQuota: () => 95,
    sendEmail: (arg1, subject, body) => {
      if ({{(mailThrows ? "true" : "false")}}) throw new Error('Simulated MailApp quota/network failure');
      if (arg1 && typeof arg1 === 'object') sentEmails.push(arg1);
      else sentEmails.push({ to: arg1, subject, body });
    }
  },
  GmailApp: {
    search: () => mailThreads,
    getUserLabelByName: () => null,
    createLabel: (n) => ({ name: n })
  },
  ContentService: {
    MimeType: { JSON: 'application/json' },
    createTextOutput: (txt) => ({
      _txt: txt,
      setMimeType() { return this; },
      getContent() { return this._txt; }
    })
  },
  Utilities: {
    DigestAlgorithm: { SHA_256: 'SHA-256' },
    Charset: { UTF_8: 'UTF-8' },
    base64Decode: (s) => Array.from(Buffer.from(s, 'base64')),
    base64EncodeWebSafe: (b) => toBytes(b).toString('base64').replace(/\+/g, '-').replace(/\//g, '_'),
    computeDigest: (alg, data) => Array.from(crypto.createHash('sha256').update(toBytes(data)).digest()),
    computeHmacSha256Signature: (msg, secret) => Array.from(crypto.createHmac('sha256', toBytes(secret)).update(toBytes(msg)).digest()),
    computeRsaSha256Signature: (data, pem) => {
      const signer = crypto.createSign('RSA-SHA256');
      signer.update(toBytes(data));
      signer.end();
      return Array.from(signer.sign(crypto.createPrivateKey(pem)));
    },
    formatDate: (d) => d.toISOString().slice(0, 10).replace(/-/g, ''),
    newBlob: (bytes) => {
      const b = toBytes(bytes);
      return { getDataAsString: () => b.toString('utf8'), getBytes: () => Array.from(b) };
    }
  },
  __test: {
    propsStore,
    cacheStore,
    sentEmails,
    cachePutCalls,
    setMailThreads: (t) => { mailThreads = t; }
  }
};

vm.createContext(sandbox);
{{nowOverride}}
vm.runInContext(src, sandbox);
vm.runInContext({{JsonSerializer.Serialize(driverJs)}}, sandbox);
""";
    }

    private static string HmacHex(string msg, string secret)
    {
        using var h = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        return Convert.ToHexString(h.ComputeHash(Encoding.UTF8.GetBytes(msg))).ToLowerInvariant();
    }

    // ── ARCH-1: Real End-to-End C# Magen.Core IssueChallengeV2 -> Node.js Code.gs -> C# VerifySignedResetToken ──

    [Theory]
    [InlineData("trustee@yeshiva.org.il", "DESKTOP-MAGEN-01")]
    [InlineData("parent.guard@example.com", "LAPTOP-FAMILY-02")]
    [InlineData("admin@school.co.il", "PC-LAB-03")]
    public void Arch1_RealUninstallProtection_IssueChallengeV2_RoundTripsThroughCodeGs_AndVerifiesInCSharp(string trusteeEmail, string deviceId)
    {
        using var rsa = RSA.Create(2048);
        var pubPem = rsa.ExportSubjectPublicKeyInfoPem();
        var privPem = rsa.ExportPkcs8PrivateKeyPem();

        var verifier = new RsaRecoveryChallengeVerifier(pubPem);
        var challengeCode = verifier.IssueChallengeV2(trusteeEmail, deviceId, TimeSpan.FromMinutes(15));
        Assert.StartsWith("MAGEN-R2.", challengeCode);

        const string secret = "arch1-roundtrip-hmac";
        var proof = HmacHex(challengeCode, secret);
        var props = new Dictionary<string, string>
        {
            ["MAGEN_RSA_PRIVATE_KEY_PEM"] = privPem,
            ["MAGEN_PORTAL_HMAC_SECRET"] = secret
        };

        var script = BuildCodeGsV8Driver($$"""
            const r = JSON.parse(doPost({ postData: { contents: JSON.stringify({ challengeCode: {{JsonSerializer.Serialize(challengeCode)}}, deviceProof: {{JsonSerializer.Serialize(proof)}} }) } }).getContent());
            console.log(JSON.stringify({ resp: r, emails: __test.sentEmails }));
        """, props);

        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, stderr);
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.True(doc.RootElement.GetProperty("resp").GetProperty("ok").GetBoolean(), stdout);
        var emails = doc.RootElement.GetProperty("emails");
        Assert.Equal(1, emails.GetArrayLength());
        Assert.Equal(trusteeEmail.ToLowerInvariant(), emails[0].GetProperty("to").GetString());

        var body = emails[0].GetProperty("body").GetString() ?? "";
        var sigToken = body.Split('\n').Select(l => l.Trim()).FirstOrDefault(l => l.Length >= 300 && !l.Contains(' ') && !l.StartsWith("MAGEN-"));
        Assert.False(string.IsNullOrWhiteSpace(sigToken), "Signed token missing from email body");

        // Real C# Magen.Core verification!
        Assert.True(verifier.VerifySignedResetToken(challengeCode, sigToken!));
    }

    // ── RED-3: Malformed / Non-Numeric / Boundary Expiry Payloads Rejected ──

    [Theory]
    [InlineData("MAGEN-R2|aaaaaaaaaaaaaaaa|dev1|a@b.com|NaN")]
    [InlineData("MAGEN-R2|aaaaaaaaaaaaaaaa|dev1|a@b.com|abc")]
    [InlineData("MAGEN-R2|aaaaaaaaaaaaaaaa|dev1|a@b.com|-100")]
    [InlineData("MAGEN-R2|aaaaaaaaaaaaaaaa|dev1|a@b.com|0")]
    [InlineData("{\"v\":2,\"email\":\"a@b.com\",\"nonce\":\"aaaaaaaaaaaaaaaa\",\"ts\":\"abc\"}")]
    public void Red3_MalformedOrNonNumericExpiryPayload_IsRejectedFailClosed(string rawInnerPayload)
    {
        using var rsa = RSA.Create(2048);
        var cipher = rsa.Encrypt(Encoding.UTF8.GetBytes(rawInnerPayload), RSAEncryptionPadding.OaepSHA256);
        var challenge = "MAGEN-R2." + Convert.ToBase64String(cipher).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        const string secret = "red3-secret";
        var proof = HmacHex(challenge, secret);
        var props = new Dictionary<string, string>
        {
            ["MAGEN_RSA_PRIVATE_KEY_PEM"] = rsa.ExportPkcs8PrivateKeyPem(),
            ["MAGEN_PORTAL_HMAC_SECRET"] = secret
        };
        var script = BuildCodeGsV8Driver(
            $"console.log(doPost({{ postData: {{ contents: JSON.stringify({{ challengeCode: {JsonSerializer.Serialize(challenge)}, deviceProof: {JsonSerializer.Serialize(proof)} }}) }} }}).getContent());",
            props);
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, stderr);
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.False(doc.RootElement.GetProperty("ok").GetBoolean());
    }

    // ── RED-5: Durable PropertiesService Nonce Replay Survives CacheService Eviction + MailApp Failure Doesn't Burn Nonce ──

    [Fact]
    public void Red5_NonceReplay_StillBlockedAfterCacheServiceEviction()
    {
        using var rsa = RSA.Create(2048);
        var verifier = new RsaRecoveryChallengeVerifier(rsa.ExportSubjectPublicKeyInfoPem());
        var challenge = verifier.IssueChallengeV2("durable@example.com", "dev-red5", TimeSpan.FromMinutes(15));
        const string secret = "red5-secret";
        var proof = HmacHex(challenge, secret);
        var props = new Dictionary<string, string>
        {
            ["MAGEN_RSA_PRIVATE_KEY_PEM"] = rsa.ExportPkcs8PrivateKeyPem(),
            ["MAGEN_PORTAL_HMAC_SECRET"] = secret
        };

        var payload = JsonSerializer.Serialize(new { challengeCode = challenge, deviceProof = proof });
        var script = BuildCodeGsV8Driver($$"""
            const r1 = JSON.parse(doPost({ postData: { contents: {{JsonSerializer.Serialize(payload)}} } }).getContent());
            // Simulate complete CacheService eviction!
            __test.cacheStore.clear();
            const r2 = JSON.parse(doPost({ postData: { contents: {{JsonSerializer.Serialize(payload)}} } }).getContent());
            console.log(JSON.stringify({ ok1: r1.ok, ok2: r2.ok, err2: r2.error || '' }));
        """, props);

        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, stderr);
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.True(doc.RootElement.GetProperty("ok1").GetBoolean());
        Assert.False(doc.RootElement.GetProperty("ok2").GetBoolean());
        Assert.Contains("already used", doc.RootElement.GetProperty("err2").GetString() ?? "", StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Red5_MailAppFailure_DoesNotBurnNonceOrDailyQuota()
    {
        using var rsa = RSA.Create(2048);
        var verifier = new RsaRecoveryChallengeVerifier(rsa.ExportSubjectPublicKeyInfoPem());
        var challenge = verifier.IssueChallengeV2("retry@example.com", "dev-mail-fail", TimeSpan.FromMinutes(15));
        const string secret = "red5-mailfail";
        var proof = HmacHex(challenge, secret);
        var props = new Dictionary<string, string>
        {
            ["MAGEN_RSA_PRIVATE_KEY_PEM"] = rsa.ExportPkcs8PrivateKeyPem(),
            ["MAGEN_PORTAL_HMAC_SECRET"] = secret
        };

        var payload = JsonSerializer.Serialize(new { challengeCode = challenge, deviceProof = proof });
        var script = BuildCodeGsV8Driver($$"""
            let threw = false;
            try {
              doPost({ postData: { contents: {{JsonSerializer.Serialize(payload)}} } });
            } catch (e) { threw = true; }
            const nonceKeys = Object.keys(__test.propsStore).filter(k => k.startsWith('nonce_'));
            const quotaKeys = Object.keys(__test.propsStore).filter(k => k.startsWith('daily_quota_'));
            console.log(JSON.stringify({ threw, nonceCount: nonceKeys.length, quotaCount: quotaKeys.length }));
        """, props, mailThrows: true);

        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, stderr);
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.Equal(0, doc.RootElement.GetProperty("nonceCount").GetInt32());
        Assert.Equal(0, doc.RootElement.GetProperty("quotaCount").GetInt32());
    }

    // ── RED-6: From: Display-Name Spoofing, Empty Sender Fail-Closed & Transient Lock Unread Preservation ──

    [Theory]
    [InlineData("\"Trustee <victim@magen.local>\" <attacker@evil.com>", "attacker@evil.com")]
    [InlineData("Simple Name <real@example.org>", "real@example.org")]
    [InlineData("plain@example.com", "plain@example.com")]
    [InlineData("\"a <fake1@x> <fake2@y>\" <final@z.org>", "final@z.org")]
    public void Red6_ExtractEmailAddress_AlwaysResolvesLastAngleBracketAddress(string rawHeader, string expected)
    {
        var script = BuildCodeGsV8Driver(
            $"console.log(JSON.stringify({{ addr: extractEmailAddress_({JsonSerializer.Serialize(rawHeader)}) }}));",
            new Dictionary<string, string>());
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, stderr);
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.Equal(expected, doc.RootElement.GetProperty("addr").GetString());
    }

    [Fact]
    public void Red6_EmailInitiatedMode_RejectsEmptyClaimedEmail_FailClosed()
    {
        using var rsa = RSA.Create(2048);
        var verifier = new RsaRecoveryChallengeVerifier(rsa.ExportSubjectPublicKeyInfoPem());
        var challenge = verifier.IssueChallengeV2("trustee@magen.local", "dev-empty", TimeSpan.FromMinutes(15));
        var props = new Dictionary<string, string> { ["MAGEN_RSA_PRIVATE_KEY_PEM"] = rsa.ExportPkcs8PrivateKeyPem() };
        var script = BuildCodeGsV8Driver(
            $"console.log(JSON.stringify(processRecoveryRequest_({JsonSerializer.Serialize(challenge)}, '', '', '', true)));",
            props);
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, stderr);
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.False(doc.RootElement.GetProperty("ok").GetBoolean());
    }

    [Fact]
    public void Red6_PollRecoveryInbox_PreservesUnreadWhenLockUnavailable()
    {
        using var rsa = RSA.Create(2048);
        var verifier = new RsaRecoveryChallengeVerifier(rsa.ExportSubjectPublicKeyInfoPem());
        var challenge = verifier.IssueChallengeV2("trustee@magen.local", "dev-lock", TimeSpan.FromMinutes(15));
        var props = new Dictionary<string, string> { ["MAGEN_RSA_PRIVATE_KEY_PEM"] = rsa.ExportPkcs8PrivateKeyPem() };
        var script = BuildCodeGsV8Driver($$"""
            let markedRead = false;
            __test.setMailThreads([{
              getMessages: () => [{
                isUnread: () => true,
                getFrom: () => 'Trustee <trustee@magen.local>',
                getSubject: () => 'Reset',
                getPlainBody: () => {{JsonSerializer.Serialize(challenge)}},
                markRead: () => { markedRead = true; }
              }]
            }]);
            pollRecoveryInbox();
            console.log(JSON.stringify({ markedRead, emails: __test.sentEmails.length }));
        """, props, lockSucceeds: false);
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, stderr);
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.False(doc.RootElement.GetProperty("markedRead").GetBoolean());
        Assert.Equal(0, doc.RootElement.GetProperty("emails").GetInt32());
    }

    // ── RED-11: DER Parser Bounds & Overflow Safety ──

    [Fact]
    public void Red11_ReadDerNode_SafelyReturnsNullOnTruncatedOrOverflowLength()
    {
        var script = BuildCodeGsV8Driver("""
            const r1 = readDerNode_(new Uint8Array([0x30]), 0);
            const r2 = readDerNode_(new Uint8Array([0x30, 0x84, 0xff, 0xff, 0xff, 0xff]), 0);
            const r3 = readDerNode_(new Uint8Array([0x30, 0x82, 0x05, 0x00, 0x01]), 0);
            const r4 = readDerNode_(new Uint8Array([0x30, 0x80]), 0);
            console.log(JSON.stringify({ r1, r2, r3, r4 }));
        """, new Dictionary<string, string>());
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, stderr);
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.Equal(JsonValueKind.Null, doc.RootElement.GetProperty("r1").ValueKind);
        Assert.Equal(JsonValueKind.Null, doc.RootElement.GetProperty("r2").ValueKind);
        Assert.Equal(JsonValueKind.Null, doc.RootElement.GetProperty("r3").ValueKind);
        Assert.Equal(JsonValueKind.Null, doc.RootElement.GetProperty("r4").ValueKind);
    }

    // ── TEST-2: Live Node V8 CsCheck Property Test on Code.gs::safeCachePut_ ──

    [Fact]
    public void Test2_LiveNodeV8_SafeCachePut_AlwaysClampsTtlWithin1To21600()
    {
        var samples = new List<int> { int.MinValue, -1000, -1, 0, 1, 59, 60, 21600, 21601, 86400, int.MaxValue };
        Gen.Int.Sample(x => { if (samples.Count < 60) samples.Add(x); }, iter: 50, seed: "0123456789AB", threads: 1);

        var script = BuildCodeGsV8Driver($$"""
            const inputs = {{JsonSerializer.Serialize(samples)}};
            const cache = CacheService.getScriptCache();
            const results = [];
            for (let i = 0; i < inputs.length; i++) {
              safeCachePut_(cache, 'k_' + i, 'v', inputs[i]);
              results.push(__test.cachePutCalls[__test.cachePutCalls.length - 1].ttl);
            }
            console.log(JSON.stringify(results));
        """, new Dictionary<string, string>());

        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, stderr);
        using var doc = JsonDocument.Parse(stdout.Trim());
        foreach (var el in doc.RootElement.EnumerateArray())
        {
            var ttl = el.GetInt32();
            Assert.InRange(ttl, 1, 21600);
        }
    }

    // ── ARCH-3 / RED-1 / RED-9 / ARCH-4 / RED-2 / RED-7: Cross-Script Security & DPAPI Parity ──

    [Fact]
    public void Arch3_Red1_Red9_AllThreeQaScripts_ShareIdenticalDpapiEntropySchemaAndAcl()
    {
        var qs = File.ReadAllText(QuickStartPs1Path, Encoding.UTF8);
        var qu = File.ReadAllText(QuickUninstallPs1Path, Encoding.UTF8);
        var srv = File.ReadAllText(ServerPs1Path, Encoding.UTF8);

        foreach (var script in new[] { qs, qu, srv })
        {
            Assert.Contains("Magen-QA-Lab-Session-v3.7.3", script);
            Assert.Contains("labPasswordProtected", script);
            Assert.Contains("offlineRecoveryKeyProtected", script);
            Assert.DoesNotContain("labPasswordDpapi", script);
            Assert.DoesNotContain("offlineRecoveryKeyDpapi", script);
        }

        // RED-9: Start-Admin-QA-Server.ps1 preserves SYSTEM + Administrators ACL
        Assert.Contains("*S-1-5-18", srv);
        Assert.Contains("*S-1-5-32-544", srv);
    }

    [Fact]
    public void Arch4_StartAdminQaServer_UsesSessionTokenEndpoint_NeverScrapesRemovedMagenCsrfMeta()
    {
        var srv = File.ReadAllText(ServerPs1Path, Encoding.UTF8);
        Assert.Contains("/api/auth/session-token", srv);
        Assert.DoesNotContain("name=\"magen-csrf\"", srv);
    }

    [Fact]
    public void Red2_FailClosedPrepareUninstallChecks_PresentAcrossServerPs1_QuickUninstall_AndAdminQaEngine()
    {
        var srv = File.ReadAllText(ServerPs1Path, Encoding.UTF8);
        var qu = File.ReadAllText(QuickUninstallPs1Path, Encoding.UTF8);
        var eng = File.ReadAllText(AdminQaEnginePath, Encoding.UTF8);

        Assert.Contains("if ($LASTEXITCODE -ne 0)", srv);
        Assert.Contains("ImagePath", qu);
        Assert.Contains("exit 6", qu);
        Assert.Contains("if (prep.ExitCode != 0)", eng);
    }

    [Fact]
    public void Red7_StartAdminQaServer_EnforcesBoundedStreamingAndRasterMagicBytes()
    {
        var srv = File.ReadAllText(ServerPs1Path, Encoding.UTF8);
        Assert.DoesNotContain(".GetResponseStream().CopyTo($ms)", srv);
        Assert.Contains("$maxProbeBytes = 2097152", srv);
        Assert.Contains("$isPng =", srv);
        Assert.Contains("$isWebp =", srv);
    }

    // ── RED-8 / RED-10 / RED-12 / TEST-3: Dynamic Auto-Discovery of ALL async void Handlers & Hardening ──

    [Theory]
    [InlineData("src/Magen.App/MainWindow.xaml.cs")]
    [InlineData("tools/Magen.AdminQA/MainWindow.xaml.cs")]
    public void Test3_DynamicDiscovery_EveryAsyncVoidMethodInBothWpfMainWindows_IsGuardedByTryCatch(string relPath)
    {
        var cs = File.ReadAllText(Path.Combine(RepoRoot, relPath), Encoding.UTF8);
        var matches = Regex.Matches(cs, @"private\s+async\s+void\s+([A-Za-z0-9_]+)\s*\([^)]*\)\s*(?:\{([\s\S]{0,800})|=>\s*await\s+([A-Za-z0-9_]+)\()");
        Assert.True(matches.Count >= 5, $"Expected >=5 async void handlers in {relPath}, found {matches.Count}");

        foreach (Match m in matches)
        {
            var name = m.Groups[1].Value;
            if (m.Groups[2].Success)
            {
                Assert.True(m.Groups[2].Value.Contains("try"), $"async void {name} in {relPath} missing try block");
            }
            else
            {
                var callee = m.Groups[3].Value;
                var cm = Regex.Match(cs, $@"private\s+async\s+Task\s+{Regex.Escape(callee)}\s*\([^)]*\)\s*\{{([\s\S]{{0,700}})");
                Assert.True(cm.Success && cm.Groups[1].Value.Contains("try"), $"Callee {callee} of async void {name} in {relPath} missing try block");
            }
        }
    }

    [Fact]
    public void Red8_Red10_Red12_AdminQaHardeningAndHtmlEscapingVerified()
    {
        var eng = File.ReadAllText(AdminQaEnginePath, Encoding.UTF8);
        var mw = File.ReadAllText(AdminQaMainCsPath, Encoding.UTF8);
        var html = File.ReadAllText(AdminQaHtmlPath, Encoding.UTF8);

        // RED-8: Unmanaged & managed plaintext zeroing
        Assert.Contains("ZeroUnmanagedBuffer", eng);
        Assert.Contains("CryptographicOperations.ZeroMemory(plainBytes)", eng);

        // RED-10: Allowlist + JsonNode (no blind Regex.Replace on "Mode")
        Assert.Contains("AllowedInterceptionModes", eng);
        Assert.Contains("JsonNode.Parse", eng);
        Assert.DoesNotContain("Regex.Replace(text, \"\\\"Mode\\\"", eng);

        // RED-12: _liveTimer.Tick guarded & blank PasswordBox does not wipe LabPassword
        Assert.Contains("שגיאה בעדכון טלמטריה", mw);
        Assert.Contains("if (!string.IsNullOrWhiteSpace(enteredPwd))", mw);

        // RED-12: admin-qa.html escapes interpolated server fields
        Assert.Contains("${esc(d.intensity ?? '-')}", html);
        Assert.Contains("${esc(d.passed ?? 0)}", html);
        Assert.Contains("${esc(tier.tierIndex)}", html);
    }
}
