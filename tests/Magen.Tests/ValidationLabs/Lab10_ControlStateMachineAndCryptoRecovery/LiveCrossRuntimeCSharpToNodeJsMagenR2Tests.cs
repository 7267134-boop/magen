namespace Magen.Tests.ValidationLabs.Lab10_ControlStateMachineAndCryptoRecovery;

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Magen.Core;
using Xunit;

/// <summary>
/// Lab 10 Suite 1 (81 live cross-runtime tests):
/// Executes the REAL recovery-portal/apps-script/Code.gs verbatim inside Node.js V8
/// against Magen.Core's RsaRecoveryChallengeVerifier (UninstallProtection.cs).
/// </summary>
public sealed class LiveCrossRuntimeCSharpToNodeJsMagenR2Tests : IDisposable
{
    private readonly CodeGsNodeV8Session _v8;
    private readonly RSA _rsa2048;
    private readonly string _pub2048Pem;
    private readonly string _priv2048Pkcs8Pem;
    private readonly string _priv2048Pkcs1Pem;

    public LiveCrossRuntimeCSharpToNodeJsMagenR2Tests()
    {
        var codeGsPath = Path.Combine(Lab10TestHelpers.FindRepoRoot(), "recovery-portal", "apps-script", "Code.gs");
        Assert.True(File.Exists(codeGsPath), $"Code.gs not found at {codeGsPath}");
        _v8 = new CodeGsNodeV8Session(codeGsPath);

        _rsa2048 = RSA.Create(2048);
        _pub2048Pem = _rsa2048.ExportSubjectPublicKeyInfoPem();
        _priv2048Pkcs8Pem = _rsa2048.ExportPkcs8PrivateKeyPem();
        _priv2048Pkcs1Pem = _rsa2048.ExportRSAPrivateKeyPem();
    }

    public void Dispose()
    {
        _v8.Dispose();
        _rsa2048.Dispose();
    }

    private void ResetV8(string? privPem = null, string? hmacSecret = null, int remainingQuota = 95, int dailyCount = 0, bool lockAvailable = true)
    {
        using var r = _v8.ExecuteCommand(new
        {
            op = "reset",
            privateKeyPem = privPem ?? _priv2048Pkcs8Pem,
            hmacSecret,
            remainingQuota,
            dailyCount,
            lockAvailable
        });
        Assert.True(r.RootElement.GetProperty("ok").GetBoolean());
    }

    private static string ExtractTokenFromHebrewEmail(string emailBody)
    {
        var lines = emailBody.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (var line in lines)
        {
            if (line.Length >= 300 && line.All(c => char.IsLetterOrDigit(c) || c == '-' || c == '_'))
                return line;
        }
        throw new InvalidOperationException($"Could not extract base64url reset token from email body:\n{emailBody}");
    }

    private static string SealRawV2(RSA rsa, string innerPayload)
    {
        var cipher = rsa.Encrypt(Encoding.UTF8.GetBytes(innerPayload), RSAEncryptionPadding.OaepSHA256);
        var b64url = Convert.ToBase64String(cipher).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return "MAGEN-R2." + b64url;
    }

    private static string ComputeHmacHex(string msg, string secret)
    {
        var mac = HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes(msg));
        return Convert.ToHexString(mac).ToLowerInvariant();
    }

    // ── 1. End-to-End Cross-Runtime C# Encrypt -> Node.js Code.gs Decrypt & Sign -> C# Verify ──

    [Theory]
    [InlineData("trustee@family.co.il", "DESKTOP-HOME-01", false)]
    [InlineData("parent.guardian@gmail.com", "LAPTOP-KIDS-02", true)]
    [InlineData("RAV.TRUSTEE@YESHIVA.ORG.IL", "WORKSTATION-03", false)]
    [InlineData("  spaced.trustee@example.org  ", "PC-04", true)]
    [InlineData("plus+tag@sub.domain.co.il", "DEV-05", false)]
    public void E2E_CSharp_To_NodeV8_CodeGs_To_CSharp_Verify_Succeeds_Pkcs8_And_Pkcs1(
        string trusteeEmail, string deviceId, bool usePkcs1Pem)
    {
        ResetV8(usePkcs1Pem ? _priv2048Pkcs1Pem : _priv2048Pkcs8Pem);
        var verifier = new RsaRecoveryChallengeVerifier(_pub2048Pem);
        var challenge = verifier.IssueChallengeV2(trusteeEmail, deviceId);

        using var postRes = _v8.ExecuteCommand(new
        {
            op = "doPost",
            rawBody = JsonSerializer.Serialize(new { challengeCode = challenge })
        });

        var resp = postRes.RootElement.GetProperty("response");
        Assert.True(resp.GetProperty("ok").GetBoolean(), resp.ToString());
        Assert.False(resp.TryGetProperty("verifiedTrusteeEmail", out _), "doPost must never leak trusteeEmail");
        Assert.False(resp.ToString().Contains(DpapiMachineSecretStore.NormalizeEmail(trusteeEmail), StringComparison.OrdinalIgnoreCase));

        var emails = postRes.RootElement.GetProperty("sentEmails");
        Assert.Equal(1, emails.GetArrayLength());
        var sent = emails[0];
        Assert.Equal(DpapiMachineSecretStore.NormalizeEmail(trusteeEmail), sent.GetProperty("to").GetString());

        var token = ExtractTokenFromHebrewEmail(sent.GetProperty("body").GetString()!);
        var emailHash = DpapiMachineSecretStore.HashEmailHex(trusteeEmail);
        Assert.True(verifier.VerifySignedResetToken(challenge, token, emailHash));
    }

    [Theory]
    [InlineData(2048)]
    [InlineData(3072)]
    [InlineData(4096)]
    public void E2E_Supports_2048_3072_4096_Bit_Rsa_Keys_With_Crt_Acceleration(int keyBits)
    {
        using var rsa = RSA.Create(keyBits);
        var pubPem = rsa.ExportSubjectPublicKeyInfoPem();
        var privPem = rsa.ExportPkcs8PrivateKeyPem();

        ResetV8(privPem);
        var verifier = new RsaRecoveryChallengeVerifier(pubPem);
        var challenge = verifier.IssueChallengeV2($"trustee{keyBits}@magen.il", $"HOST-{keyBits}");

        using var res = _v8.ExecuteCommand(new
        {
            op = "doPost",
            rawBody = JsonSerializer.Serialize(new { challengeCode = challenge })
        });

        Assert.True(res.RootElement.GetProperty("response").GetProperty("ok").GetBoolean());
        var emails = res.RootElement.GetProperty("sentEmails");
        Assert.Equal(1, emails.GetArrayLength());
        var token = ExtractTokenFromHebrewEmail(emails[0].GetProperty("body").GetString()!);
        Assert.True(verifier.VerifySignedResetToken(challenge, token, DpapiMachineSecretStore.HashEmailHex($"trustee{keyBits}@magen.il")));
    }

    // ── 2. Anti-Signing-Oracle: Attacker-Supplied req.email MUST Be 100% Ignored ──

    [Theory]
    [InlineData("attacker@evil.com")]
    [InlineData("ATTACKEr@EVIL.ORG")]
    [InlineData("victim@family.il, attacker@evil.com")]
    [InlineData("attacker@evil.com\r\nBcc: shadow@evil.com")]
    [InlineData("admin@localhost")]
    [InlineData("")]
    [InlineData("not-an-email")]
    [InlineData("trustee@family.il.evil.com")]
    [InlineData("   attacker@dark.net   ")]
    [InlineData("null")]
    public void DoPost_AttackerSuppliedEmail_NeverReceivesToken_OnlySealedTrusteeDoes(string attackerEmail)
    {
        const string realTrustee = "sealed.trustee@family.co.il";
        ResetV8();
        var verifier = new RsaRecoveryChallengeVerifier(_pub2048Pem);
        var challenge = verifier.IssueChallengeV2(realTrustee, "WIN11-MAIN");

        using var res = _v8.ExecuteCommand(new
        {
            op = "doPost",
            rawBody = JsonSerializer.Serialize(new { challengeCode = challenge, email = attackerEmail })
        });

        Assert.True(res.RootElement.GetProperty("response").GetProperty("ok").GetBoolean());
        var emails = res.RootElement.GetProperty("sentEmails");
        Assert.Equal(1, emails.GetArrayLength());
        var recipient = emails[0].GetProperty("to").GetString()!;
        Assert.Equal(realTrustee, recipient);
        Assert.NotEqual(attackerEmail.Trim().ToLowerInvariant(), recipient);
    }

    // ── 3. V8 BigInt CRT Decryption Performance Telemetry (< 150ms per op) ──

    [Fact]
    public void V8_BigInt_Crt_Decryption_Latency_Is_Fast_And_Uses_Crt()
    {
        ResetV8();
        var plain = "MAGEN-R2|abcdefghijklmnop|HOST-PERF|trustee@perf.il|1900000000";
        var cipher = _rsa2048.Encrypt(Encoding.UTF8.GetBytes(plain), RSAEncryptionPadding.OaepSHA256);
        var cipherB64 = Convert.ToBase64String(cipher);

        var samples = new List<double>();
        for (int i = 0; i < 10; i++)
        {
            using var res = _v8.ExecuteCommand(new
            {
                op = "decryptDirect",
                cipherBase64 = cipherB64,
                privateKeyPem = _priv2048Pkcs8Pem
            });
            Assert.True(res.RootElement.GetProperty("useCrt").GetBoolean());
            Assert.Equal(256, res.RootElement.GetProperty("modulusBytes").GetInt32());
            Assert.Equal(plain, res.RootElement.GetProperty("decryptedText").GetString());
            samples.Add(res.RootElement.GetProperty("elapsedMs").GetDouble());
        }

        samples.Sort();
        var medianMs = samples[samples.Count / 2];
        Assert.True(medianMs < 150.0, $"Expected V8 BigInt CRT decrypt median < 150ms, got {medianMs:F2}ms");
    }

    // ── 4. OAEP Ciphertext Bit-Flip, Truncation, Oversize & Wrong-Key Rejection ──

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(15)]
    [InlineData(32)]
    [InlineData(64)]
    [InlineData(127)]
    [InlineData(192)]
    [InlineData(254)]
    [InlineData(255)]
    public void Oaep_SingleBitFlip_AtAnyByteOffset_Rejected_ZeroEmailsSent(int byteIndex)
    {
        ResetV8();
        var verifier = new RsaRecoveryChallengeVerifier(_pub2048Pem);
        var challenge = verifier.IssueChallengeV2("trustee@family.il", "HOST-FLIP");
        var b64url = challenge["MAGEN-R2.".Length..];
        var std = b64url.Replace('-', '+').Replace('_', '/');
        std += new string('=', (4 - std.Length % 4) % 4);
        var bytes = Convert.FromBase64String(std);

        bytes[byteIndex] ^= 0x01;
        var tampered = "MAGEN-R2." + Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        using var res = _v8.ExecuteCommand(new
        {
            op = "doPost",
            rawBody = JsonSerializer.Serialize(new { challengeCode = tampered })
        });

        Assert.False(res.RootElement.GetProperty("response").GetProperty("ok").GetBoolean());
        Assert.Equal(0, res.RootElement.GetProperty("sentEmails").GetArrayLength());
    }

    [Fact]
    public void Oaep_EncryptedWithWrongPublicKey_Rejected_ZeroEmailsSent()
    {
        ResetV8();
        using var rogueRsa = RSA.Create(2048);
        var rogueVerifier = new RsaRecoveryChallengeVerifier(rogueRsa.ExportSubjectPublicKeyInfoPem());
        var rogueChallenge = rogueVerifier.IssueChallengeV2("trustee@family.il", "HOST-ROGUE");

        using var res = _v8.ExecuteCommand(new
        {
            op = "doPost",
            rawBody = JsonSerializer.Serialize(new { challengeCode = rogueChallenge })
        });

        Assert.False(res.RootElement.GetProperty("response").GetProperty("ok").GetBoolean());
        Assert.Equal(0, res.RootElement.GetProperty("sentEmails").GetArrayLength());
    }

    [Theory]
    [InlineData("")]
    [InlineData("MAGEN-R2.")]
    [InlineData("MAGEN-R2.shortbase64")]
    [InlineData("MAGEN-R2.!!!invalid-chars!!!")]
    [InlineData("MAGEN-R3.unknownprotocol")]
    [InlineData("RANDOM-TOKEN-123456")]
    public void DoPost_MalformedChallengeFormats_RejectedCleanly(string badChallenge)
    {
        ResetV8();
        using var res = _v8.ExecuteCommand(new
        {
            op = "doPost",
            rawBody = JsonSerializer.Serialize(new { challengeCode = badChallenge })
        });

        Assert.False(res.RootElement.GetProperty("response").GetProperty("ok").GetBoolean());
        Assert.Equal(0, res.RootElement.GetProperty("sentEmails").GetArrayLength());
    }

    [Fact]
    public void DoPost_InvalidJsonBody_ReturnsGracefulError()
    {
        ResetV8();
        using var res = _v8.ExecuteCommand(new { op = "doPost", rawBody = "{not-valid-json" });
        Assert.False(res.RootElement.GetProperty("response").GetProperty("ok").GetBoolean());
        Assert.Equal(0, res.RootElement.GetProperty("sentEmails").GetArrayLength());
    }

    // ── 5. Expiry (expUnix) & Malformed Inner Payload Validation ──

    [Theory]
    [InlineData(-3600)]
    [InlineData(-60)]
    [InlineData(-1)]
    [InlineData(0)]
    [InlineData(1205)]
    [InlineData(86400)]
    public void DoPost_ExpiredOrExcessiveTtl_Rejected_By_CodeGs(long offsetSeconds)
    {
        ResetV8();
        var exp = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + offsetSeconds;
        var nonce = "ValidNonce1234567890";
        var challenge = SealRawV2(_rsa2048, $"MAGEN-R2|{nonce}|HOST-EXP|trustee@family.il|{exp}");

        using var res = _v8.ExecuteCommand(new
        {
            op = "doPost",
            rawBody = JsonSerializer.Serialize(new { challengeCode = challenge })
        });

        Assert.False(res.RootElement.GetProperty("response").GetProperty("ok").GetBoolean());
        Assert.Equal(0, res.RootElement.GetProperty("sentEmails").GetArrayLength());
    }

    [Theory]
    [InlineData("MAGEN-R2|short|HOST|trustee@family.il|{EXP}")]
    [InlineData("MAGEN-R2|ValidNonce1234567890||trustee@family.il|{EXP}")]
    [InlineData("MAGEN-R2|ValidNonce1234567890|HOST\r\nINJECT|trustee@family.il|{EXP}")]
    [InlineData("MAGEN-R2|ValidNonce1234567890|HOST\x00NULL|trustee@family.il|{EXP}")]
    [InlineData("MAGEN-R2|ValidNonce1234567890|HOST|not-an-email|{EXP}")]
    [InlineData("MAGEN-R1|ValidNonce1234567890|HOST|trustee@family.il|{EXP}")]
    [InlineData("MAGEN-R2|ValidNonce1234567890|HOST|trustee@family.il|{EXP}|EXTRA")]
    [InlineData("MAGEN-R2|bad!nonce@chars1234|HOST|trustee@family.il|{EXP}")]
    public void DoPost_MalformedSealedInnerPayloads_Rejected_By_CodeGs(string template)
    {
        ResetV8();
        var exp = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 600;
        var inner = template.Replace("{EXP}", exp.ToString());
        var challenge = SealRawV2(_rsa2048, inner);

        using var res = _v8.ExecuteCommand(new
        {
            op = "doPost",
            rawBody = JsonSerializer.Serialize(new { challengeCode = challenge })
        });

        Assert.False(res.RootElement.GetProperty("response").GetProperty("ok").GetBoolean());
        Assert.Equal(0, res.RootElement.GetProperty("sentEmails").GetArrayLength());
    }

    [Fact]
    public void DoPost_OversizedDeviceIdOver128Chars_Rejected()
    {
        ResetV8();
        var exp = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 600;
        var longDevice = new string('D', 129);
        var challenge = SealRawV2(_rsa2048, $"MAGEN-R2|ValidNonce1234567890|{longDevice}|a@b.il|{exp}");

        using var res = _v8.ExecuteCommand(new
        {
            op = "doPost",
            rawBody = JsonSerializer.Serialize(new { challengeCode = challenge })
        });

        Assert.False(res.RootElement.GetProperty("response").GetProperty("ok").GetBoolean());
        Assert.Equal(0, res.RootElement.GetProperty("sentEmails").GetArrayLength());
    }

    // ── 6. pollRecoveryInbox: Authorized vs Unauthorized Senders ──

    [Theory]
    [InlineData("trustee@family.co.il", "trustee@family.co.il", true)]
    [InlineData("trustee@family.co.il", "Parent <TRUSTEE@FAMILY.CO.IL>", true)]
    [InlineData("trustee@family.co.il", "attacker@evil.com", false)]
    [InlineData("trustee@family.co.il", "\"trustee@family.co.il\" <attacker@evil.com>", false)]
    [InlineData("trustee@family.co.il", "trustee@family.co.il.evil.com", false)]
    [InlineData("trustee@family.co.il", "other-trustee@family.co.il", false)]
    [InlineData("trustee@family.co.il", "", false)]
    public void PollRecoveryInbox_StrictlyEnforces_SealedTrusteeSenderMatch(
        string sealedTrustee, string gmailFromHeader, bool shouldSend)
    {
        ResetV8();
        var verifier = new RsaRecoveryChallengeVerifier(_pub2048Pem);
        var challenge = verifier.IssueChallengeV2(sealedTrustee, "HOST-POLL");

        using var res = _v8.ExecuteCommand(new
        {
            op = "pollRecoveryInbox",
            messages = new[]
            {
                new { from = gmailFromHeader, subject = "Reset request", body = $"Please reset: {challenge}", unread = true }
            }
        });

        var emails = res.RootElement.GetProperty("sentEmails");
        Assert.Equal(shouldSend ? 1 : 0, emails.GetArrayLength());
        Assert.Equal(1, res.RootElement.GetProperty("markedRead").GetArrayLength());

        if (shouldSend)
        {
            Assert.Equal(sealedTrustee.ToLowerInvariant(), emails[0].GetProperty("to").GetString());
            var token = ExtractTokenFromHebrewEmail(emails[0].GetProperty("body").GetString()!);
            Assert.True(verifier.VerifySignedResetToken(challenge, token, DpapiMachineSecretStore.HashEmailHex(sealedTrustee)));
        }
    }

    // ── 7. VerifySignedResetToken: 4-Typo Resilience + 5th Success + 5-Fail Lockout + One-Time Nonce ──

    [Fact]
    public void VerifySignedResetToken_Survives_4_Consecutive_Typos_And_Succeeds_On_5th_Attempt()
    {
        ResetV8();
        var verifier = new RsaRecoveryChallengeVerifier(_pub2048Pem);
        const string trustee = "resilient@family.il";
        var challenge = verifier.IssueChallengeV2(trustee, "HOST-TYPO");

        using var res = _v8.ExecuteCommand(new
        {
            op = "doPost",
            rawBody = JsonSerializer.Serialize(new { challengeCode = challenge })
        });
        var realToken = ExtractTokenFromHebrewEmail(res.RootElement.GetProperty("sentEmails")[0].GetProperty("body").GetString()!);
        var emailHash = DpapiMachineSecretStore.HashEmailHex(trustee);

        // 4 consecutive bad/typo tokens must fail WITHOUT consuming the pending challenge
        Assert.False(verifier.VerifySignedResetToken(challenge, "typo-1-invalid", emailHash));
        Assert.False(verifier.VerifySignedResetToken(challenge, realToken[..^4] + "AAAA", emailHash));
        Assert.False(verifier.VerifySignedResetToken(challenge, Convert.ToBase64String(new byte[256]), emailHash));
        Assert.False(verifier.VerifySignedResetToken(challenge, realToken[1..], emailHash));

        // 5th attempt with the real Node.js-signed token MUST SUCCEED
        Assert.True(verifier.VerifySignedResetToken(challenge, realToken, emailHash));

        // 6th attempt (replay of same token after consumption) MUST FAIL (One-Time Nonce Consumption)
        Assert.False(verifier.VerifySignedResetToken(challenge, realToken, emailHash));
    }

    [Fact]
    public void VerifySignedResetToken_DestroysChallenge_After_5th_FailedAttempt()
    {
        ResetV8();
        var verifier = new RsaRecoveryChallengeVerifier(_pub2048Pem);
        const string trustee = "lockout5@family.il";
        var challenge = verifier.IssueChallengeV2(trustee, "HOST-5FAIL");

        using var res = _v8.ExecuteCommand(new
        {
            op = "doPost",
            rawBody = JsonSerializer.Serialize(new { challengeCode = challenge })
        });
        var realToken = ExtractTokenFromHebrewEmail(res.RootElement.GetProperty("sentEmails")[0].GetProperty("body").GetString()!);
        var emailHash = DpapiMachineSecretStore.HashEmailHex(trustee);

        for (int i = 0; i < 5; i++)
            Assert.False(verifier.VerifySignedResetToken(challenge, $"wrong-attempt-{i}", emailHash));

        // Challenge must now be evicted — even the real token must fail
        Assert.False(verifier.VerifySignedResetToken(challenge, realToken, emailHash));
    }

    [Fact]
    public void VerifySignedResetToken_Rejects_WrongExpectedEmailHash_And_ExpiredClock()
    {
        var now = DateTimeOffset.UtcNow;
        ResetV8();
        var verifier = new RsaRecoveryChallengeVerifier(_pub2048Pem, () => now);
        var challenge = verifier.IssueChallengeV2("real@family.il", "HOST-CLK");

        using var res = _v8.ExecuteCommand(new
        {
            op = "doPost",
            rawBody = JsonSerializer.Serialize(new { challengeCode = challenge })
        });
        var realToken = ExtractTokenFromHebrewEmail(res.RootElement.GetProperty("sentEmails")[0].GetProperty("body").GetString()!);

        // Wrong email hash fails
        Assert.False(verifier.VerifySignedResetToken(challenge, realToken, DpapiMachineSecretStore.HashEmailHex("other@family.il")));

        // Advance clock past 15-minute TTL -> expires
        now = now.AddMinutes(16);
        Assert.False(verifier.VerifySignedResetToken(challenge, realToken, DpapiMachineSecretStore.HashEmailHex("real@family.il")));
    }

    // ── 8. One-Time Nonce Replay, Per-Trustee Rate Limit, Daily Quota & HMAC Gate in Code.gs ──

    [Fact]
    public void CodeGs_Blocks_NonceReplay_And_PerTrusteeRateLimit()
    {
        ResetV8();
        var verifier = new RsaRecoveryChallengeVerifier(_pub2048Pem);
        const string trustee = "ratelimit@family.il";
        var c1 = verifier.IssueChallengeV2(trustee, "HOST-RL");
        var c2 = verifier.IssueChallengeV2(trustee, "HOST-RL");

        using var r1 = _v8.ExecuteCommand(new { op = "doPost", rawBody = JsonSerializer.Serialize(new { challengeCode = c1 }) });
        Assert.True(r1.RootElement.GetProperty("response").GetProperty("ok").GetBoolean());

        // Replay of c1 blocked
        using var r1Replay = _v8.ExecuteCommand(new { op = "doPost", rawBody = JsonSerializer.Serialize(new { challengeCode = c1 }) });
        Assert.False(r1Replay.RootElement.GetProperty("response").GetProperty("ok").GetBoolean());

        // Second challenge for same trustee within 15 min blocked by per-trustee rate limit
        using var r2 = _v8.ExecuteCommand(new { op = "doPost", rawBody = JsonSerializer.Serialize(new { challengeCode = c2 }) });
        Assert.False(r2.RootElement.GetProperty("response").GetProperty("ok").GetBoolean());
        Assert.Contains("Rate limit", r2.RootElement.GetProperty("response").GetProperty("error").GetString(), StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(85, 95)]
    [InlineData(90, 95)]
    [InlineData(0, 5)]
    [InlineData(0, 0)]
    public void CodeGs_DailyQuotaGuard_Rejects_WhenExhausted(int dailyCount, int remainingQuota)
    {
        ResetV8(remainingQuota: remainingQuota, dailyCount: dailyCount);
        var verifier = new RsaRecoveryChallengeVerifier(_pub2048Pem);
        var challenge = verifier.IssueChallengeV2("quota@family.il", "HOST-Q");

        using var res = _v8.ExecuteCommand(new { op = "doPost", rawBody = JsonSerializer.Serialize(new { challengeCode = challenge }) });
        Assert.False(res.RootElement.GetProperty("response").GetProperty("ok").GetBoolean());
        Assert.Equal(0, res.RootElement.GetProperty("sentEmails").GetArrayLength());
    }

    [Fact]
    public void CodeGs_ScriptLockUnavailable_ReturnsServiceBusy()
    {
        ResetV8(lockAvailable: false);
        var verifier = new RsaRecoveryChallengeVerifier(_pub2048Pem);
        var challenge = verifier.IssueChallengeV2("busy@family.il", "HOST-BUSY");

        using var res = _v8.ExecuteCommand(new { op = "doPost", rawBody = JsonSerializer.Serialize(new { challengeCode = challenge }) });
        Assert.False(res.RootElement.GetProperty("response").GetProperty("ok").GetBoolean());
        Assert.Contains("busy", res.RootElement.GetProperty("response").GetProperty("error").GetString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void CodeGs_PortalHmacSecretGate_EnforcesValidDeviceProof()
    {
        const string secret = "super-secret-portal-hmac-key-2026";
        ResetV8(hmacSecret: secret);
        var verifier = new RsaRecoveryChallengeVerifier(_pub2048Pem);
        var challenge = verifier.IssueChallengeV2("hmac@family.il", "HOST-HMAC");

        // Missing proof -> rejected
        using var rMissing = _v8.ExecuteCommand(new { op = "doPost", rawBody = JsonSerializer.Serialize(new { challengeCode = challenge }) });
        Assert.False(rMissing.RootElement.GetProperty("response").GetProperty("ok").GetBoolean());

        // Wrong proof -> rejected
        using var rWrong = _v8.ExecuteCommand(new { op = "doPost", rawBody = JsonSerializer.Serialize(new { challengeCode = challenge, deviceProof = "deadbeef" }) });
        Assert.False(rWrong.RootElement.GetProperty("response").GetProperty("ok").GetBoolean());

        // Valid HMAC-SHA256 proof -> accepted
        var validProof = ComputeHmacHex(challenge, secret);
        using var rOk = _v8.ExecuteCommand(new { op = "doPost", rawBody = JsonSerializer.Serialize(new { challengeCode = challenge, deviceProof = validProof }) });
        Assert.True(rOk.RootElement.GetProperty("response").GetProperty("ok").GetBoolean());
        Assert.Equal(1, rOk.RootElement.GetProperty("sentEmails").GetArrayLength());
    }

    [Fact]
    public void CodeGs_LegacyMagenR1_DisabledOnUnauthenticatedWebPost_AllowedWithHmacProof()
    {
        var verifier = new RsaRecoveryChallengeVerifier(_pub2048Pem);
        const string trustee = "legacy@family.il";
        var emailHash = DpapiMachineSecretStore.HashEmailHex(trustee);
        var r1Challenge = verifier.IssueChallenge(emailHash);

        // Without HMAC secret -> web POST for MAGEN-R1 is strictly disabled
        ResetV8(hmacSecret: null);
        using var rBlocked = _v8.ExecuteCommand(new
        {
            op = "doPost",
            rawBody = JsonSerializer.Serialize(new { challengeCode = r1Challenge, email = trustee })
        });
        Assert.False(rBlocked.RootElement.GetProperty("response").GetProperty("ok").GetBoolean());
        Assert.Contains("disabled", rBlocked.RootElement.GetProperty("response").GetProperty("error").GetString(), StringComparison.OrdinalIgnoreCase);

        // With HMAC secret + matching email -> succeeds and C# verifies
        const string secret = "legacy-r1-hmac-gate";
        ResetV8(hmacSecret: secret);
        var proof = ComputeHmacHex(r1Challenge, secret);
        using var rAllowed = _v8.ExecuteCommand(new
        {
            op = "doPost",
            rawBody = JsonSerializer.Serialize(new { challengeCode = r1Challenge, email = trustee, deviceProof = proof })
        });
        Assert.True(rAllowed.RootElement.GetProperty("response").GetProperty("ok").GetBoolean());
        var token = ExtractTokenFromHebrewEmail(rAllowed.RootElement.GetProperty("sentEmails")[0].GetProperty("body").GetString()!);
        Assert.True(verifier.VerifySignedResetToken(r1Challenge, token, emailHash));
    }

    [Theory]
    [InlineData(512)]
    [InlineData(1024)]
    public void RsaRecoveryChallengeVerifier_RejectsWeakKeysUnder2048Bits(int weakBits)
    {
        using var weakRsa = RSA.Create(weakBits);
        var verifier = new RsaRecoveryChallengeVerifier(weakRsa.ExportSubjectPublicKeyInfoPem());
        Assert.False(verifier.IsConfigured);
    }

    [Theory]
    [InlineData("trustee1@il.org", "DEV-01")]
    [InlineData("trustee2@il.org", "DEV-02")]
    [InlineData("trustee3@il.org", "DEV-03")]
    [InlineData("trustee4@il.org", "DEV-04")]
    [InlineData("trustee5@il.org", "DEV-05")]
    [InlineData("trustee6@il.org", "DEV-06")]
    [InlineData("trustee7@il.org", "DEV-07")]
    [InlineData("trustee8@il.org", "DEV-08")]
    [InlineData("trustee9@il.org", "DEV-09")]
    [InlineData("trustee10@il.org", "DEV-10")]
    public void E2E_MultiTrustee_IndependentChallenges_AllDecryptSignAndVerify(string trustee, string device)
    {
        ResetV8();
        var verifier = new RsaRecoveryChallengeVerifier(_pub2048Pem);
        var challenge = verifier.IssueChallengeV2(trustee, device);

        using var res = _v8.ExecuteCommand(new
        {
            op = "doPost",
            rawBody = JsonSerializer.Serialize(new { challengeCode = challenge, email = "hijack@evil.com" })
        });

        Assert.True(res.RootElement.GetProperty("response").GetProperty("ok").GetBoolean());
        var email = res.RootElement.GetProperty("sentEmails")[0];
        Assert.Equal(trustee, email.GetProperty("to").GetString());
        var token = ExtractTokenFromHebrewEmail(email.GetProperty("body").GetString()!);
        Assert.True(verifier.VerifySignedResetToken(challenge, token, DpapiMachineSecretStore.HashEmailHex(trustee)));
    }
}
