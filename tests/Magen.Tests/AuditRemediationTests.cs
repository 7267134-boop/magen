extern alias aiworker;

namespace Magen.Tests;

using System.Security.Cryptography;
using System.Text;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

// ============================================================================
// AUDIT REMEDIATION REGRESSION SUITE (part A, Magen 2.1 QA-Verified) - findings 1/3/7.
// Every fix carries a named test so a future mutation cannot silently revert.
// ============================================================================

/// <summary>FINDING 3: ONNX models are refused without a valid SHA-256 sidecar.</summary>
public class ModelIntegrityTests : IDisposable
{
    private readonly string _dir =
        Path.Combine(Path.GetTempPath(), $"magen-mi-{Guid.NewGuid():N}");

    public ModelIntegrityTests() => Directory.CreateDirectory(_dir);

    private string WriteModel(byte[] bytes)
    {
        var p = Path.Combine(_dir, "model.onnx");
        File.WriteAllBytes(p, bytes);
        return p;
    }

    [Fact]
    public void Missing_Sidecar_Is_Refused()
    {
        var model = WriteModel(new byte[] { 1, 2, 3 });
        Assert.False(aiworker::Magen.AI.Worker.ModelIntegrity.TryVerify(model, out var err));
        Assert.Contains("missing", err);
    }

    [Fact]
    public void Tampered_Model_Fails_Digest_Check()
    {
        var model = WriteModel(new byte[] { 9, 9, 9, 9 });
        using var sha = SHA256.Create();
        File.WriteAllText(model + ".sha256",
            Convert.ToHexString(sha.ComputeHash(new byte[] { 1 })).ToLowerInvariant());
        Assert.False(aiworker::Magen.AI.Worker.ModelIntegrity.TryVerify(model, out var err));
        Assert.Contains("MISMATCH", err);
    }

    [Fact]
    public void Valid_Sidecar_Passes_And_Malformed_Is_Refused()
    {
        // When a production Ed25519 signing key is deployed in models/, verify the real signed bundle passes
        // AND an unsigned model with valid SHA-256 fails specifically on missing signature (never digest error).
        var shippedSignedModel = Path.Combine(AppContext.BaseDirectory, "models", "vision_mobilenetv3_v4_1_qa_int8.onnx");
        var shippedPubKey = Path.Combine(AppContext.BaseDirectory, "models", "magen-model-signing.pub");
        if (File.Exists(shippedPubKey) && File.Exists(shippedSignedModel))
        {
            Assert.True(
                aiworker::Magen.AI.Worker.ModelIntegrity.TryVerify(shippedSignedModel, out var signedErr),
                $"Shipped signed model must verify cleanly: {signedErr}");

            var unsignedWithGoodSha = WriteModel(new byte[] { 4, 5, 6 });
            using (var sha = SHA256.Create())
                File.WriteAllText(unsignedWithGoodSha + ".sha256",
                    Convert.ToHexString(sha.ComputeHash(File.ReadAllBytes(unsignedWithGoodSha))).ToLowerInvariant());
            Assert.False(aiworker::Magen.AI.Worker.ModelIntegrity.TryVerify(unsignedWithGoodSha, out var sigErr));
            Assert.Contains("signature missing", sigErr, StringComparison.OrdinalIgnoreCase);
        }
        else
        {
            var good = WriteModel(new byte[] { 4, 5, 6 });
            using (var sha = SHA256.Create())
                File.WriteAllText(good + ".sha256",
                    Convert.ToHexString(sha.ComputeHash(File.ReadAllBytes(good))).ToLowerInvariant());
            Assert.True(aiworker::Magen.AI.Worker.ModelIntegrity.TryVerify(good, out _));
        }

        var bad = WriteModel(new byte[] { 7 });
        File.WriteAllText(bad + ".sha256", "not-a-digest");
        Assert.False(aiworker::Magen.AI.Worker.ModelIntegrity.TryVerify(bad, out var err2));
        Assert.Contains("malformed", err2);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }
}

/// <summary>FINDING 1: flagged terms straddling chunk boundaries count exactly once.</summary>
public class StreamingBoundaryTests
{
    private static TextScoringEngine Engine(params string[] words) => new(words);

    [Fact]
    public void Word_Split_Exactly_On_Chunk_Edge_Is_Now_Counted()
    {
        var engine = Engine("badword");
        var carry = string.Empty;
        Assert.Equal(0, engine.CountFlaggedWordsStreaming("say bad", ref carry));
        Assert.Equal(1, engine.CountFlaggedWordsStreaming("word now", ref carry)); // was the hole
    }

    [Fact]
    public void No_Double_Count_For_Terms_Inside_The_Carry_Window()
    {
        var engine = Engine("casino");
        var carry = string.Empty;
        var first = engine.CountFlaggedWordsStreaming("visit the casino", ref carry);
        var second = engine.CountFlaggedWordsStreaming(string.Empty, ref carry);
        Assert.Equal(1, first);
        Assert.Equal(0, second);
    }

    [Fact]
    public void Hebrew_Term_Split_Across_Chunks_Is_Counted()
    {
        var term = "חרם";
        var engine = Engine(term);
        var carry = string.Empty;
        var half = term.Length / 2;
        Assert.Equal(0, engine.CountFlaggedWordsStreaming("x " + term[..half], ref carry));
        Assert.Equal(1, engine.CountFlaggedWordsStreaming(term[half..] + " y", ref carry));
    }
}

/// <summary>FINDING 7: Core→Watchdog mutual surveillance policy budget.</summary>
public class MutualSupervisionTests
{
    [Fact]
    public void Restart_Fires_Only_After_Consecutive_Failure_Threshold()
    {
        var p = new Magen.Core.MutualSupervisionPolicy();
        var t = DateTimeOffset.UtcNow;

        Assert.True(p.OnConnectFailed(t.AddSeconds(1), out var r1) && !r1);
        Assert.True(p.OnConnectFailed(t.AddSeconds(2), out var r2) && !r2);
        Assert.True(p.OnConnectFailed(t.AddSeconds(3), out var r3) && !r3);
        Assert.True(p.OnConnectFailed(t.AddSeconds(4), out var r4) && r4,
            "4th failure must trigger the SCM kick");
    }

    [Fact]
    public void Budget_Exhaustion_Stands_Down_Lockdown_Style()
    {
        var p = new Magen.Core.MutualSupervisionPolicy();
        var t = DateTimeOffset.UtcNow;
        var restartsTriggered = 0;

        // Exhaust all MaxRestartsPerWindow (5) restarts strictly inside the 1-minute rolling window.
        for (var round = 0; round < Magen.Core.MutualSupervisionPolicy.MaxRestartsPerWindow; round++)
        {
            for (var i = 0; i < Constants.HeartbeatFailuresBeforeRestart; i++)
            {
                var ts = t.AddSeconds(round * 5 + i);
                var admitted = p.OnConnectFailed(ts, out var restartNow);
                Assert.True(admitted, $"round {round} failure {i} must stay within budget");

                if (i < Constants.HeartbeatFailuresBeforeRestart - 1)
                {
                    Assert.False(restartNow);
                }
                else
                {
                    Assert.True(restartNow, $"round {round} final failure must trigger restart");
                    restartsTriggered++;
                }
            }
        }

        Assert.Equal(Magen.Core.MutualSupervisionPolicy.MaxRestartsPerWindow, restartsTriggered);

        // Next full failure streak STILL inside the 1-minute window must stand down on the threshold hit.
        for (var i = 0; i < Constants.HeartbeatFailuresBeforeRestart - 1; i++)
        {
            var admitted = p.OnConnectFailed(t.AddSeconds(30 + i), out var restartNow);
            Assert.True(admitted);
            Assert.False(restartNow);
        }

        var sixthAllowed = p.OnConnectFailed(
            t.AddSeconds(30 + Constants.HeartbeatFailuresBeforeRestart),
            out var sixthRestart);
        Assert.False(sixthAllowed, "window exhausted - supervision must stand down");
        Assert.False(sixthRestart, "stood-down policy must not emit an SCM restart");

        // Once the rolling window expires, a fresh failure streak is admitted again.
        var afterWindow = t + Magen.Core.MutualSupervisionPolicy.Window + TimeSpan.FromSeconds(5);
        for (var i = 0; i < Constants.HeartbeatFailuresBeforeRestart - 1; i++)
            Assert.True(p.OnConnectFailed(afterWindow.AddSeconds(i), out var r) && !r);

        Assert.True(
            p.OnConnectFailed(
                afterWindow.AddSeconds(Constants.HeartbeatFailuresBeforeRestart),
                out var recoveredRestart) && recoveredRestart,
            "expired window must admit a recovery restart");
    }

    [Fact]
    public void Healthy_Connect_Clears_The_Failure_Streak()
    {
        var p = new Magen.Core.MutualSupervisionPolicy();
        var t = DateTimeOffset.UtcNow;
        p.OnConnectFailed(t, out _);
        p.OnConnectFailed(t.AddSeconds(1), out _);
        p.OnConnectSucceeded(t.AddSeconds(2));
        Assert.True(p.OnConnectFailed(t.AddSeconds(3), out var r) && !r,
            "streak reset - no premature restart");
    }
}

/// <summary>FINDING F-2 companion: sandbox relaunch budget mirrors arbiter doctrine.</summary>
public class SandboxRestartPolicyTests
{
    [Fact]
    public void Launch_Budget_Allows_Five_Then_Locks_Down()
    {
        var p = new Magen.AI.SandboxRestartPolicy();
        var t = DateTimeOffset.UtcNow;

        for (var i = 0; i < Magen.AI.SandboxRestartPolicy.MaxLaunchesPerWindow - 1; i++)
            Assert.True(p.OnLaunchFailed(t.AddSeconds(i)));

        Assert.False(p.OnLaunchFailed(t.AddSeconds(10)),
            "5th failure inside window must trigger lockdown");
    }

    [Fact]
    public void Lockdown_Cooldown_Admits_One_Recovery_Attempt()
    {
        var p = new Magen.AI.SandboxRestartPolicy();
        var t = DateTimeOffset.UtcNow;
        var lastFailureAt = t;
        for (var i = 0; i < Magen.AI.SandboxRestartPolicy.MaxLaunchesPerWindow; i++)
        {
            lastFailureAt = t.AddSeconds(i);
            p.OnLaunchFailed(lastFailureAt);
        }

        // LockdownUntil is computed from the timestamp of the threshold-exceeding failure (lastFailureAt).
        var afterCooldown = lastFailureAt + Magen.AI.SandboxRestartPolicy.LockdownCooldown + TimeSpan.FromSeconds(1);
        Assert.True(p.OnLaunchFailed(afterCooldown),
            "cooldown elapsed - one operator-visible retry");
    }
}
