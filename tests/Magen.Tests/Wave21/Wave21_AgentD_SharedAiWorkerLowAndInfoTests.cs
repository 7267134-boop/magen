extern alias aiworker;

namespace Magen.Tests.Wave21;

using System.Text;
using Magen.AI;
using Magen.Shared;
using Xunit;

using WordPieceRef = aiworker::Magen.AI.Worker.WordPieceTokenizer;

/// <summary>
/// Wave 21 Agent D regression suite (SCR-20261226-21): LOW-16..22 &amp; INFO-04..06 (Shared, AI &amp; Worker).
/// </summary>
public sealed class Wave21_AgentD_SharedAiWorkerLowAndInfoTests
{
    [Fact]
    public void Low16_ConstantsAndOptions_AreUnified()
    {
        Assert.Equal("models/dictionary_v2.mdic", new IngestionOptions().DictionaryPath);
        Assert.Equal(0.14, Constants.SkinSatMin, 6);
        Assert.Equal(0.68, Constants.SkinSatMax, 6);
        Assert.Throws<ArgumentException>(() => new MmfRingBufferChannel(slotCount: 2, slowPathBudgetMs: 100, ringName: "bad\\name"));
        Assert.Throws<ArgumentException>(() => new MmfRingBufferChannel(slotCount: 2, slowPathBudgetMs: 100, ringName: "bad..name"));
    }

    [Fact]
    public void Low18_RingBufferChannel_ValidatesConstructorBounds()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new RingBufferChannel(capacity: 0, slowPathBudgetMs: 100));
        Assert.Throws<ArgumentOutOfRangeException>(() => new RingBufferChannel(capacity: 4, slowPathBudgetMs: 0));
    }

    [Fact]
    public void Low19_SandboxRestartPolicy_LocksOnExactFifthFailureAndCountsPostCooldownAttempt()
    {
        var policy = new SandboxRestartPolicy();
        var t0 = DateTimeOffset.UtcNow;

        Assert.True(policy.OnLaunchFailed(t0));
        Assert.True(policy.OnLaunchFailed(t0.AddSeconds(1)));
        Assert.True(policy.OnLaunchFailed(t0.AddSeconds(2)));
        Assert.True(policy.OnLaunchFailed(t0.AddSeconds(3)));
        Assert.False(policy.OnLaunchFailed(t0.AddSeconds(4)));
        Assert.True(policy.InLockdown);

        // Post-cooldown recovery attempt is allowed AND counted as failure #1 of the new window.
        var after = t0.AddSeconds(4) + SandboxRestartPolicy.LockdownCooldown + TimeSpan.FromSeconds(1);
        Assert.True(policy.OnLaunchFailed(after));
        Assert.True(policy.OnLaunchFailed(after.AddSeconds(1)));
        Assert.True(policy.OnLaunchFailed(after.AddSeconds(2)));
        Assert.True(policy.OnLaunchFailed(after.AddSeconds(3)));
        Assert.False(policy.OnLaunchFailed(after.AddSeconds(4)));
    }

    [Fact]
    public void Info04_HasEncodedImageMagic_DetectsBmpTiffAndAvif()
    {
        Assert.True(MmfRingBufferChannel.HasEncodedImageMagic(new byte[] { 0x42, 0x4D, 0, 0 })); // BMP
        Assert.True(MmfRingBufferChannel.HasEncodedImageMagic(new byte[] { 0x49, 0x49, 0x2A, 0x00 })); // TIFF LE
        Assert.True(MmfRingBufferChannel.HasEncodedImageMagic(new byte[] { 0x4D, 0x4D, 0x00, 0x2A })); // TIFF BE
        Assert.True(MmfRingBufferChannel.HasEncodedImageMagic(new byte[] { 0, 0, 0, 0x18, (byte)'f', (byte)'t', (byte)'y', (byte)'p', (byte)'a', (byte)'v', (byte)'i', (byte)'f' })); // AVIF
        Assert.False(MmfRingBufferChannel.HasEncodedImageMagic(new byte[16]));
    }

    [Fact]
    public void Info05_TrustPolicyLoader_ForcesRequireSignatureTrueForTrustedSystem()
    {
        var tmp = Path.Combine(Path.GetTempPath(), $"magen_w21d_{Guid.NewGuid():N}.json");
        try
        {
            File.WriteAllText(tmp, """
            {
              "enabled": true,
              "rules": [
                { "id": "tampered", "matchType": "fileNameExact", "pattern": "update.exe", "grantedTrust": "TrustedSystem", "requireSignature": false }
              ]
            }
            """);
            var doc = TrustPolicyLoader.Load(tmp);
            Assert.Single(doc.Rules);
            Assert.True(doc.Rules[0].RequireSignature);
        }
        finally
        {
            try { File.Delete(tmp); } catch { }
        }
    }

    [Fact]
    public void Info06_WordPieceTokenizer_UsesDictaBertFallbackTokenOrder()
    {
        var minimalVocab = Encoding.UTF8.GetBytes("alpha\nbeta\ngamma\ndelta\nepsilon\n");
        var tok = WordPieceRef.FromVocabBytes(minimalVocab);
        Assert.Equal(0, tok.UnkId);
        Assert.Equal(1, tok.ClsId);
        Assert.Equal(2, tok.SepId);
        Assert.Equal(3, tok.PadId);
        Assert.Equal(4, tok.MaskId);
    }

    [Fact]
    public void Low17_Low20_Low21_Low22_Info06_SourceContracts()
    {
        var root = FindRepoRoot();
        var launcher = File.ReadAllText(Path.Combine(root, "src", "Magen.AI", "SandboxLauncher.cs"));
        Assert.Contains("recursive: false", launcher, StringComparison.Ordinal);

        var mmf = File.ReadAllText(Path.Combine(root, "src", "Magen.AI", "MmfRingBufferChannel.cs"));
        Assert.DoesNotContain("var currentUser = WindowsIdentity.GetCurrent().User;", mmf, StringComparison.Ordinal);

        var mf = File.ReadAllText(Path.Combine(root, "src", "Magen.AI.Worker", "Native", "MediaFoundationKeyframeDecoder.cs"));
        Assert.Contains("bool truncated = false;", mf, StringComparison.Ordinal);
        Assert.DoesNotContain("_ = MediaBufferSetCurrentLength(", mf, StringComparison.Ordinal);
        Assert.DoesNotContain("_ = SampleAddBuffer(", mf, StringComparison.Ordinal);
        Assert.DoesNotContain("_ = MftProcessMessage(", mf, StringComparison.Ordinal);

        var wl = File.ReadAllText(Path.Combine(root, "src", "Magen.AI.Worker", "WorkerLoop.cs"));
        Assert.Contains("RunCoreSync(args)", wl, StringComparison.Ordinal);
        Assert.Contains("traverses a reparse-point directory", wl, StringComparison.Ordinal);
        Assert.Contains("MAGEN_ALLOW_STANDALONE_EVENTS", wl, StringComparison.Ordinal);

        var proj = File.ReadAllText(Path.Combine(root, "src", "Magen.AI.Worker", "Magen.AI.Worker.csproj"));
        Assert.DoesNotContain("no COM.", proj, StringComparison.Ordinal);
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !Directory.Exists(Path.Combine(dir.FullName, "src")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }
}
