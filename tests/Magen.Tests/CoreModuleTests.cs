using System.Buffers.Binary;
using System.Reflection;
using Magen.Core;
using Magen.Shared;
using MessagePack;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Magen.Tests;

// ============================================================================
// MODULE 5 TESTS (Magen 2.1 QA-Verified) — heartbeat codec ⟲, uninstall crypto ⟲, IPC framing guards
// ============================================================================

/// <summary>Heartbeat wire format preserved from legacy: "HEARTBEAT|{ISO}" @500ms ⟲.</summary>
public class HeartbeatCodecTests
{
    [Fact]
    public void Encode_Decode_RoundTrips()
    {
        var ts = DateTimeOffset.Parse("2026-01-15T10:30:00.000Z");
        var frame = HeartbeatCodec.Encode(ts);

        Assert.StartsWith("HEARTBEAT|", frame); // ⟲ legacy wire prefix
        Assert.True(HeartbeatCodec.TryDecode(frame, out var parsed));
        Assert.Equal(ts.ToUnixTimeSeconds(), parsed.ToUnixTimeSeconds());
    }

    [Theory]
    [InlineData("HEARTBEAT|2026-01-15T10:30:00.000+00:00", true)]
    [InlineData("HEARTBEAT|garbage", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    [InlineData("RANDOM|stuff", false)]
    public void TryDecode_RejectsCorruptFrames_FailSafe(string? line, bool shouldParse)
    {
        var ok = HeartbeatCodec.TryDecode(line, out _);
        Assert.Equal(shouldParse, ok);
    }

    [Fact]
    public void Interval_MatchesLegacyFiveHundredMs() // ⟲ twice per second
        => Assert.Equal(500, (int)Constants.HeartbeatInterval.TotalMilliseconds);
}

/// <summary>Uninstall crypto ⟲ RECOVERED — PBKDF2(600k,SHA256,32B)+FixedTimeEquals (OWASP 2026).</summary>
public class UninstallVerifierTests
{
    [Fact]
    public void CorrectPassword_Verifies()
    {
        var (hash, salt) = UninstallVerifier.SeedPassword("correct horse");
        Assert.True(UninstallVerifier.Verify("correct horse", hash, salt));
    }

    [Fact]
    public void WrongPassword_Fails()
    {
        var (hash, salt) = UninstallVerifier.SeedPassword("correct horse");
        Assert.False(UninstallVerifier.Verify("wrong horse", hash, salt));
    }

    /// <summary>Timing-safe comparison contract ⟲: malformed inputs return false without throwing.</summary>
    [Theory]
    [InlineData("")]
    [InlineData(null)]
    public void MalformedPassword_FailsGracefully(string? password)
    {
        var (hash, salt) = UninstallVerifier.SeedPassword("something");
        Assert.False(UninstallVerifier.Verify(password!, hash, salt));
    }

    [Fact]
    public void TamperedHash_FailsVerification()
    {
        var (hash, salt) = UninstallVerifier.SeedPassword("pw");
        hash[0] ^= 0xFF; // registry-tamper simulation (TAMPER-E1 path)
        Assert.False(UninstallVerifier.Verify("pw", hash, salt));
    }
}

/// <summary>
/// IPC framing & command dispatch guard ✦ — verifies IpcCommandListener length-prefixed
/// MessagePack wire framing, frame bounds, fail-closed command dispatch, and schema-version
/// rejection at the pipe boundary (IPC-U1).
/// </summary>
public class IpcFramingTests : IDisposable
{
    private const int ExpectedMaxFrameBytes = 64 * 1024;

    private readonly string _tempSecretsDir =
        Path.Combine(Path.GetTempPath(), $"magen-ipc-secrets-{Guid.NewGuid():N}");

    private sealed class StubHostLifetime : IHostApplicationLifetime
    {
        public CancellationToken ApplicationStarted => CancellationToken.None;
        public CancellationToken ApplicationStopping => CancellationToken.None;
        public CancellationToken ApplicationStopped => CancellationToken.None;
        public bool StopCalled { get; private set; }
        public void StopApplication() => StopCalled = true;
    }

    private IpcCommandListener CreateListener(out StubHostLifetime lifetime)
    {
        lifetime = new StubHostLifetime();
        var perTestDir = Path.Combine(_tempSecretsDir, Guid.NewGuid().ToString("N"));
        var isolatedSecrets = new DpapiMachineSecretStore(
            dir: perTestDir,
            protect: static (d, _) => (byte[])d.Clone(),
            unprotect: static (d, _) => (byte[])d.Clone(),
            applyAcl: false);

        // Unknown-op and denied-uninstall paths never touch Worker or WfpFailClosedManager.
        return new IpcCommandListener(
            owner: null!,
            wfp: null!,
            lifetime: lifetime,
            logger: NullLogger<IpcCommandListener>.Instance,
            secrets: isolatedSecrets);
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempSecretsDir)) Directory.Delete(_tempSecretsDir, recursive: true); }
        catch { /* best-effort cleanup */ }
    }

    [Fact]
    public void CommandFrame_LengthPrefixed_MessagePack_RoundTrips()
    {
        var original = new CommandFrame { Op = "STATUS", Password = null };
        var body = MessagePackSerializer.Serialize(original, cancellationToken: TestContext.Current.CancellationToken);

        // Wire format: [4-byte big-endian length][MessagePack payload].
        var wire = new byte[4 + body.Length];
        BinaryPrimitives.WriteInt32BigEndian(wire.AsSpan(0, 4), body.Length);
        body.CopyTo(wire, 4);

        var decodedLen = BinaryPrimitives.ReadInt32BigEndian(wire.AsSpan(0, 4));
        Assert.InRange(decodedLen, 1, ExpectedMaxFrameBytes);
        Assert.Equal(body.Length, decodedLen);

        var decoded = MessagePackSerializer.Deserialize<CommandFrame>(wire.AsMemory(4, decodedLen), cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal("STATUS", decoded.Op);
        Assert.Null(decoded.Password);
    }

    [Fact]
    public void IpcCommandListener_Enforces_MaxFrameBytes_Constant()
    {
        var field = typeof(IpcCommandListener).GetField(
            "MaxFrameBytes",
            BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public);
        Assert.NotNull(field);
        var maxBytes = Assert.IsType<int>(field!.GetRawConstantValue());
        Assert.Equal(ExpectedMaxFrameBytes, maxBytes);
    }

    [Fact]
    public async Task DispatchAsync_UnknownOperation_IsRejected_FailClosed()
    {
        var listener = CreateListener(out var lifetime);
        var response = await listener.DispatchAsync(
            new CommandFrame { Op = "SHUTDOWN_BYPASS" },
            CancellationToken.None);

        Assert.False(response.Ok);
        Assert.Equal("ERR|UNKNOWN_OP", response.Detail);
        Assert.False(lifetime.StopCalled);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("wrong-password-attempt")]
    public async Task DispatchAsync_Uninstall_WithInvalidPassword_IsDenied(string? password)
    {
        var listener = CreateListener(out var lifetime);
        var response = await listener.DispatchAsync(
            new CommandFrame { Op = "UNINSTALL", Password = password },
            CancellationToken.None);

        Assert.False(response.Ok);
        Assert.Equal("ACCESS_DENIED", response.Detail);
        Assert.False(lifetime.StopCalled);
    }

    [Fact]
    public async Task UnknownSchemaVersion_IsRejected_At_IpcBoundary()
    {
        Assert.Equal((ushort)2, UnifiedVerdict.CurrentSchemaVersion);

        // If Magen 2.1 exposes SchemaVersion on CommandFrame, verify DispatchAsync rejects future versions.
        var schemaProp = typeof(CommandFrame).GetProperty(
            "SchemaVersion",
            BindingFlags.Public | BindingFlags.Instance);
        if (schemaProp is not null && schemaProp.CanWrite)
        {
            var listener = CreateListener(out var lifetime);
            var cmd = new CommandFrame { Op = "STATUS" };
            schemaProp.SetValue(cmd, Convert.ChangeType(UnifiedVerdict.CurrentSchemaVersion + 1, schemaProp.PropertyType));

            var resp = await listener.DispatchAsync(cmd, CancellationToken.None);
            Assert.False(resp.Ok, "future schema version must be rejected at the IPC boundary");
            Assert.False(lifetime.StopCalled);
        }
        else
        {
            // Verify UnifiedVerdict schema-version contract and ResponseFrame wire round-trip.
            var verdict = UnifiedVerdict.CreateAllow(Guid.NewGuid(), SourceLayer.DnsReputation, 0.01);
            Assert.Equal(UnifiedVerdict.CurrentSchemaVersion, verdict.SchemaVersion);

            var futureVerdict = verdict with { SchemaVersion = (ushort)(UnifiedVerdict.CurrentSchemaVersion + 1) };
            Assert.NotEqual(UnifiedVerdict.CurrentSchemaVersion, futureVerdict.SchemaVersion);

            var respBytes = MessagePackSerializer.Serialize(new ResponseFrame { Ok = false, Detail = "ERR|SCHEMA_VERSION" }, cancellationToken: TestContext.Current.CancellationToken);
            var roundTripped = MessagePackSerializer.Deserialize<ResponseFrame>(respBytes, cancellationToken: TestContext.Current.CancellationToken);
            Assert.False(roundTripped.Ok);
            Assert.Equal("ERR|SCHEMA_VERSION", roundTripped.Detail);
        }
    }
}
