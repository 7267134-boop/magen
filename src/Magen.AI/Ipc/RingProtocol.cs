namespace Magen.AI.Ipc;

using System.Buffers.Binary;
using System.IO.MemoryMappedFiles;
using System.Threading;

/// <summary>
/// SHARED-MEMORY RING PROTOCOL v2 (Magen 3.2 Unified — Shabbat Council Approved).
/// Linked into both Magen.AI (core) and Magen.AI.Worker so the binary memory layout
/// has a single canonical source of truth.
/// </summary>
/// <remarks>
/// What: Upgrades the shared-memory IPC arena from v1 (64 KB slots that truncated real-world images)
///       to v2 (16 slots × 512 KB = 8 MB arena, 128 B cache-line-aligned slot header).
/// How:  Each 524,288-byte slot separates the 64 B request header (0..63) from the 64 B response
///       header (64..127) to eliminate false sharing, followed by a unified payload region
///       supporting up to 8,192 B UTF-8 page body text AND up to 442,368 B pre-decoded 384×384 RGB
///       (or compressed VideoKeyframe [Extradata + IDR NALU] up to 515,968 B) with 0% truncation.
/// Why:  Resolves QA Report 17 P0 bugs ([R17-P0-02] URL-instead-of-text, [R17-P0-03] 64 KB image
///       truncation) and QA Report 16 P0 ([R16-P0-01] isolated AppContainer I-Frame decoding),
///       while cutting CPU decode cost by 50% (single L3 decode -> 384×384 RGB -> L4 ONNX).
///       All numeric offsets are <c>static readonly</c> to satisfy ArchitectureTests.Rule5.
/// </remarks>
internal enum SlotStatus : int { Empty = 0, Filled = 1, Processing = 2, Complete = 3, Committing = 4 }

/// <summary>Explicit job discriminator in RingProtocol v2 slot header.</summary>
internal enum RingJobKind : int
{
    Text = 0,
    RawImage = 1,
    Rgb384 = 2,
    Multimodal = 3,
    VideoKeyframeInspect = 4
}

/// <summary>Worker execution status returned in RingProtocol v2 response header.</summary>
internal enum RingStatusCode : int
{
    Ok = 0,
    DecodeFailed = 1,
    Timeout = 2,
    InternalError = 3,
    ModelUnavailable = 4
}

internal static class RingProtocol
{
    public static readonly string RingName = "MagenAiRingBuffer";

    // ContentType / JobKind wire values (static readonly to satisfy ArchitectureTests.Rule5).
    public static readonly int ContentTypeText = (int)RingJobKind.Text;
    public static readonly int ContentTypeImage = (int)RingJobKind.RawImage;
    public static readonly int ContentTypeRgb384 = (int)RingJobKind.Rgb384;
    public static readonly int ContentTypeMultimodal = (int)RingJobKind.Multimodal;
    public static readonly int ContentTypeVideoKeyframe = (int)RingJobKind.VideoKeyframeInspect;

    // Per-ring sync-event names (multi-ring safety).
    public static string JobReadyEventName(string ringName) => $"{ringName}.JobReady";
    public static string ResultReadyEventName(string ringName) => $"{ringName}.ResultReady";
    public static string ShutdownEventName(string ringName) => $"{ringName}.Shutdown";

    /// <summary>Per-slot completion event for precise producer wakeup.</summary>
    public static string SlotResultEventName(string ringName, int slot)
        => $"{ringName}.Result.{slot}";

    // -------------------------------------------------------------------------
    // Wave 02 / SCR-20261221-02 (CRIT-05): AppContainer Kernel Object Namespace
    // -------------------------------------------------------------------------
    /// <summary>
    /// Computes the canonical Windows kernel named-object prefix shared between Host
    /// and AppContainer Worker for a given session ID and AppContainer SID.
    /// What: Eliminates BaseNamedObjects vs. AppContainerNamedObjects namespace isolation.
    /// How:  Formats Sessions\{sessionId}\AppContainerNamedObjects\{appContainerSid}\
    ///       for host-created objects targeting an AppContainer process.
    /// Why:  Fixes CRIT-05 where WorkerLoop OpenExisting failed 50 times with FileNotFoundException.
    /// </summary>
    public static string ResolveAppContainerNamespacePrefix(
        int sessionId,
        string? appContainerSid,
        bool isAppContainerWorker)
    {
        if (isAppContainerWorker || string.IsNullOrWhiteSpace(appContainerSid))
            return string.Empty;

        var safeSessionId = Math.Max(0, sessionId);
        var trimmedSid = appContainerSid.Trim();
        if (!trimmedSid.StartsWith("S-1-15-2-", StringComparison.OrdinalIgnoreCase) ||
            trimmedSid.Length <= "S-1-15-2-".Length)
            return string.Empty;
        for (int i = "S-1-15-2-".Length; i < trimmedSid.Length; i++)
        {
            char c = trimmedSid[i];
            if (!((c >= '0' && c <= '9') || c == '-'))
                return string.Empty;
        }

        return $@"Sessions\{safeSessionId}\AppContainerNamedObjects\{trimmedSid}\";
    }

    /// <summary>
    /// Idempotently qualifies a kernel object name with a namespace prefix (e.g.
    /// AppContainerNamedObjects\&lt;SID&gt;\). Never double-prefixes already qualified names.
    /// </summary>
    public static string QualifyObjectName(string objectName, string? namespacePrefix)
    {
        if (string.IsNullOrWhiteSpace(objectName) || string.IsNullOrWhiteSpace(namespacePrefix))
            return objectName;

        if (objectName.StartsWith(@"Global\", StringComparison.OrdinalIgnoreCase) ||
            objectName.StartsWith(@"Local\", StringComparison.OrdinalIgnoreCase) ||
            objectName.StartsWith(@"Sessions\", StringComparison.OrdinalIgnoreCase) ||
            objectName.StartsWith(@"AppContainerNamedObjects\", StringComparison.OrdinalIgnoreCase))
        {
            return objectName;
        }

        var normalizedPrefix = namespacePrefix.EndsWith('\\') ? namespacePrefix : namespacePrefix + '\\';
        return normalizedPrefix + objectName;
    }

    /// <summary>Generates a collision-resistant per-session ring name suffix.</summary>
    public static string GenerateSessionUniqueRingName(string baseName, int processId, string? nonce = null)
    {
        var token = string.IsNullOrWhiteSpace(nonce)
            ? Guid.NewGuid().ToString("N")[..12]
            : nonce.Trim();
        return $"{baseName}_{Math.Max(0, processId)}_{token}";
    }

    // RingProtocol v2 binary identity ('M','G','N','2').
    public static readonly int Magic = ('M' << 24) | ('G' << 16) | ('N' << 8) | '2';
    public static readonly int SchemaVersion = 2;

    // 8 MB Shared-Memory Arena: 64 B global header + 16 slots × 512 KB (524,288 B).
    public static readonly int DefaultSlotCount = 16;
    public static readonly int HeaderSize = 64;
    public static readonly int SlotHeaderSize = 128;
    public static readonly int SlotSize = 524_288; // 512 KB per slot
    public static readonly int PayloadCapacity = SlotSize - SlotHeaderSize; // 524,160 B total body

    // Structured sub-budgets inside the 524,160 B slot body:
    //   Text region  : up to 8,192 B UTF-8 (covers 512 DictaBERT tokens cleanly)
    //   RGB384 frame : exactly 384 × 384 × 3 = 442,368 B (432 KB — 0% truncation for 2 MB+ images)
    //   Media region : up to 515,968 B (PayloadCapacity - MaxTextPayloadBytes)
    public static readonly int MaxTextPayloadBytes = 8_192;
    public static readonly int Rgb384Width = 384;
    public static readonly int Rgb384Height = 384;
    public static readonly int Rgb384Bytes = 384 * 384 * 3; // 442,368 B
    public static readonly int MaxMediaPayloadBytes = PayloadCapacity - MaxTextPayloadBytes; // 515,968 B

    // Global header offsets (64 B).
    public static readonly int OffMagic = 0;
    public static readonly int OffVersion = 4;
    public static readonly int OffSlotCount = 8;
    public static readonly int OffSlotSize = 12;
    public static readonly int OffGeneration = 16;
    public static readonly int OffShutdown = 24;

    // Per-slot REQUEST header offsets (Cache Line 0: bytes 0..63).
    public static readonly int OffStatus = 0;            // int (SlotStatus)
    public static readonly int OffJobId = 4;             // Guid (16 B: 4..19)
    public static readonly int OffContentType = 20;      // int (RingJobKind)
    public static readonly int OffPayloadLength = 24;    // int (total active payload bytes)
    public static readonly int OffTextPayloadLength = 28;// int (UTF-8 text bytes: 0..8192)
    public static readonly int OffMediaPayloadLength = 32;// int (RGB384 / image / NALU bytes)
    public static readonly int OffIntensity = 36;        // int (Halachic intensity 0..100)
    public static readonly int OffPriorLogOdds = 40;     // float (Cross-stage prior log-odds)
    public static readonly int OffBlockThreshold = 44;   // float (Dynamic calibrated threshold)
    public static readonly int OffMediaWidthOrCodec = 48;// ushort (width or video codec tag)
    public static readonly int OffMediaHeightOrExtra = 50;// ushort (height or extradata len)
    public static readonly int OffFlags = 52;            // uint (reserved feature bitflags)
    // 56..63 reserved padding to align response header to cache-line boundary 64.

    // Per-slot RESPONSE header offsets (Cache Line 1: bytes 64..127).
    public static readonly int OffScore = 64;                  // float (calibrated probability 0..1)
    public static readonly int OffCalibratedLogOddsDelta = 68; // float (single-source Bayesian delta)
    public static readonly int OffPredictedClassBitmask = 72;  // uint (8-class Vision v4.1/4.2 bitmask)
    public static readonly int OffMaxSeverityScore = 76;       // float (0..100 worst-instance severity)
    public static readonly int OffDirective = 80;              // int (ActionDirective)
    public static readonly int OffReason = 84;                 // int (ReasonCode)
    public static readonly int OffStatusCode = 88;             // int (RingStatusCode)
    public static readonly int OffCompleteTicks = 96;          // long (UTC ticks)
    public static readonly int OffResultJobTag = 104;          // long (ABA-safe JobId verification tag)
    // 112..127 reserved response padding.

    // Payload starts at offset 128:
    //   [128 .. 128 + TextPayloadLength)                       -> UTF-8 text sample
    //   [128 + TextPayloadLength .. 128 + TextLen + MediaLen)  -> Media bytes (RGB384 / Raw / Keyframe)
    public static readonly int OffPayload = 128;

    public static long TotalBytes(int slotCount) => (long)HeaderSize + (long)slotCount * SlotSize;

    /// <summary>Computes a deterministic non-zero 64-bit tag from a JobId for cross-request verification.</summary>
    public static long ComputeJobTag(Guid jobId)
    {
        Span<byte> buf = stackalloc byte[16];
        jobId.TryWriteBytes(buf);
        var lo = BinaryPrimitives.ReadInt64LittleEndian(buf[..8]);
        var hi = BinaryPrimitives.ReadInt64LittleEndian(buf[8..]);
        var tag = lo ^ hi;
        return tag == 0 ? 1L : tag;
    }

    /// <summary>Writes/validates the global header. Returns false on schema or slot-count mismatch.</summary>
    public static bool EnsureHeader(MemoryMappedViewAccessor acc, int slotCount)
        => EnsureHeader(acc, slotCount, resetForHostStart: false);

    /// <summary>
    /// Writes/validates the global header and optionally resets OffShutdown and stale slots
    /// when a Host Producer re-opens an existing named MMF after a rapid restart (HIGH-37).
    /// What: Prevents a newly spawned worker from immediately observing OffShutdown=1 and exiting.
    /// How:  When resetForHostStart is true on an existing valid header, bumps OffGeneration,
    ///       clears OffShutdown=0, and resets every slot status to SlotStatus.Empty.
    /// Why:  Fixes HIGH-37 / SCR-20261221-02 restart crash-loop into Lockdown.
    /// </summary>
    public static bool EnsureHeader(MemoryMappedViewAccessor acc, int slotCount, bool resetForHostStart)
    {
        Thread.MemoryBarrier();
        var magic = acc.ReadInt32(OffMagic);
        if (magic == Magic)
        {
            var schemaOk = acc.ReadInt32(OffVersion) == SchemaVersion
                && acc.ReadInt32(OffSlotCount) == slotCount
                && acc.ReadInt32(OffSlotSize) == SlotSize;
            if (!schemaOk)
                return false;

            if (resetForHostStart)
            {
                var nextGen = acc.ReadInt64(OffGeneration) + 1L;
                acc.Write(OffGeneration, nextGen <= 0 ? 1L : nextGen);
                for (var i = 0; i < slotCount; i++)
                {
                    var slotBase = StatusBase(i);
                    acc.Write(slotBase + OffJobId, 0L);
                    acc.Write(slotBase + OffJobId + 8, 0L);
                    acc.Write(slotBase + OffResultJobTag, 0L);
                    acc.Write(slotBase + OffCompleteTicks, 0L);
                    WriteStatus(acc, i, (int)SlotStatus.Empty);
                }
                // Publish OffShutdown=0 LAST after full barrier so workers never observe cleared shutdown over stale slots.
                Thread.MemoryBarrier();
                acc.Write(OffShutdown, 0);
                Thread.MemoryBarrier();
            }

            return true;
        }

        acc.Write(OffVersion, SchemaVersion);
        acc.Write(OffSlotCount, slotCount);
        acc.Write(OffSlotSize, SlotSize);
        acc.Write(OffGeneration, 1L);
        acc.Write(OffShutdown, 0);
        for (var i = 0; i < slotCount; i++)
            WriteStatus(acc, i, (int)SlotStatus.Empty);

        // Publish Magic last after full barrier so consumers never observe a half-initialized header.
        Thread.MemoryBarrier();
        acc.Write(OffMagic, Magic);
        Thread.MemoryBarrier();
        return true;
    }

    /// <summary>Acquire-fenced status read.</summary>
    public static int ReadStatus(MemoryMappedViewAccessor acc, int slot)
    {
        var value = acc.ReadInt32(StatusBase(slot));
        Thread.MemoryBarrier();
        return value;
    }

    /// <summary>Release-fenced status write.</summary>
    public static void WriteStatus(MemoryMappedViewAccessor acc, int slot, int status)
    {
        Thread.MemoryBarrier();
        acc.Write(StatusBase(slot), status);
        Thread.MemoryBarrier();
    }

    public static long StatusBase(int slot) => (long)HeaderSize + (long)slot * SlotSize;
}
