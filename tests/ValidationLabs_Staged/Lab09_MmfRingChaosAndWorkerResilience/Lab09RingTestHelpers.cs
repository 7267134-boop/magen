using System.IO.MemoryMappedFiles;
using Magen.AI.Ipc;
using Magen.Shared;

namespace Magen.Tests.ValidationLabs.Lab09_MmfRingChaosAndWorkerResilience;

/// <summary>
/// HIGH-97 (SCR-20261222-10): Compatibility helpers for Lab09 ring-protocol chaos tests.
/// </summary>
internal static class Lab09RingTestHelpers
{
    public static bool TryClaimFilledSlot(MemoryMappedViewAccessor acc, int slot, out Guid jobId)
    {
        if (NativeRingAtomics.TryCompareExchangeStatus(acc, slot, (int)SlotStatus.Filled, (int)SlotStatus.Processing))
        {
            jobId = NativeRingAtomics.ReadJobId(acc, slot);
            return true;
        }
        jobId = Guid.Empty;
        return false;
    }

    public static bool ValidateHeader(MemoryMappedViewAccessor acc)
    {
        int magic = acc.ReadInt32(RingProtocol.OffMagic);
        int version = acc.ReadInt32(RingProtocol.OffVersion);
        int slots = acc.ReadInt32(RingProtocol.OffSlotCount);
        int slotBytes = acc.ReadInt32(RingProtocol.OffSlotSize);
        return magic == RingProtocol.Magic && version == RingProtocol.SchemaVersion && slots > 0 && slotBytes >= RingProtocol.SlotSize;
    }
}

internal readonly struct DisposableRingPair : IDisposable
{
    public MemoryMappedFile Mmf { get; }
    public MemoryMappedViewAccessor Acc { get; }
    public DisposableRingPair(MemoryMappedFile mmf, MemoryMappedViewAccessor acc)
    {
        Mmf = mmf;
        Acc = acc;
    }
    public void Dispose()
    {
        Acc.Dispose();
        Mmf.Dispose();
    }
}
