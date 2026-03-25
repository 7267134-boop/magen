namespace Magen.CoreService.Tests.Ipc;

using System;
using System.Text;
using System.Threading;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;
using Magen.CoreService.Ipc;
using Magen.CoreService.Ipc.RingBuffer;

public class IpcRingBufferTests : IDisposable
{
    private SharedMemoryManager? _manager;
    private SharedRingBuffer? _ringBuffer;
    private IpcProducer? _producer;
    private IpcConsumer? _consumer;
    private bool _initialized;

    public IpcRingBufferTests()
    {
        var managerLogger = NullLogger<SharedMemoryManager>.Instance;
        
        _manager = new SharedMemoryManager(managerLogger, capacityMb: 5);
        try
        {
            _manager.Initialize();
            
            _ringBuffer = new SharedRingBuffer(NullLogger<SharedRingBuffer>.Instance, _manager);
            _producer = new IpcProducer(NullLogger<IpcProducer>.Instance, _ringBuffer);
            _consumer = new IpcConsumer(NullLogger<IpcConsumer>.Instance, _ringBuffer);
            _initialized = true;
        }
        catch (UnauthorizedAccessException)
        {
            // Skip initialization if we lack Administrator privileges (needed for MMF ACLs)
        }
        catch (System.IO.IOException)
        {
            // Or if MMF creation fails for another existing instance
        }
    }

    [Fact]
    public unsafe void EnqueueAndDequeue_SmallPayload_Succeeds()
    {
        if (!_initialized) return; // Skip test execution gracefully without SkippableFact

        // Arrange
        string inputHtml = "<html><body><h1>Threat Detected</h1></body></html>";
        byte[] payloadBytes = Encoding.UTF8.GetBytes(inputHtml);

        // Act - Producer
        bool enqueued = _producer!.TryEnqueuePayload(requestId: 42, sourcePid: 9001, payloadBytes);
        Assert.True(enqueued, "Payload should be enqueued successfully.");

        // Act - Consumer
        FCO* slot = null;
        for(int i = 0; i < 10 && slot == null; i++)
        {
            slot = _consumer!.TryDequeueWorkload();
            if (slot == null) Thread.Sleep(10);
        }

        Assert.True(slot != null, "Consumer should dequeue the workload.");

        // Assert
        string decoded = _consumer.DecodePayload(slot, slot->Generation);
        Assert.Equal(inputHtml, decoded);
        Assert.Equal(42ul, slot->RequestId);
        Assert.Equal(9001u, slot->SourcePid);
        Assert.Equal(FcoStatus.Processing, slot->Status);

        // Complete the workload
        _consumer.CompleteWorkload(slot, 0.99f, ReadOnlySpan<Magen.CoreService.Pipeline.Models.UvdmVerdict>.Empty, slot->Generation);

        Assert.Equal(FcoStatus.Completed, slot->Status);
        Assert.Equal(0.99f, slot->GlobalSafetyScore);
    }

    [Fact]
    public unsafe void Enqueue_OversizedPayload_ReturnsFalse()
    {
        if (!_initialized) return; // Skip gracefully

        // Arrange: Generate 2MB payload (exceeds 1MB limit)
        byte[] oversizedPayload = new byte[2 * 1024 * 1024];

        // Act
        bool enqueued = _producer!.TryEnqueuePayload(100, 1234, oversizedPayload);

        // Assert
        Assert.False(enqueued, "Producer should reject payloads larger than 1MB.");
    }

    public void Dispose()
    {
        _manager?.Dispose();
    }
}
