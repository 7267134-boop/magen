# 1. Module/Project Name

Magen IPC Module

## 2. Objective

Facilitates high-performance Inter-Process Communication (IPC) between the transparent Proxy module and the out-of-process AI Inference engine via memory-mapped files.

## 3. Architecture Overview

Employs a lock-free Zero-Copy Ring Buffer architecture. Uses memory-mapped files (`MemoryMappedFile`) bounded by a global Windows Mutex/Event structure. This allows passing large contiguous chunks of structured data (like unmanaged FCO byte layouts) directly in memory without costly JSON serialization or TCP loopback overhead.

## 4. Data/Execution Flow

1. **Producer (CoreService):** The Proxy/Pipeline packages a FilteringContextObject and HTML string into binary format.
2. `IpcProducer.Enqueue` writes this binary layout into the next available slot in the Memory Mapped File.
3. Producer fires the Windows `EventWaitHandle` to wake the Consumer.
4. **Consumer (AI Service):** The `IpcConsumer` wakes, reads the unmanaged memory, and reconstructs the data.
5. Consumer processes the HTML via local ML inference.
6. Consumer writes the verdict (UVDM bytes) back to the buffer and signals completion.
7. Producer reads the verdict and completes the HTTP response routing.

## 5. Key Components

- `IpcProducer.cs`: Serializes and writes data into shared memory.
- `IpcConsumer.cs`: Reads data from shared memory and dispatches for analysis.
- `SharedRingBuffer` (in `Magen.Shared`): The underlying unmanaged memory structure and synchronization layout.

## 6. Dependencies

- **External:** Windows Native API (EventWaitHandle, MemoryMappedFiles).
- **Internal:** `Magen.Shared.Ipc` definitions.

## 7. Security Posture

- **Access Control:** The Memory Mapped File is created with strict local ACLs preventing standard user processes from reading or writing intercepted network data.
- **Fail-Open:** If the IPC queue is full or unreadable, the Producer gracefully times out, passing the request as Safe to prevent internet lockdown during AI service failure.

## 8. Known Limitations/Edge Cases

- The Ring Buffer has a hardcoded maximum slot capacity and fixed buffer size per slot. Excessively large HTML files exceeding the slot limit trigger fallback protocols (stream passthrough/allow).
- Synchronous wait models on the Producer side block threadpool threads; extensive pooling is required under heavy concurrent load.

## 9. Configuration/Environment

- Buffer name: `Global\Magen_IPC_RingBuffer`
- Requires `LocalSystem` execution for Global namespace creation under Session 0.

## 10. Testing/Verification

- `Concurrency Tests`: Blast the Producer with 10,000 asynchronous payloads and ensure the Consumer processes and acks all of them without memory collision or deadlock.
