# ADR 003: Zero-Copy IPC Ring Buffer

## Status

**[DEPRECATED]** - As of the Modular Monolith refactor, all cross-boundary communication happens in-process.

## Context

The Magen architecture delegates heavy AI inference (YOLO/NMS) to an out-of-process AI service to isolate stability and resource bounds. Inter-Process Communication (IPC) is required between `Magen.CoreService` and the AI Service. Using localhost TCP loops or Named Pipes with JSON serialization introduces unacceptable latency and garbage collection overhead for every HTTP request.

## Decision

We implemented a lock-free Zero-Copy Ring Buffer utilizing Windows `MemoryMappedFile` and `EventWaitHandle` primitives.

- Binary layouts (`FilteringContextObject`, `UnifiedVerdictDataModel`) are written directly to unmanaged memory slots.
- A producer/consumer pattern uses cross-process named events to signal data readiness and completion.

## Consequences

- **Positive:** Massive reduction in CPU and memory allocation overhead. No serialization/deserialization limits the maximum throughput to raw memory bandwidth.
- **Negative:** Introduces complexity with unmanaged memory pointers (`unsafe` code), requiring strict bounds checking. The maximum capacity of the ring buffer and the maximum payload size are hardcoded and inflexible at runtime, requiring fallback strategies for payloads larger than the slot size.
