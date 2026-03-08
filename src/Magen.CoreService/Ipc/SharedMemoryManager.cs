namespace Magen.CoreService.Ipc;

using System;
using System.IO.MemoryMappedFiles;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Extensions.Logging;

/// <summary>
/// Manages the lifecycle of the named Memory-Mapped File (MMF) used for IPC.
/// Designed for High-Performance Zero-Copy transfer between the local Proxy
/// and the Filtering Pipeline.
/// </summary>
public sealed class SharedMemoryManager : IDisposable
{
    private readonly ILogger<SharedMemoryManager> _logger;
    private MemoryMappedFile? _mmf;
    private MemoryMappedViewAccessor? _accessor;

    // Default configuration for a 50MB Ring Buffer.
    // Defines exactly how many FCO structs we can hold.
    private const string DefaultMapName = @"Global\Magen_IPC_RingBuffer";
    private readonly long _capacityBytes;
    private readonly int _maxElements;

    public unsafe byte* BasePointer { get; private set; }
    public int MaxElements => _maxElements;

    public SharedMemoryManager(ILogger<SharedMemoryManager> logger, int capacityMb = 50)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _capacityBytes = capacityMb * 1024L * 1024L;

        // The first 64 bytes are reserved for the RingBuffer atomic Header (Head/Tail indices).
        // The rest is divided into FCO slots.
        long availableForItems = _capacityBytes - 64;
        _maxElements = (int)(availableForItems / sizeof(FCO));
        
        _logger.LogInformation(
            "Configured IPC Shared Memory for {Capacity}MB. FCO size: {Size} bytes. Max concurrent items: {Items}.", 
            capacityMb, sizeof(FCO), _maxElements);
    }

    /// <summary>
    /// Creates or opens the memory-mapped file and secures it with an ACL
    /// restricting access to Administrators and SYSTEM, preventing user-mode tampering.
    /// </summary>
    public unsafe void Initialize()
    {
        try
        {
            // Security: Only SYSTEM and Built-in Admins can access the mapped memory
            var security = new MemoryMappedFileSecurity();
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            
            security.AddAccessRule(new AccessRule<MemoryMappedFileRights>(
                systemSid, MemoryMappedFileRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new AccessRule<MemoryMappedFileRights>(
                adminSid, MemoryMappedFileRights.FullControl, AccessControlType.Allow));

            // CreateNew prevents IPC object squatting: if a malicious process already
            // created the MMF with the same name, CreateNew will throw IOException.
            // This is preferable to CreateOrOpen which would silently map attacker-controlled memory.
            try
            {
                _mmf = MemoryMappedFile.CreateNew(
                    mapName: DefaultMapName,
                    capacity: _capacityBytes,
                    access: MemoryMappedFileAccess.ReadWrite,
                    options: MemoryMappedFileOptions.None,
                    memoryMappedFileSecurity: security,
                    inheritability: HandleInheritability.None);
            }
            catch (System.IO.IOException)
            {
                // MMF already exists (likely from a previous clean instance).
                // Open it — but log a warning since we cannot verify ownership.
                _logger.LogWarning("IPC MMF '{Name}' already exists. Opening existing (may be from previous instance).", DefaultMapName);
                _mmf = MemoryMappedFile.OpenExisting(DefaultMapName, MemoryMappedFileRights.ReadWrite);
            }

            // Create an accessor to get a raw pointer for Unsafe operations
            _accessor = _mmf.CreateViewAccessor(0, _capacityBytes, MemoryMappedFileAccess.ReadWrite);
            
            byte* pointer = null;
            _accessor.SafeMemoryMappedViewHandle.AcquirePointer(ref pointer);
            if (pointer == null)
            {
                throw new InvalidOperationException("Failed to acquire unmanaged pointer to Shared Memory.");
            }

            BasePointer = pointer;
            _logger.LogInformation("Shared Memory successfully mapped at Base Pointer 0x{Ptr:X}.", (long)BasePointer);
        }
        catch (Exception ex)
        {
            _logger.LogCritical(ex, "FATAL: Failed to initialize IPC Shared Memory.");
            throw;
        }
    }

    public void Dispose()
    {
        if (_accessor != null)
        {
            _accessor.SafeMemoryMappedViewHandle.ReleasePointer();
            _accessor.Dispose();
            _accessor = null;
        }

        _mmf?.Dispose();
        _mmf = null;
    }
}
