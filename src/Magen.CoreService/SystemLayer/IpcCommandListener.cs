namespace Magen.CoreService.SystemLayer;

using System;
using System.IO;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Magen.Shared.Traffic;
using Magen.Shared.SystemLayer;

/// <summary>
/// Phase 6: IPC Command Listener.
/// Listens on a Named Pipe for external commands: PING, STATUS, UNINSTALL.
///
/// Security model:
///   - UNINSTALL requires a password that is verified against a DPAPI-protected
///     PBKDF2 hash stored in the registry (set during installation).
///   - The password is never stored in plaintext or hardcoded.
///   - DPAPI ensures only SYSTEM on this machine can read the hash.
/// </summary>
public sealed class IpcCommandListener : IDisposable
{
    private readonly ILogger<IpcCommandListener> _logger;
    private readonly ITrafficManager _trafficManager;
    private readonly SecurityDescriptorHelper _securityHelper;
    private readonly IHostApplicationLifetime _appLifetime;
    private CancellationTokenSource? _cts;
    private Task? _listenerTask;

    private const string CommandPipeName = "MagenCommandPipe";
    private const string RegistryKeyPath = @"SOFTWARE\Magen";
    private const string RegistryHashValue = "UninstallHash";
    private const string RegistrySaltValue = "UninstallSalt";
    private const int Pbkdf2Iterations = 100_000;
    private const int HashSizeBytes = 32;

    public IpcCommandListener(
        ILogger<IpcCommandListener> logger,
        ITrafficManager trafficManager,
        SecurityDescriptorHelper securityHelper,
        IHostApplicationLifetime appLifetime)
    {
        _logger = logger;
        _trafficManager = trafficManager;
        _securityHelper = securityHelper;
        _appLifetime = appLifetime;
    }

    public void Start(CancellationToken parentToken)
    {
        _cts = CancellationTokenSource.CreateLinkedTokenSource(parentToken);
        _listenerTask = Task.Run(() => ListenLoopAsync(_cts.Token), _cts.Token);
        _logger.LogInformation("IPC Command Listener started on pipe: {PipeName}", CommandPipeName);
    }

    private async Task ListenLoopAsync(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            try
            {
                // S-1: Restrict pipe access to SYSTEM and Administrators only.
                // Prevents unauthorized local users from connecting (DoS via holding
                // the single-instance pipe busy, or information leakage via STATUS/PING).
                var pipeSecurity = new PipeSecurity();
                pipeSecurity.AddAccessRule(new PipeAccessRule(
                    new System.Security.Principal.SecurityIdentifier(
                        System.Security.Principal.WellKnownSidType.LocalSystemSid, null),
                    PipeAccessRights.FullControl, 
                    System.Security.AccessControl.AccessControlType.Allow));
                pipeSecurity.AddAccessRule(new PipeAccessRule(
                    new System.Security.Principal.SecurityIdentifier(
                        System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid, null),
                    PipeAccessRights.FullControl,
                    System.Security.AccessControl.AccessControlType.Allow));

                using var pipeServer = NamedPipeServerStreamAcl.Create(
                    CommandPipeName, PipeDirection.InOut, 1,
                    PipeTransmissionMode.Message, PipeOptions.Asynchronous,
                    inBufferSize: 0, outBufferSize: 0, pipeSecurity);

                _logger.LogTrace("IPC Command Listener waiting for connection...");
                await pipeServer.WaitForConnectionAsync(token);
                _logger.LogInformation("IPC client connected.");

                using var reader = new StreamReader(pipeServer);
                using var writer = new StreamWriter(pipeServer) { AutoFlush = true };

                string? command = await reader.ReadLineAsync(token);
                if (string.IsNullOrWhiteSpace(command))
                {
                    await writer.WriteLineAsync("ERR|EMPTY_COMMAND");
                    continue;
                }

                _logger.LogInformation("Received IPC command: {Command}", command.Split('|')[0]);
                await HandleCommandAsync(command.Trim(), writer, token);

                pipeServer.Disconnect();
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                if (!token.IsCancellationRequested)
                {
                    _logger.LogWarning(ex, "IPC Command Listener error. Restarting listener.");
                    await Task.Delay(1000, token);
                }
            }
        }
    }

    private async Task HandleCommandAsync(string command, StreamWriter writer, CancellationToken token)
    {
        string[] parts = command.Split('|');
        string action = parts[0].ToUpperInvariant();

        switch (action)
        {
            case "PING":
                await writer.WriteLineAsync("OK|PONG");
                break;
            case "STATUS":
                await writer.WriteLineAsync("OK|SERVICE_RUNNING");
                break;
            case "UNINSTALL":
                await HandleUninstallAsync(parts, writer);
                break;
            default:
                await writer.WriteLineAsync($"ERR|UNKNOWN_COMMAND:{action}");
                _logger.LogWarning("Unknown IPC command: {Action}", action);
                break;
        }
    }

    /// <summary>
    /// Password-protected uninstall:
    /// 1. Client sends: UNINSTALL|password
    /// 2. Server verifies against DPAPI-protected PBKDF2 hash in registry
    /// 3. If valid: restore SDDL → remove WFP filters → stop watchdog → self-exit
    /// </summary>
    private async Task HandleUninstallAsync(string[] parts, StreamWriter writer)
    {
        if (parts.Length < 2 || string.IsNullOrEmpty(parts[1]))
        {
            await writer.WriteLineAsync("ERR|PASSWORD_REQUIRED");
            return;
        }

        if (!VerifyUninstallPassword(parts[1]))
        {
            _logger.LogWarning("SECURITY: Invalid uninstall password attempt via IPC.");
            await writer.WriteLineAsync("ERR|INVALID_PASSWORD");
            return;
        }

        _logger.LogWarning("UNINSTALL command received with valid password. Initiating safe removal...");
        await writer.WriteLineAsync("OK|UNINSTALL_STARTING");

        try
        {
            _securityHelper.RestoreServiceSecurity("MagenCore");
            _securityHelper.RestoreServiceSecurity("MagenWatchdog");

            _trafficManager.CleanupPersistentFilters();

            try
            {
                using var watchdogController = new System.ServiceProcess.ServiceController("MagenWatchdog");
                if (watchdogController.Status != System.ServiceProcess.ServiceControllerStatus.Stopped)
                {
                    watchdogController.Stop();
                    watchdogController.WaitForStatus(
                        System.ServiceProcess.ServiceControllerStatus.Stopped,
                        TimeSpan.FromSeconds(15));
                }
            }
            catch (Exception stopEx)
            {
                _logger.LogWarning(stopEx, "Could not stop MagenWatchdog cleanly during uninstall.");
            }

            await writer.WriteLineAsync("OK|UNINSTALL_COMPLETE");
            _logger.LogWarning("Uninstall sequence complete. Services can now be deleted.");

            // Gracefully stop the host — triggers Worker.StopAsync() for proper cleanup
            _appLifetime.StopApplication();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error during uninstall sequence.");
            await writer.WriteLineAsync($"ERR|UNINSTALL_FAILED:{ex.Message}");
        }
    }

    // ─── DPAPI + PBKDF2 Password Verification ───

    /// <summary>
    /// Verifies the provided password against the DPAPI-protected PBKDF2 hash
    /// stored in HKLM\SOFTWARE\Magen during installation.
    /// </summary>
    private bool VerifyUninstallPassword(string password)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(RegistryKeyPath);
            if (key == null)
            {
                _logger.LogError("Registry key {Path} not found. Was the installer run?", RegistryKeyPath);
                return false;
            }

            byte[]? encryptedHash = key.GetValue(RegistryHashValue) as byte[];
            byte[]? encryptedSalt = key.GetValue(RegistrySaltValue) as byte[];

            if (encryptedHash == null || encryptedSalt == null)
            {
                _logger.LogError("Uninstall password hash/salt not found in registry.");
                return false;
            }

            // Decrypt via DPAPI (LocalMachine scope — only SYSTEM on this machine can decrypt)
            byte[] storedHash = ProtectedData.Unprotect(encryptedHash, null, DataProtectionScope.LocalMachine);
            byte[] salt = ProtectedData.Unprotect(encryptedSalt, null, DataProtectionScope.LocalMachine);

            // Derive hash from provided password using same salt
            byte[] computedHash = Rfc2898DeriveBytes.Pbkdf2(
                Encoding.UTF8.GetBytes(password), salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, HashSizeBytes);

            return CryptographicOperations.FixedTimeEquals(storedHash, computedHash);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to verify uninstall password.");
            return false;
        }
    }

    /// <summary>
    /// Static helper for the installer to set the initial uninstall password.
    /// Call this during service installation to store the DPAPI-protected hash.
    /// </summary>
    public static void SetUninstallPassword(string password)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(password), salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, HashSizeBytes);

        // Encrypt with DPAPI (LocalMachine scope)
        byte[] encryptedHash = ProtectedData.Protect(hash, null, DataProtectionScope.LocalMachine);
        byte[] encryptedSalt = ProtectedData.Protect(salt, null, DataProtectionScope.LocalMachine);

        using var key = Registry.LocalMachine.CreateSubKey(RegistryKeyPath);
        key.SetValue(RegistryHashValue, encryptedHash, RegistryValueKind.Binary);
        key.SetValue(RegistrySaltValue, encryptedSalt, RegistryValueKind.Binary);
    }

    public void Dispose()
    {
        if (_cts != null && !_cts.IsCancellationRequested)
        {
            _cts.Cancel();
            _listenerTask?.Wait(2000);
            _cts.Dispose();
        }
    }
}
