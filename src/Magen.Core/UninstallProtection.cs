namespace Magen.Core;

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Globalization;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Magen.Shared;

/// <summary>
/// UNINSTALL password verification (v2.1 Fixed Release):
/// • Storage: PBKDF2-SHA256 using Constants.Pbkdf2Iterations (600,000), 32B hash,
///   16B per-install random salt, each DPAPI LocalMachine wrapped.
/// • Comparison: CryptographicOperations.FixedTimeEquals (timing-safe).
/// </summary>
internal static class UninstallVerifier
{
    /// <summary>Installer-side seeding (SetUninstallPassword semantics).</summary>
    public static (byte[] protectedHash, byte[] protectedSalt) SeedPassword(
        string password,
        Func<byte[], DataProtectionScope, byte[]>? protect = null)
    {
        protect ??= StaticProtectForTests;
        var salt = RandomNumberGenerator.GetBytes(Constants.Pbkdf2SaltSizeBytes);
        var hash = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(password),
            salt,
            Constants.Pbkdf2Iterations,
            HashAlgorithmName.SHA256,
            Constants.Pbkdf2HashSizeBytes);

        return (protect(hash, DataProtectionScope.LocalMachine),
                protect(salt, DataProtectionScope.LocalMachine));
    }

    /// <summary>Timing-safe verification. Never throws on bad input — returns false.</summary>
    public static bool Verify(
        string password,
        byte[] storedHash,
        byte[] salt,
        Func<byte[], DataProtectionScope, byte[]>? unprotect = null,
        bool applyAcl = true)
    {
        try
        {
            if (string.IsNullOrEmpty(password)
                || storedHash.Length != Constants.Pbkdf2HashSizeBytes
                || salt.Length < 8)
            {
                return false;
            }

            var computed = Rfc2898DeriveBytes.Pbkdf2(
                Encoding.UTF8.GetBytes(password),
                salt,
                Constants.Pbkdf2Iterations,
                HashAlgorithmName.SHA256,
                Constants.Pbkdf2HashSizeBytes);

            return CryptographicOperations.FixedTimeEquals(storedHash, computed);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    /// <summary>Test double standing in for DPAPI (which needs a real machine context).</summary>
    private static byte[] StaticProtectForTests(byte[] input, DataProtectionScope scope)
        => (byte[])input.Clone();

    /// <summary>Big-endian port writer used by control-plane framing tests.</summary>
    public static void WriteU16BigEndian(Span<byte> dst, ushort value)
        => BinaryPrimitives.WriteUInt16BigEndian(dst, value);
}

/// <summary>
/// PRODUCTION secret store for the uninstall credential (v2.6.2 Hardened).
/// • DPAPI LocalMachine + build-pinned entropy.
/// • Stored under %ProgramData%\Magen\secrets with SYSTEM-only FullControl ACL when running as LocalSystem
///   (and SYSTEM + Administrators write access during interactive elevated installer CLI, CORE-05).
/// • Persisted exponential backoff lockout after consecutive failed attempts.
/// • Single-use offline recovery key invalidated after successful reset (CORE-11).
/// • DPAPI-wrapped 32-byte AES-256 config encryption key provisioning (CORE-02).
/// </summary>
internal sealed class DpapiMachineSecretStore
{
    public const string HashFileName = "uninstall.hash.bin";
    public const string SaltFileName = "uninstall.salt.bin";
    public const string LockoutFileName = "uninstall.lockout.bin";
    internal const string LockoutShadowFileName = "uninstall.lockout.bak";
    public const string StageFileName = "uninstall.stage.bin";
    public const string RecoveryEmailFileName = "recovery.email.bin";
    public const string RecoveryKeyHashFileName = "recovery.key.hash.bin";
    public const string RecoveryKeySaltFileName = "recovery.key.salt.bin";
    public const string ConfigKeyFileName = "config.key.bin";
    public const int MinPasswordLength = 8;
    public const int MaxRecoveryEmailUtf8Bytes = 128;
    public const int ClockRollbackToleranceSeconds = 60;

    public const int FreeAttemptsBeforeBackoff = 3;
    public const int BaseBackoffSeconds = 5;
    public const int MaxBackoffSeconds = 3600;

    private static readonly byte[] Entropy =
        "Magen2.1::Uninstall::v2::entropy"u8.ToArray();

    private readonly string _dir;
    private readonly Func<byte[], DataProtectionScope, byte[]> _protect;
    private readonly Func<byte[], DataProtectionScope, byte[]> _unprotect;
    private readonly Func<DateTimeOffset> _clock;
    private readonly object _lockoutGate = new();
    private readonly string _crossProcessMutexName;
    private readonly TimeSpan _crossProcessLockTimeout;
    [ThreadStatic] private static Dictionary<string, int>? _crossProcessLockDepths;
    private int _localMutexFallbackLogged;
    private DateTimeOffset _lastSeenUtcWatermark = DateTimeOffset.MinValue;
    private LockoutState? _lastKnownLockout;
    private sealed record StagedUninstallAuth(string StageToken, string AuthorizedVia, DateTimeOffset ExpiresUtc);
    private StagedUninstallAuth? _stagedUninstall;

    public bool ApplyAcl { get; }
    public string SecretsDirectory => _dir;

    public DpapiMachineSecretStore(
        string? dir = null,
        Func<byte[], DataProtectionScope, byte[]>? protect = null,
        Func<byte[], DataProtectionScope, byte[]>? unprotect = null,
        bool applyAcl = true,
        Func<DateTimeOffset>? clock = null,
        TimeSpan? crossProcessLockTimeout = null)
    {
        ApplyAcl = applyAcl;
        _dir = dir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Magen", "secrets");
        _protect = protect ?? ((data, scope)
            => ProtectedData.Protect(data, Entropy, scope));
        _unprotect = unprotect ?? ((data, scope)
            => ProtectedData.Unprotect(data, Entropy, scope));
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _crossProcessLockTimeout = crossProcessLockTimeout is { Ticks: > 0 } t
            ? t
            : TimeSpan.FromSeconds(10);
        var normDir = Path.GetFullPath(_dir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).ToLowerInvariant();
        var dirHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normDir)))[..16];
        _crossProcessMutexName = OperatingSystem.IsWindows()
            ? $"Global\\MagenLockout_{dirHash}"
            : $"MagenLockout_{dirHash}";
    }

    // What/How/Why (SCR-20261223-12, MED-22):
    // - What: Cross-process synchronization around uninstall.lockout.bin and secret mutations.
    // - How: Acquires an in-process lock (_lockoutGate) plus a per-directory Named OS Mutex
    //   (falling back to Local\ if Global\ denies access on non-elevated Windows accounts, and
    //   recovering safely from AbandonedMutexException if a previous CLI process crashed).
    // - Why: Eliminates cross-process race windows between MagenCore and MagenCore --prepare-uninstall CLI.
    private T WithCrossProcessLock<T>(Func<T> action)
    {
        lock (_lockoutGate)
        {
            var depths = _crossProcessLockDepths ??= new Dictionary<string, int>(StringComparer.Ordinal);
            if (depths.TryGetValue(_crossProcessMutexName, out var depth) && depth > 0)
            {
                depths[_crossProcessMutexName] = depth + 1;
                try { return action(); }
                finally
                {
                    if (depth == 0) depths.Remove(_crossProcessMutexName);
                    else depths[_crossProcessMutexName] = depth;
                }
            }

            Mutex? mutex = null;
            bool acquired = false;
            try
            {
                try
                {
                    mutex = new Mutex(false, _crossProcessMutexName);
                }
                catch (UnauthorizedAccessException)
                {
                    if (Interlocked.Exchange(ref _localMutexFallbackLogged, 1) == 0)
                        MagenTelemetry.Tamper("uninstall-lockout-mutex-fallback-local");
                    if (_crossProcessMutexName.StartsWith("Global\\", StringComparison.Ordinal))
                        mutex = new Mutex(false, "Local\\" + _crossProcessMutexName["Global\\".Length..]);
                }

                if (mutex is not null)
                {
                    try
                    {
                        acquired = mutex.WaitOne(_crossProcessLockTimeout);
                    }
                    catch (AbandonedMutexException)
                    {
                        MagenTelemetry.Tamper("uninstall-lockout-mutex-abandoned");
                        acquired = true;
                    }

                    if (!acquired)
                        throw new TimeoutException($"Timed out waiting for cross-process lockout mutex '{_crossProcessMutexName}'.");
                }

                depths[_crossProcessMutexName] = 1;
                try { return action(); }
                finally { depths.Remove(_crossProcessMutexName); }
            }
            finally
            {
                if (acquired && mutex is not null)
                {
                    try { mutex.ReleaseMutex(); } catch (ApplicationException) { }
                }
                mutex?.Dispose();
            }
        }
    }

    private void WithCrossProcessLock(Action action)
        => WithCrossProcessLock<int>(() => { action(); return 0; });

    /// <summary>
    /// Loads or provisions the persistent 32-byte AES-256-GCM config encryption key wrapped with DPAPI LocalMachine.
    /// </summary>
    /// <remarks>
    /// What/How/Why (CORE-02): Enables MGC2 AES-256-GCM encryption at rest in production DI while
    /// returning null safely in restricted/non-Windows test environments where DPAPI or directory writes fail.
    /// </remarks>
    private static readonly byte[] HkdfInfoConfigMgc2 = "magen-mgc2-config-v2"u8.ToArray();
    private static readonly byte[] HkdfInfoAuditHmac  = "magen-audit-hmac-v2"u8.ToArray();

    private byte[]? TryGetOrCreateMasterSecret32()
    {
        return WithCrossProcessLock<byte[]?>(() =>
        {
            var path = Path.Combine(_dir, ConfigKeyFileName);
            try
            {
                if (File.Exists(path))
                {
                    var existing = _unprotect(File.ReadAllBytes(path), DataProtectionScope.LocalMachine);
                    if (existing.Length == 32)
                        return existing;

                    // HIGH-21b (SCR-20261221-01): Fail-closed without overwriting a corrupt/truncated master key file.
                    MagenTelemetry.Tamper("master-secret-corrupt-length");
                    return null;
                }

                if (ApplyAcl) SecureDirectoryAcl.EnsureSystemOnlyDirectory(_dir, allowAdminDuringInstaller: true);
                else Directory.CreateDirectory(_dir);
                var key = RandomNumberGenerator.GetBytes(32);
                var protectedKey = _protect(key, DataProtectionScope.LocalMachine);
                WriteAtomic(path, protectedKey);
                return key;
            }
            catch (Exception ex) when (ex is IOException or CryptographicException
                                           or UnauthorizedAccessException or PlatformNotSupportedException)
            {
                return null;
            }
        });
    }

    /// <summary>
    /// Derives the 32-byte MGC2 AES-256-GCM config key via HKDF-SHA256 domain separation ("magen-mgc2-config-v2") [R07-P1-01].
    /// </summary>
    public byte[]? TryGetOrCreateConfigEncryptionKey32()
    {
        var master = TryGetOrCreateMasterSecret32();
        if (master is null) return null;
        return HKDF.DeriveKey(HashAlgorithmName.SHA256, master, 32, salt: Entropy, info: HkdfInfoConfigMgc2);
    }

    /// <summary>
    /// Derives a cryptographically separate 32-byte HMAC-SHA256 key for the tamper-evident audit chain ("magen-audit-hmac-v2") [R07-P1-01].
    /// </summary>
    public byte[]? TryGetOrCreateAuditHmacKey32()
    {
        var master = TryGetOrCreateMasterSecret32();
        if (master is null) return null;
        return HKDF.DeriveKey(HashAlgorithmName.SHA256, master, 32, salt: Entropy, info: HkdfInfoAuditHmac);
    }

    /// <summary>
    /// Returns the decrypted recovery/trustee email strictly for local RSA-OAEP sealing inside MAGEN-R2 challenges.
    /// </summary>
    internal string? GetRecoveryEmailPlaintext()
    {
        try
        {
            var path = Path.Combine(_dir, RecoveryEmailFileName);
            if (!File.Exists(path)) return null;
            var plain = Encoding.UTF8.GetString(_unprotect(File.ReadAllBytes(path), DataProtectionScope.LocalMachine));
            return string.IsNullOrWhiteSpace(plain) ? null : NormalizeEmail(plain);
        }
        catch (Exception ex) when (ex is IOException or CryptographicException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>Derive + protect + persist at installer boundary.</summary>
    public void SavePassword(string password)
    {
        WithCrossProcessLock(() =>
        {
            // BUG-15: Lock down directory BEFORE writing any secret files (eliminates ACL TOCTOU).
            Directory.CreateDirectory(_dir);
            if (ApplyAcl) LockDownDirectory(_dir);
            var (hash, salt) = UninstallVerifier.SeedPassword(password, (d, s) => _protect(d, s));
            WriteAtomic(Path.Combine(_dir, HashFileName), hash);
            WriteAtomic(Path.Combine(_dir, SaltFileName), salt);
            SaveLockoutState(new LockoutState(0, DateTimeOffset.MinValue, _clock()));
        });
    }

    /// <summary>
    /// Returns true once an uninstall/admin password has been provisioned on this machine.
    /// SCR-20261213-01 (F-094): Fails CLOSED (returns true) if the secrets directory exists
    /// with a SYSTEM-only DACL that denies traversal to the calling process, preventing local
    /// Admin uninstall bypass via --prepare-uninstall after MagenCore locks down secrets/.
    /// </summary>
    public bool HasPassword()
    {
        var hashPath = Path.Combine(_dir, HashFileName);
        var saltPath = Path.Combine(_dir, SaltFileName);
        // Wave43 G3: Fail closed if EITHER hash or salt file exists (partial deletion cannot bypass auth).
        if (File.Exists(hashPath) || File.Exists(saltPath))
            return true;

        if (Directory.Exists(_dir))
        {
            try
            {
                _ = Directory.EnumerateFileSystemEntries(_dir).FirstOrDefault();
            }
            catch (UnauthorizedAccessException)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Normalizes a recovery email address (trim + lowercase ASCII/UTF-8).</summary>
    public static string NormalizeEmail(string email) =>
        (email ?? string.Empty).Trim().ToLowerInvariant();

    // What/How/Why (SCR-20261223-12, MED-23):
    // - What: Validates recovery/trustee emails before storage and MAGEN-R2 RSA-OAEP sealing.
    // - How: Rejects '|' (MAGEN-R2 pipe field delimiter), ASCII control characters (<0x20 / 0x7F),
    //   whitespace, missing '@' or '.', and UTF-8 lengths exceeding MaxRecoveryEmailUtf8Bytes (128B).
    // - Why: Prevents pipe-delimiter injection into MAGEN-R2 payloads and RSA-2048 OAEP-SHA256
    //   190-byte CryptographicException overflows.
    public static bool IsValidRecoveryEmail(string? email, out string? error)
    {
        var norm = NormalizeEmail(email ?? string.Empty);
        if (string.IsNullOrWhiteSpace(norm))
        {
            error = "A valid recovery email address is required.";
            return false;
        }
        if (norm.Contains('|'))
        {
            error = "Recovery email must not contain the '|' delimiter character.";
            return false;
        }
        if (ContainsUnpairedSurrogate(norm))
        {
            error = "Recovery email must not contain unpaired UTF-16 surrogate characters.";
            return false;
        }
        foreach (var rune in norm.EnumerateRunes())
        {
            if (Rune.IsControl(rune) || Rune.IsWhiteSpace(rune) || Rune.GetUnicodeCategory(rune) == UnicodeCategory.Format)
            {
                error = "Recovery email must not contain whitespace, control, or BiDi/format characters.";
                return false;
            }
        }
        int atIdx = norm.IndexOf('@');
        if (atIdx <= 0 || atIdx != norm.LastIndexOf('@') || atIdx == norm.Length - 1)
        {
            error = "A valid recovery email address is required.";
            return false;
        }
        var domain = norm.AsSpan(atIdx + 1);
        if (!domain.Contains('.') || domain[0] == '.' || domain[^1] == '.' || domain.IndexOf("..", StringComparison.Ordinal) >= 0)
        {
            error = "A valid recovery email address is required.";
            return false;
        }
        if (Encoding.UTF8.GetByteCount(norm) > MaxRecoveryEmailUtf8Bytes)
        {
            error = $"Recovery email exceeds maximum length of {MaxRecoveryEmailUtf8Bytes} bytes.";
            return false;
        }
        error = null;
        return true;
    }

    internal static bool ContainsUnpairedSurrogate(string value)
    {
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (char.IsHighSurrogate(c))
            {
                if (i + 1 >= value.Length || !char.IsLowSurrogate(value[i + 1]))
                    return true;
                i++;
            }
            else if (char.IsLowSurrogate(c))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Computes the lowercase SHA-256 hex digest of a normalized recovery email.</summary>
    public static string HashEmailHex(string email)
    {
        var norm = NormalizeEmail(email);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(norm))).ToLowerInvariant();
    }

    /// <summary>
    /// Initial setup: stores PBKDF2-600K password, DPAPI-encrypted recovery email (never leaves the PC),
    /// and generates a one-time printable offline recovery key (PBKDF2-600K stored).
    /// </summary>
    /// <remarks>
    /// What/How/Why (CORE-07): Guards HasPassword() check and initial credential persistence under
    /// _lockoutGate to eliminate concurrent /api/auth/setup TOCTOU races.
    /// </remarks>
    public (bool Ok, string? Error, string? OfflineRecoveryKey) SetupPassword(string password, string recoveryEmail)
    {
        if (string.IsNullOrWhiteSpace(password) || password.Length < MinPasswordLength)
            return (false, $"Password must be at least {MinPasswordLength} characters.", null);

        var normEmail = NormalizeEmail(recoveryEmail);
        if (!IsValidRecoveryEmail(normEmail, out var emailErr))
            return (false, emailErr, null);

        return WithCrossProcessLock<(bool Ok, string? Error, string? OfflineRecoveryKey)>(() =>
        {
            if (HasPassword())
                return (false, "Password already configured.", null);

            SavePassword(password);
            SaveRecoveryEmail(normEmail);
            var offlineKey = GenerateAndSaveOfflineRecoveryKey();
            return (true, null, offlineKey);
        });
    }

    /// <summary>
    /// Changes the existing password after timing-safe verification of the current password
    /// (enforcing persisted exponential backoff lockout). Optionally updates recovery email.
    /// </summary>
    public (bool Ok, string? Error) ChangePassword(string currentPassword, string newPassword, string? newRecoveryEmail = null)
    {
        if (string.IsNullOrWhiteSpace(newPassword) || newPassword.Length < MinPasswordLength)
            return (false, $"New password must be at least {MinPasswordLength} characters.");

        return WithCrossProcessLock<(bool Ok, string? Error)>(() =>
        {
            if (!VerifyPassword(currentPassword))
                return (false, "Current password is incorrect or account is temporarily locked out.");

            if (!string.IsNullOrWhiteSpace(newRecoveryEmail))
            {
                var normEmail = NormalizeEmail(newRecoveryEmail);
                if (!IsValidRecoveryEmail(normEmail, out var emailErr))
                    return (false, emailErr);
                SaveRecoveryEmail(normEmail);
            }

            SavePassword(newPassword);
            return (true, null);
        });
    }

    /// <summary>Persists the user's recovery email encrypted at rest via DPAPI LocalMachine + SYSTEM ACL.</summary>
    public void SaveRecoveryEmail(string recoveryEmail)
    {
        var norm = NormalizeEmail(recoveryEmail);
        if (!IsValidRecoveryEmail(norm, out var emailErr))
            throw new ArgumentException(emailErr, nameof(recoveryEmail));
        WithCrossProcessLock(() =>
        {
            Directory.CreateDirectory(_dir);
            if (ApplyAcl) LockDownDirectory(_dir);
            var protectedBytes = _protect(Encoding.UTF8.GetBytes(norm), DataProtectionScope.LocalMachine);
            WriteAtomic(Path.Combine(_dir, RecoveryEmailFileName), protectedBytes);
        });
    }

    /// <summary>Returns the SHA-256 hex digest of the stored recovery email, or null if not configured.</summary>
    public string? GetRecoveryEmailHashHex()
    {
        var raw = TryLoadRecoveryEmail();
        return raw is null ? null : HashEmailHex(raw);
    }

    /// <summary>Returns a privacy-masked view of the stored recovery email (e.g. y***n@gmail.com).</summary>
    public string? GetMaskedRecoveryEmail()
    {
        var email = TryLoadRecoveryEmail();
        if (string.IsNullOrEmpty(email)) return null;
        var at = email.IndexOf('@');
        if (at <= 1) return "***" + (at >= 0 ? email[at..] : string.Empty);
        var local = email[..at];
        var domain = email[at..];
        return local.Length <= 2
            ? $"{local[0]}***{domain}"
            : $"{local[0]}***{local[^1]}{domain}";
    }

    private string? TryLoadRecoveryEmail()
    {
        var path = Path.Combine(_dir, RecoveryEmailFileName);
        if (!File.Exists(path)) return null;
        try
        {
            var raw = _unprotect(File.ReadAllBytes(path), DataProtectionScope.LocalMachine);
            return Encoding.UTF8.GetString(raw);
        }
        catch (Exception ex) when (ex is IOException or CryptographicException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>Generates a 20-char random offline recovery key (MAGEN-XXXX-XXXX-XXXX-XXXX) and stores its PBKDF2 hash.</summary>
    public string GenerateAndSaveOfflineRecoveryKey()
    {
        const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // unambiguous Base32
        Span<byte> rnd = stackalloc byte[16];
        RandomNumberGenerator.Fill(rnd);
        var sb = new StringBuilder("MAGEN-");
        for (int i = 0; i < 16; i++)
        {
            if (i > 0 && i % 4 == 0) sb.Append('-');
            sb.Append(alphabet[rnd[i] % alphabet.Length]);
        }
        var key = sb.ToString();

        return WithCrossProcessLock(() =>
        {
            Directory.CreateDirectory(_dir);
            if (ApplyAcl) LockDownDirectory(_dir);
            var (hash, salt) = UninstallVerifier.SeedPassword(key, (d, s) => _protect(d, s));
            WriteAtomic(Path.Combine(_dir, RecoveryKeyHashFileName), hash);
            WriteAtomic(Path.Combine(_dir, RecoveryKeySaltFileName), salt);
            return key;
        });
    }

    /// <summary>
    /// Verifies the one-time offline backup recovery key (under exponential lockout), resets the password,
    /// and invalidates the consumed recovery key so it cannot be reused (CORE-11).
    /// </summary>
    public (bool Ok, string? Error) VerifyOfflineRecoveryKeyAndResetPassword(string offlineRecoveryKey, string newPassword)
    {
        if (string.IsNullOrWhiteSpace(newPassword) || newPassword.Length < MinPasswordLength)
            return (false, $"New password must be at least {MinPasswordLength} characters.");

        return WithCrossProcessLock<(bool Ok, string? Error)>(() =>
        {
            var now = _clock();
            var state = LoadLockoutState();
            if (state.LockoutUntilUtc > now)
                return (false, "Too many failed attempts; please wait before retrying.");

            var normalizedKey = (offlineRecoveryKey ?? string.Empty).Trim().ToUpperInvariant();
            bool matched = false;
            var hashPath = Path.Combine(_dir, RecoveryKeyHashFileName);
            var saltPath = Path.Combine(_dir, RecoveryKeySaltFileName);
            try
            {
                if (File.Exists(hashPath) && File.Exists(saltPath))
                {
                    var hash = _unprotect(File.ReadAllBytes(hashPath), DataProtectionScope.LocalMachine);
                    var salt = _unprotect(File.ReadAllBytes(saltPath), DataProtectionScope.LocalMachine);
                    matched = UninstallVerifier.Verify(normalizedKey, hash, salt, (d, _) => d);
                }
            }
            catch (Exception ex) when (ex is IOException or CryptographicException or UnauthorizedAccessException)
            {
                matched = false;
            }

            if (!matched)
            {
                var nextFailures = state.FailedAttempts + 1;
                var lockoutUntil = DateTimeOffset.MinValue;
                if (nextFailures >= FreeAttemptsBeforeBackoff)
                {
                    var exponent = Math.Min(nextFailures - FreeAttemptsBeforeBackoff, 10);
                    var delaySeconds = Math.Min(MaxBackoffSeconds, BaseBackoffSeconds * (1 << exponent));
                    lockoutUntil = now.AddSeconds(delaySeconds);
                }
                SaveLockoutState(new LockoutState(nextFailures, lockoutUntil));
                return (false, "Invalid offline recovery key.");
            }

            SavePassword(newPassword);

            // CORE-11: Invalidate the single-use offline recovery key immediately after reset.
            try { if (File.Exists(hashPath)) File.Delete(hashPath); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            try { if (File.Exists(saltPath)) File.Delete(saltPath); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            return (true, null);
        });
    }

    /// <summary>Checks whether password verification is currently locked out.</summary>
    public bool IsLockedOut(out TimeSpan remaining)
    {
        var (locked, rem) = WithCrossProcessLock(() =>
        {
            var state = LoadLockoutState();
            var now = _clock();
            if (state.LockoutUntilUtc > now)
                return (true, state.LockoutUntilUtc - now);
            return (false, TimeSpan.Zero);
        });
        remaining = rem;
        return locked;
    }

    /// <summary>
    /// Load + unwrap + timing-safe verify with persisted exponential backoff lockout.
    /// Any failure or active lockout returns false.
    /// </summary>
    public bool VerifyPassword(string password)
    {
        return WithCrossProcessLock(() =>
        {
            var now = _clock();
            var state = LoadLockoutState();
            if (state.LockoutUntilUtc > now)
            {
                MagenTelemetry.Tamper("uninstall-lockout-active");
                return false;
            }

            bool matched;
            try
            {
                var hash = _unprotect(
                    File.ReadAllBytes(Path.Combine(_dir, HashFileName)),
                    DataProtectionScope.LocalMachine);
                var salt = _unprotect(
                    File.ReadAllBytes(Path.Combine(_dir, SaltFileName)),
                    DataProtectionScope.LocalMachine);
                matched = UninstallVerifier.Verify(password, hash, salt, (d, _) => d);
            }
            catch (Exception ex) when (ex is IOException or CryptographicException
                                           or UnauthorizedAccessException)
            {
                MagenTelemetry.Tamper("uninstall-secret read failed");
                matched = false;
            }

            if (matched)
            {
                if (state.FailedAttempts > 0 || state.LockoutUntilUtc > DateTimeOffset.MinValue)
                    SaveLockoutState(new LockoutState(0, DateTimeOffset.MinValue));
                return true;
            }

            var nextFailures = state.FailedAttempts + 1;
            var lockoutUntil = DateTimeOffset.MinValue;
            if (nextFailures >= FreeAttemptsBeforeBackoff)
            {
                var exponent = Math.Min(nextFailures - FreeAttemptsBeforeBackoff, 10);
                var delaySeconds = Math.Min(MaxBackoffSeconds, BaseBackoffSeconds * (1 << exponent));
                lockoutUntil = now.AddSeconds(delaySeconds);
            }

            SaveLockoutState(new LockoutState(nextFailures, lockoutUntil));
            return false;
        });
    }

    /// <summary>
    /// Atomically verifies an uninstall credential (admin password OR single-use offline recovery key)
    /// under a single shared lockout counter so trying an offline recovery key never triggers a
    /// double-strike lockout penalty across separate password + recovery-key checks.
    /// </summary>
    public bool TryAuthorizeUninstallCredential(string secret, out string authorizedVia)
        => TryStageUninstallAuthorization(secret, out authorizedVia, out _);

    /// <summary>
    /// HIGH-22 (SCR-20261221-01): Phase 1 of Two-Phase Commit uninstall authorization.
    /// Verifies password OR offline recovery key without rotating the password or deleting recovery.key.*
    /// until <see cref="TryCommitUninstallAuthorization"/> succeeds, preventing bricked hosts on failed MSI uninstalls.
    /// Blocks duplicate offline recovery key replay while a staged authorization is active.
    /// </summary>
    public bool TryStageUninstallAuthorization(
        string secret,
        out string authorizedVia,
        out string? stageToken,
        TimeSpan? stageTtl = null)
    {
        authorizedVia = string.Empty;
        stageToken = null;
        if (string.IsNullOrWhiteSpace(secret))
            return false;

        string localAuthorizedVia = string.Empty;
        string? localStageToken = null;
        bool staged = WithCrossProcessLock(() =>
        {
            var now = _clock();
            var activeStage = LoadActiveStagedUninstall(now);

            var state = LoadLockoutState();
            if (state.LockoutUntilUtc > now)
            {
                MagenTelemetry.Tamper("uninstall-lockout-active");
                return false;
            }

            // 1. Check primary uninstall password without penalizing lockout yet.
            bool passwordMatched = false;
            try
            {
                var hashPath = Path.Combine(_dir, HashFileName);
                var saltPath = Path.Combine(_dir, SaltFileName);
                if (File.Exists(hashPath) && File.Exists(saltPath))
                {
                    var hash = _unprotect(File.ReadAllBytes(hashPath), DataProtectionScope.LocalMachine);
                    var salt = _unprotect(File.ReadAllBytes(saltPath), DataProtectionScope.LocalMachine);
                    passwordMatched = UninstallVerifier.Verify(secret, hash, salt, (d, _) => d);
                }
            }
            catch (Exception ex) when (ex is IOException or CryptographicException or UnauthorizedAccessException)
            {
                MagenTelemetry.Tamper("uninstall-secret read failed");
                passwordMatched = false;
            }

            var ttl = stageTtl ?? TimeSpan.FromMinutes(2);
            if (ttl <= TimeSpan.Zero) ttl = TimeSpan.FromSeconds(1);

            if (passwordMatched)
            {
                if (state.FailedAttempts > 0 || state.LockoutUntilUtc > DateTimeOffset.MinValue)
                    SaveLockoutState(new LockoutState(0, DateTimeOffset.MinValue));
                localStageToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
                SaveStagedUninstall(new StagedUninstallAuth(localStageToken, "password", now.Add(ttl)));
                localAuthorizedVia = "password";
                return true;
            }

            // 2. Check single-use offline recovery key under the exact same attempt slot.
            // Block replay across both in-process and cross-process CLI calls while an offline-recovery-key stage is active (CORE-11 + HIGH-22).
            bool recoveryMatched = false;
            var recoveryAlreadyStaged = activeStage is { AuthorizedVia: "offline recovery key" }
                                        && now <= activeStage.ExpiresUtc;
            var recHashPath = Path.Combine(_dir, RecoveryKeyHashFileName);
            var recSaltPath = Path.Combine(_dir, RecoveryKeySaltFileName);
            if (!recoveryAlreadyStaged)
            {
                try
                {
                    if (File.Exists(recHashPath) && File.Exists(recSaltPath))
                    {
                        var recHash = _unprotect(File.ReadAllBytes(recHashPath), DataProtectionScope.LocalMachine);
                        var recSalt = _unprotect(File.ReadAllBytes(recSaltPath), DataProtectionScope.LocalMachine);
                        var normalizedKey = secret.Trim().ToUpperInvariant();
                        recoveryMatched = UninstallVerifier.Verify(normalizedKey, recHash, recSalt, (d, _) => d);
                    }
                }
                catch (Exception ex) when (ex is IOException or CryptographicException or UnauthorizedAccessException)
                {
                    recoveryMatched = false;
                }
            }

            if (recoveryMatched)
            {
                if (state.FailedAttempts > 0 || state.LockoutUntilUtc > DateTimeOffset.MinValue)
                    SaveLockoutState(new LockoutState(0, DateTimeOffset.MinValue));
                localStageToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
                SaveStagedUninstall(new StagedUninstallAuth(localStageToken, "offline recovery key", now.Add(ttl)));
                localAuthorizedVia = "offline recovery key";
                return true;
            }

            // 3. Record at most ONE failure for the combined credential check.
            var nextFailures = state.FailedAttempts + 1;
            var lockoutUntil = DateTimeOffset.MinValue;
            if (nextFailures >= FreeAttemptsBeforeBackoff)
            {
                var exponent = Math.Min(nextFailures - FreeAttemptsBeforeBackoff, 10);
                var delaySeconds = Math.Min(MaxBackoffSeconds, BaseBackoffSeconds * (1 << exponent));
                lockoutUntil = now.AddSeconds(delaySeconds);
            }

            SaveLockoutState(new LockoutState(nextFailures, lockoutUntil));
            return false;
        });
        authorizedVia = localAuthorizedVia;
        stageToken = localStageToken;
        return staged;
    }

    /// <summary>
    /// HIGH-22 (SCR-20261221-01): Phase 2 Commit — finalizes offline recovery key consumption
    /// (rotates password &amp; removes recovery.key.*) only after the uninstall action completes.
    /// </summary>
    public bool TryCommitUninstallAuthorization(string? stageToken)
    {
        if (string.IsNullOrWhiteSpace(stageToken))
            return false;

        return WithCrossProcessLock(() =>
        {
            var now = _clock();
            var activeStage = LoadActiveStagedUninstall(now);
            if (activeStage is null || now > activeStage.ExpiresUtc)
            {
                ClearStagedUninstall();
                return false;
            }

            var expected = Encoding.UTF8.GetBytes(activeStage.StageToken);
            var actual = Encoding.UTF8.GetBytes(stageToken.Trim());
            if (expected.Length != actual.Length || !CryptographicOperations.FixedTimeEquals(expected, actual))
                return false;

            var via = activeStage.AuthorizedVia;
            ClearStagedUninstall();

            if (string.Equals(via, "offline recovery key", StringComparison.Ordinal))
            {
                SavePassword(Guid.NewGuid().ToString("N"));
                var recHashPath = Path.Combine(_dir, RecoveryKeyHashFileName);
                var recSaltPath = Path.Combine(_dir, RecoveryKeySaltFileName);
                try { if (File.Exists(recHashPath)) File.Delete(recHashPath); } catch (IOException) { } catch (UnauthorizedAccessException) { }
                try { if (File.Exists(recSaltPath)) File.Delete(recSaltPath); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            }

            return true;
        });
    }

    /// <summary>
    /// HIGH-22 (SCR-20261221-01): Phase 2 Rollback — aborts a staged uninstall without touching
    /// the stored password or offline recovery key so the user can retry cleanly.
    /// </summary>
    public bool TryRollbackUninstallAuthorization(string? stageToken)
    {
        if (string.IsNullOrWhiteSpace(stageToken))
            return false;

        return WithCrossProcessLock(() =>
        {
            var activeStage = LoadActiveStagedUninstall(_clock());
            if (activeStage is null)
                return false;

            var expected = Encoding.UTF8.GetBytes(activeStage.StageToken);
            var actual = Encoding.UTF8.GetBytes(stageToken.Trim());
            if (expected.Length != actual.Length || !CryptographicOperations.FixedTimeEquals(expected, actual))
                return false;

            ClearStagedUninstall();
            return true;
        });
    }

    private StagedUninstallAuth? LoadActiveStagedUninstall(DateTimeOffset now)
    {
        var candidate = _stagedUninstall;
        if (candidate is null)
        {
            var path = Path.Combine(_dir, StageFileName);
            if (File.Exists(path))
            {
                try
                {
                    var raw = _unprotect(File.ReadAllBytes(path), DataProtectionScope.LocalMachine);
                    candidate = JsonSerializer.Deserialize<StagedUninstallAuth>(raw);
                }
                catch (Exception ex) when (ex is IOException or CryptographicException or JsonException or UnauthorizedAccessException)
                {
                    candidate = null;
                }
            }
        }

        if (candidate is not null && now > candidate.ExpiresUtc)
        {
            ClearStagedUninstall();
            return null;
        }

        _stagedUninstall = candidate;
        return candidate;
    }

    private void SaveStagedUninstall(StagedUninstallAuth stage)
    {
        _stagedUninstall = stage;
        try
        {
            Directory.CreateDirectory(_dir);
            if (ApplyAcl) LockDownDirectory(_dir);
            var raw = JsonSerializer.SerializeToUtf8Bytes(stage);
            var protectedBytes = _protect(raw, DataProtectionScope.LocalMachine);
            WriteAtomic(Path.Combine(_dir, StageFileName), protectedBytes);
        }
        catch (Exception ex) when (ex is IOException or CryptographicException or UnauthorizedAccessException)
        {
            MagenTelemetry.Tamper("uninstall-stage-persist-failed");
        }
    }

    private void ClearStagedUninstall()
    {
        _stagedUninstall = null;
        var path = Path.Combine(_dir, StageFileName);
        try { if (File.Exists(path)) File.Delete(path); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    /// <summary>
    /// SCR-20261213-01 (F-087): Records a failed external credential verification attempt
    /// (e.g., invalid /api/auth/recovery/verify token) into the persisted exponential-backoff lockout state.
    /// </summary>
    internal void RecordFailedAttempt()
    {
        WithCrossProcessLock(() =>
        {
            var now = _clock();
            var state = LoadLockoutState();
            var nextFailures = state.FailedAttempts + 1;
            var lockoutUntil = DateTimeOffset.MinValue;
            if (nextFailures >= FreeAttemptsBeforeBackoff)
            {
                var exponent = Math.Min(nextFailures - FreeAttemptsBeforeBackoff, 10);
                var delaySeconds = Math.Min(MaxBackoffSeconds, BaseBackoffSeconds * (1 << exponent));
                lockoutUntil = now.AddSeconds(delaySeconds);
            }
            SaveLockoutState(new LockoutState(nextFailures, lockoutUntil));
        });
    }

    private LockoutState? TryReadLockoutFile(string path)
    {
        if (!File.Exists(path)) return null;
        var raw = _unprotect(File.ReadAllBytes(path), DataProtectionScope.LocalMachine);
        return JsonSerializer.Deserialize<LockoutState>(raw);
    }

    // What/How/Why (SCR-20261223-12, MED-22):
    // - What: Hardens uninstall.lockout.bin against deletion, corruption, downgrade (1h -> 5s), and
    //   false-positive NTP clock adjustments.
    // - How:
    //   1. Maintains a DPAPI-protected shadow copy (uninstall.lockout.bak) + in-memory _lastKnownLockout.
    //   2. If uninstall.lockout.bin is deleted while a shadow copy or prior lockout exists, restores and
    //      escalates the lockout rather than resetting FailedAttempts to 0.
    //   3. If uninstall.lockout.bin is corrupted, preserves/escalates the higher of shadow/_lastKnownLockout
    //      instead of downgrading a 1-hour lockout to BaseBackoffSeconds (5s).
    //   4. Allows ClockRollbackToleranceSeconds (60s) of NTP backward clock skew without false tamper lockout.
    // - Why: Blocks local lockout-reset tampering while preventing benign NTP syncs from locking out admins.
    private LockoutState LoadLockoutState()
    {
        var path = Path.Combine(_dir, LockoutFileName);
        var shadowPath = Path.Combine(_dir, LockoutShadowFileName);
        var now = _clock();

        if (!File.Exists(path))
        {
            LockoutState? recovered = null;
            if (File.Exists(shadowPath))
            {
                try { recovered = TryReadLockoutFile(shadowPath); }
                catch (Exception ex) when (ex is IOException or CryptographicException or JsonException or UnauthorizedAccessException)
                {
                    recovered = null;
                }
            }

            if (recovered is null && _lastKnownLockout is { FailedAttempts: > 0 })
                recovered = _lastKnownLockout;

            if (recovered is not null && (recovered.FailedAttempts > 0 || recovered.LockoutUntilUtc > now))
            {
                MagenTelemetry.Tamper("uninstall-lockout-file-deleted");
                var escalated = EscalateTamperedLockout(recovered, now);
                SaveLockoutState(escalated);
                return escalated;
            }

            if (File.Exists(shadowPath) && recovered is null)
            {
                MagenTelemetry.Tamper("uninstall-lockout-file-deleted");
                var escalated = EscalateTamperedLockout(_lastKnownLockout, now);
                SaveLockoutState(escalated);
                return escalated;
            }

            // MED-22 (v3): Cold-start dual-file deletion defense — SavePassword() always initializes both
            // uninstall.lockout.bin and uninstall.lockout.bak alongside uninstall.hash.bin/salt.bin.
            // If both lockout files are missing while credentials exist, escalate instead of resetting to 0.
            if (File.Exists(Path.Combine(_dir, HashFileName)) || File.Exists(Path.Combine(_dir, SaltFileName)))
            {
                MagenTelemetry.Tamper("uninstall-lockout-file-deleted");
                var escalated = EscalateTamperedLockout(_lastKnownLockout, now);
                SaveLockoutState(escalated);
                return escalated;
            }

            return new LockoutState(0, DateTimeOffset.MinValue, now);
        }

        try
        {
            var loaded = TryReadLockoutFile(path);
            if (loaded is null)
                throw new JsonException("Deserialized lockout state was null.");

            if (loaded.LastSeenUtc > _lastSeenUtcWatermark)
                _lastSeenUtcWatermark = loaded.LastSeenUtc;

            // MED-22: 60-second NTP clock-skew tolerance — only genuine rollbacks (> 60s) trigger fail-closed cooldown.
            if (loaded.LastSeenUtc > now + TimeSpan.FromSeconds(ClockRollbackToleranceSeconds))
            {
                MagenTelemetry.Tamper("uninstall-lockout-clock-rollback");
                var penaltyUntil = now.AddSeconds(BaseBackoffSeconds);
                var effectiveUntil = loaded.LockoutUntilUtc > penaltyUntil ? loaded.LockoutUntilUtc : penaltyUntil;
                var rolled = new LockoutState(Math.Max(loaded.FailedAttempts, FreeAttemptsBeforeBackoff), effectiveUntil, loaded.LastSeenUtc);
                _lastKnownLockout = rolled;
                return rolled;
            }

            _lastKnownLockout = loaded;
            return loaded;
        }
        catch (Exception ex) when (ex is IOException or CryptographicException
                                       or JsonException or UnauthorizedAccessException)
        {
            // MED-22: Never reset or downgrade lockout on corruption — recover from shadow/_lastKnownLockout and escalate.
            MagenTelemetry.Tamper("uninstall-lockout-state-corrupted");
            LockoutState? fallback = _lastKnownLockout;
            if (File.Exists(shadowPath))
            {
                try
                {
                    var shadow = TryReadLockoutFile(shadowPath);
                    if (shadow is not null && (fallback is null || shadow.FailedAttempts > fallback.FailedAttempts || shadow.LockoutUntilUtc > fallback.LockoutUntilUtc))
                        fallback = shadow;
                }
                catch { /* ignore shadow read failure */ }
            }

            var repaired = EscalateTamperedLockout(fallback, now);
            SaveLockoutState(repaired);
            return repaired;
        }
    }

    private static LockoutState EscalateTamperedLockout(LockoutState? prior, DateTimeOffset now)
    {
        int prevFailures = prior?.FailedAttempts ?? 0;
        int nextFailures = Math.Max(prevFailures + 1, FreeAttemptsBeforeBackoff);
        int exponent = Math.Min(nextFailures - FreeAttemptsBeforeBackoff, 10);
        int delaySeconds = Math.Min(MaxBackoffSeconds, BaseBackoffSeconds * (1 << exponent));
        var computedUntil = now.AddSeconds(delaySeconds);
        var priorUntil = prior?.LockoutUntilUtc ?? DateTimeOffset.MinValue;
        var effectiveUntil = priorUntil > computedUntil ? priorUntil : computedUntil;
        var watermark = prior is not null && prior.LastSeenUtc > now ? prior.LastSeenUtc : now;
        return new LockoutState(nextFailures, effectiveUntil, watermark);
    }

    private void SaveLockoutState(LockoutState state)
    {
        try
        {
            var now = _clock();
            var monotonicFloor = _lastSeenUtcWatermark > now ? _lastSeenUtcWatermark : now;
            var stamped = state.LastSeenUtc >= monotonicFloor
                ? state
                : state with { LastSeenUtc = monotonicFloor };
            _lastSeenUtcWatermark = stamped.LastSeenUtc;
            _lastKnownLockout = stamped;
            Directory.CreateDirectory(_dir);
            if (ApplyAcl) LockDownDirectory(_dir);
            var raw = JsonSerializer.SerializeToUtf8Bytes(stamped);
            var protectedBytes = _protect(raw, DataProtectionScope.LocalMachine);
            WriteAtomic(Path.Combine(_dir, LockoutFileName), protectedBytes);
            WriteAtomic(Path.Combine(_dir, LockoutShadowFileName), protectedBytes);
        }
        catch (Exception ex) when (ex is IOException or CryptographicException
                                       or UnauthorizedAccessException)
        {
            MagenTelemetry.Tamper("uninstall-lockout-persist-failed");
        }
    }

    private static void WriteAtomic(string path, byte[] bytes)
    {
        var tmp = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllBytes(tmp, bytes);
            if (File.Exists(path))
                File.Replace(tmp, path, destinationBackupFileName: null);
            else
                File.Move(tmp, path, overwrite: true);
        }
        catch
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { /* best-effort */ }
            throw;
        }
    }

    /// <summary>
    /// Applies directory ACL on %ProgramData%\Magen\secrets using locale-independent WellKnownSidType SIDs.
    /// </summary>
    /// <remarks>
    /// What/How/Why (CORE-05): When running as LocalSystem (MagenCore service), applies SYSTEM-only
    /// FullControl (removing BuiltinAdministrators to prevent local admin tampering). When invoked
    /// interactively by an elevated Administrator installer CLI (--set-uninstall-password), grants
    /// LocalSystem FullControl + BuiltinAdministrators Modify so the installer does not lock itself out
    /// before WriteAtomic; MagenCore service then tightens the directory to SYSTEM-only at boot.
    /// </remarks>
    internal static void LockDownDirectory(string dir)
    {
        try
        {
            var di = new DirectoryInfo(dir);
            var sec = new DirectorySecurity();
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            sec.AddAccessRule(new FileSystemAccessRule(
                systemSid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));

            bool isSystem = false;
            if (OperatingSystem.IsWindows())
            {
                using var id = WindowsIdentity.GetCurrent();
                isSystem = id.IsSystem;
            }

            if (!isSystem)
            {
                var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                sec.AddAccessRule(new FileSystemAccessRule(
                    adminsSid,
                    FileSystemRights.Modify,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
            }

            di.SetAccessControl(sec);
        }
        catch (UnauthorizedAccessException)
        {
            MagenTelemetry.Tamper("secret-dir acl lockdown denied");
        }
    }

    internal sealed record LockoutState(int FailedAttempts, DateTimeOffset LockoutUntilUtc, DateTimeOffset LastSeenUtc = default);
}

/// <summary>
/// v2.1 OFFLINE CHALLENGE-RESPONSE VERIFIER SEAM (Ed25519).
/// Issues single-use, time-bounded cryptographic challenges for offline
/// administrative recovery/uninstall tokens signed by an offline Ed25519
/// authority key. Fail-closed when no Ed25519 verifier or public key is configured.
/// </summary>
internal sealed class OfflineChallengeResponseVerifier
{
    public const int Ed25519PublicKeyBytes = 32;
    public const int Ed25519SignatureBytes = 64;
    public static readonly TimeSpan DefaultChallengeTtl = TimeSpan.FromMinutes(10);
    private static readonly int MaxPendingChallenges = 32;

    private readonly byte[]? _authorityPublicKey;
    private readonly Func<byte[], byte[], byte[], bool>? _ed25519Verify;
    private readonly Func<DateTimeOffset> _clock;
    private readonly ConcurrentDictionary<string, DateTimeOffset> _pendingChallenges = new(StringComparer.Ordinal);

    public OfflineChallengeResponseVerifier(
        byte[]? authorityPublicKey = null,
        Func<byte[], byte[], byte[], bool>? ed25519Verify = null,
        Func<DateTimeOffset>? clock = null)
    {
        if (authorityPublicKey is not null && authorityPublicKey.Length != Ed25519PublicKeyBytes)
            throw new ArgumentException($"Ed25519 public key must be {Ed25519PublicKeyBytes} bytes.", nameof(authorityPublicKey));

        _authorityPublicKey = authorityPublicKey is not null ? (byte[])authorityPublicKey.Clone() : null;
        _ed25519Verify = ed25519Verify;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    public bool IsConfigured => _authorityPublicKey is not null && _ed25519Verify is not null;

    /// <summary>Issues a single-use challenge token (256-bit nonce) bound to a short TTL and bounded map capacity (CORE-07).</summary>
    public string IssueChallenge(TimeSpan? ttl = null)
    {
        PruneExpired();
        EvictOldestIfAtCapacity(_pendingChallenges, MaxPendingChallenges);
        var nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var expiresAt = _clock().Add(ttl ?? DefaultChallengeTtl);
        _pendingChallenges[nonce] = expiresAt;
        return nonce;
    }

    /// <summary>
    /// Verifies an Ed25519 signature over a previously issued challenge and consumes
    /// the challenge atomically (replay-resistant). Fail-closed when unconfigured.
    /// </summary>
    public bool VerifySignedChallenge(string challenge, ReadOnlySpan<byte> signature)
    {
        if (!IsConfigured || string.IsNullOrWhiteSpace(challenge) || signature.Length != Ed25519SignatureBytes)
            return false;

        if (!_pendingChallenges.TryRemove(challenge, out var expiresAt))
            return false;

        if (_clock() > expiresAt)
            return false;

        try
        {
            var payload = Encoding.UTF8.GetBytes($"magen:v2.1:uninstall:{challenge}");
            return _ed25519Verify!(_authorityPublicKey!, payload, signature.ToArray());
        }
        catch (Exception)
        {
            return false;
        }
    }

    private void PruneExpired()
    {
        var now = _clock();
        foreach (var kv in _pendingChallenges)
        {
            if (kv.Value <= now)
                _pendingChallenges.TryRemove(kv.Key, out _);
        }
    }

    internal static void EvictOldestIfAtCapacity(ConcurrentDictionary<string, DateTimeOffset> map, int maxEntries)
    {
        int guard = Math.Max(16, maxEntries * 4);
        while (map.Count >= maxEntries && guard-- > 0)
        {
            string? oldestKey = null;
            DateTimeOffset oldestExp = DateTimeOffset.MaxValue;
            foreach (var kv in map)
            {
                if (kv.Value < oldestExp)
                {
                    oldestExp = kv.Value;
                    oldestKey = kv.Key;
                }
            }
            if (oldestKey is null)
                break;
            // Wave43 F3: Continue on concurrent removal instead of breaking above capacity.
            if (!map.TryRemove(oldestKey, out _))
                continue;
        }
    }
}

/// <summary>
/// Magen 2.6.2 ZERO-KNOWLEDGE RSA-2048 CHALLENGE-RESPONSE RECOVERY VERIFIER (MAGEN-R1).
/// Iron Documentation Rule (What/How/Why):
/// - What: Issues single-use, time-bounded recovery challenge codes bound to the SHA-256 hash of the
///   user's locally stored recovery email, and verifies RSA-SHA256 (PKCS#1 v1.5) signatures returned
///   by the user's zero-budget Google Apps Script recovery responder.
/// - How: Uses 100% native .NET 10 System.Security.Cryptography.RSA.ImportFromPem + VerifyData
///   (zero external packages, zero unmanaged DLLs), pre-validating key size &gt;= 2048 bits once in the
///   constructor (CORE-03/CORE-08) and loading default keys exclusively from SYSTEM-only secrets\.
/// - Why: Prevents local admin key-substitution, rejects weak RSA keys and malformed PEMs up front,
///   enforces optional email-hash binding at verification time, and caps pending challenges to prevent DoS.
/// </summary>
internal sealed class RsaRecoveryChallengeVerifier
{
    public const string ProtocolPrefix = "MAGEN-R1.";
    public static readonly TimeSpan DefaultChallengeTtl = TimeSpan.FromMinutes(15);
    private static readonly int MaxPendingChallenges = 32;
    private static readonly int MinRsaKeyBits = 2048;

    private sealed class ChallengeRecord
    {
        public readonly object Gate = new();
        public readonly DateTimeOffset ExpiresAt;
        public readonly string EmailHashHex;
        public int FailedAttempts;
        public bool Consumed;

        public ChallengeRecord(DateTimeOffset expiresAt, string emailHashHex)
        {
            ExpiresAt = expiresAt;
            EmailHashHex = emailHashHex;
        }
    }

    private readonly RSAParameters? _validatedKeyParams;
    private readonly Func<DateTimeOffset> _clock;
    private readonly ConcurrentDictionary<string, ChallengeRecord> _challenges = new(StringComparer.Ordinal);

    public RsaRecoveryChallengeVerifier(
        string? publicKeyPem = null,
        Func<DateTimeOffset>? clock = null)
    {
        var pem = !string.IsNullOrWhiteSpace(publicKeyPem)
            ? publicKeyPem.Trim()
            : TryLoadDefaultPublicKeyPem();
        _validatedKeyParams = TryParseAndValidateRsaPublicKey(pem);
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    public bool IsConfigured => _validatedKeyParams.HasValue;

    /// <summary>
    /// Issues a single-use challenge code bound to the first 16 hex chars of SHA-256(recoveryEmail)
    /// and a short expiry timestamp, capped at MaxPendingChallenges entries (CORE-07).
    /// Format: MAGEN-R1.&lt;base64url("MAGEN-R1|nonce|emailHash16|expUnix")&gt;
    /// </summary>
    public const string ProtocolPrefixV2 = "MAGEN-R2.";
    public const int MaxAttemptsPerChallenge = 5;

    /// <summary>
    /// Issues a MAGEN-R2 challenge where the registered trustee email is RSA-OAEP-SHA256 encrypted
    /// inside the challenge token itself using the recovery server's public key [R07-P0-05].
    /// Format: MAGEN-R2.&lt;base64url(RSA-OAEP-SHA256("MAGEN-R2|nonce|deviceId|trusteeEmail|expUnix"))&gt;
    /// </summary>
    public string IssueChallengeV2(string trusteeEmail, string deviceId, TimeSpan? ttl = null)
    {
        if (!_validatedKeyParams.HasValue)
            throw new InvalidOperationException("Recovery RSA public key is not configured.");
        // What/How/Why (SCR-20261223-12, MED-23):
        // - What: Rejects '|' delimiter injection and prevents RSA-OAEP-SHA256 CryptographicException
        //   when trusteeEmail + deviceId exceeds the key's maximum OAEP plaintext size (190 bytes for RSA-2048).
        // - How: Validates trusteeEmail via IsValidRecoveryEmail, sanitizes/validates deviceId against '|'
        //   and control chars, and enforces innerBytes.Length <= (rsa.KeySize / 8) - 66 before Encrypt.
        // - Why: Ensures malformed/oversized inputs return deterministic ArgumentException (HTTP 400 in API)
        //   rather than unhandled CryptographicException.
        var normEmail = DpapiMachineSecretStore.NormalizeEmail(trusteeEmail);
        if (!DpapiMachineSecretStore.IsValidRecoveryEmail(normEmail, out var emailErr))
            throw new ArgumentException(emailErr ?? "Valid trustee email is required.", nameof(trusteeEmail));

        var cleanDevice = string.IsNullOrWhiteSpace(deviceId) ? "local-device" : deviceId.Trim();
        if (cleanDevice.Contains('|')
            || DpapiMachineSecretStore.ContainsUnpairedSurrogate(cleanDevice)
            || cleanDevice.EnumerateRunes().Any(r => Rune.IsControl(r) || Rune.GetUnicodeCategory(r) == UnicodeCategory.Format))
            throw new ArgumentException("Device identifier must not contain '|', unpaired surrogates, control, or BiDi/format characters.", nameof(deviceId));
        if (Encoding.UTF8.GetByteCount(cleanDevice) > 64)
            throw new ArgumentException("Device identifier exceeds maximum length of 64 bytes.", nameof(deviceId));

        PruneExpired();
        EvictOldestChallengeIfAtCapacity();
        var nonce = Base64UrlEncode(RandomNumberGenerator.GetBytes(16));
        var expiresAt = _clock().Add(ttl ?? DefaultChallengeTtl);
        var inner = $"MAGEN-R2|{nonce}|{cleanDevice}|{normEmail}|{expiresAt.ToUnixTimeSeconds()}";
        var innerBytes = Encoding.UTF8.GetBytes(inner);

        using var rsa = RSA.Create();
        rsa.ImportParameters(_validatedKeyParams.Value);
        int maxOaepSha256Bytes = (rsa.KeySize / 8) - (2 * 32) - 2; // 190 bytes for RSA-2048
        if (innerBytes.Length > maxOaepSha256Bytes)
            throw new ArgumentException($"MAGEN-R2 payload ({innerBytes.Length} bytes) exceeds RSA-OAEP-SHA256 limit ({maxOaepSha256Bytes} bytes).", nameof(trusteeEmail));

        var sealedBytes = rsa.Encrypt(innerBytes, RSAEncryptionPadding.OaepSHA256);
        var challengeCode = ProtocolPrefixV2 + Base64UrlEncode(sealedBytes);
        _challenges[challengeCode] = new ChallengeRecord(expiresAt, DpapiMachineSecretStore.HashEmailHex(normEmail));
        return challengeCode;
    }

    public string IssueChallenge(string recoveryEmailHashHex, TimeSpan? ttl = null)
    {
        if (string.IsNullOrWhiteSpace(recoveryEmailHashHex) || recoveryEmailHashHex.Length < 16)
            throw new ArgumentException("Recovery email hash must be at least 16 hex characters.", nameof(recoveryEmailHashHex));

        PruneExpired();
        EvictOldestChallengeIfAtCapacity();
        var nonce = Base64UrlEncode(RandomNumberGenerator.GetBytes(16));
        var emailHash16 = recoveryEmailHashHex[..16].ToLowerInvariant();
        var expiresAt = _clock().Add(ttl ?? DefaultChallengeTtl);
        var payload = $"MAGEN-R1|{nonce}|{emailHash16}|{expiresAt.ToUnixTimeSeconds()}";
        var challengeCode = ProtocolPrefix + Base64UrlEncode(Encoding.UTF8.GetBytes(payload));
        _challenges[challengeCode] = new ChallengeRecord(expiresAt, recoveryEmailHashHex.ToLowerInvariant());
        return challengeCode;
    }

    /// <summary>
    /// Verifies an RSA-SHA256 signature (Base64 or Base64Url) over the exact challengeCode string
    /// (supports MAGEN-R2 and legacy MAGEN-R1).
    /// Wave43 F3: Single atomic ChallengeRecord per challenge with per-record lock (eliminates cross-map
    /// orphans and concurrent attempt-counter TOCTOU while preserving exact 5-attempt budget &amp; single-winner guarantee).
    /// </summary>
    public bool VerifySignedResetToken(
        string challengeCode,
        string signatureBase64OrUrl,
        string? expectedEmailHashHex = null)
    {
        if (!_validatedKeyParams.HasValue || string.IsNullOrWhiteSpace(challengeCode) || string.IsNullOrWhiteSpace(signatureBase64OrUrl))
            return false;

        var cleanChallenge = challengeCode.Trim();
        if (!_challenges.TryGetValue(cleanChallenge, out var rec))
            return false;

        lock (rec.Gate)
        {
            if (rec.Consumed)
                return false;

            if (_clock() > rec.ExpiresAt)
            {
                rec.Consumed = true;
                _challenges.TryRemove(new KeyValuePair<string, ChallengeRecord>(cleanChallenge, rec));
                return false;
            }

            if (rec.FailedAttempts >= MaxAttemptsPerChallenge)
            {
                rec.Consumed = true;
                _challenges.TryRemove(new KeyValuePair<string, ChallengeRecord>(cleanChallenge, rec));
                return false;
            }

            try
            {
                if (!string.IsNullOrWhiteSpace(expectedEmailHashHex))
                {
                    if (expectedEmailHashHex.Length < 16)
                    {
                        RecordFailedAttemptLocked(cleanChallenge, rec);
                        return false;
                    }

                    if (cleanChallenge.StartsWith(ProtocolPrefixV2, StringComparison.Ordinal))
                    {
                        if (rec.EmailHashHex.Length < 16 ||
                            !string.Equals(rec.EmailHashHex[..16], expectedEmailHashHex[..16], StringComparison.OrdinalIgnoreCase))
                        {
                            RecordFailedAttemptLocked(cleanChallenge, rec);
                            return false;
                        }
                    }
                    else if (cleanChallenge.StartsWith(ProtocolPrefix, StringComparison.Ordinal))
                    {
                        var decodedPayload = Encoding.UTF8.GetString(Base64UrlDecode(cleanChallenge[ProtocolPrefix.Length..]));
                        var parts = decodedPayload.Split('|');
                        if (parts.Length != 4 || parts[0] != "MAGEN-R1" ||
                            !string.Equals(parts[2], expectedEmailHashHex[..16], StringComparison.OrdinalIgnoreCase))
                        {
                            RecordFailedAttemptLocked(cleanChallenge, rec);
                            return false;
                        }
                    }
                    else
                    {
                        RecordFailedAttemptLocked(cleanChallenge, rec);
                        return false;
                    }
                }

                var sigBytes = Base64UrlDecode(signatureBase64OrUrl.Trim());
                using var rsa = RSA.Create();
                rsa.ImportParameters(_validatedKeyParams.Value);
                var verified = rsa.VerifyData(
                    Encoding.UTF8.GetBytes(cleanChallenge),
                    sigBytes,
                    HashAlgorithmName.SHA256,
                    RSASignaturePadding.Pkcs1);

                if (verified)
                {
                    rec.Consumed = true;
                    _challenges.TryRemove(new KeyValuePair<string, ChallengeRecord>(cleanChallenge, rec));
                    return true;
                }

                RecordFailedAttemptLocked(cleanChallenge, rec);
                return false;
            }
            catch (Exception)
            {
                RecordFailedAttemptLocked(cleanChallenge, rec);
                return false;
            }
        }
    }

    private void RecordFailedAttemptLocked(string cleanChallenge, ChallengeRecord rec)
    {
        rec.FailedAttempts++;
        if (rec.FailedAttempts >= MaxAttemptsPerChallenge)
        {
            rec.Consumed = true;
            _challenges.TryRemove(new KeyValuePair<string, ChallengeRecord>(cleanChallenge, rec));
        }
    }

    private void EvictOldestChallengeIfAtCapacity()
    {
        int guard = Math.Max(16, MaxPendingChallenges * 4);
        while (_challenges.Count >= MaxPendingChallenges && guard-- > 0)
        {
            string? oldestKey = null;
            ChallengeRecord? oldestRec = null;
            DateTimeOffset oldestExp = DateTimeOffset.MaxValue;
            foreach (var kv in _challenges)
            {
                if (kv.Value.ExpiresAt < oldestExp)
                {
                    oldestExp = kv.Value.ExpiresAt;
                    oldestKey = kv.Key;
                    oldestRec = kv.Value;
                }
            }
            if (oldestKey is null || oldestRec is null)
                break;
            if (!_challenges.TryRemove(new KeyValuePair<string, ChallengeRecord>(oldestKey, oldestRec)))
                continue;
        }
    }

    private static RSAParameters? TryParseAndValidateRsaPublicKey(string? pem)
    {
        if (string.IsNullOrWhiteSpace(pem))
            return null;
        try
        {
            using var rsa = RSA.Create();
            rsa.ImportFromPem(pem.AsSpan());
            if (rsa.KeySize < MinRsaKeyBits)
                return null;
            return rsa.ExportParameters(includePrivateParameters: false);
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static string? TryLoadDefaultPublicKeyPem()
    {
        try
        {
            // CORE-03: Load recovery public key exclusively from SYSTEM-only %ProgramData%\Magen\secrets\.
            var path = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Magen", "secrets", "recovery_public.pem");
            if (File.Exists(path))
                return File.ReadAllText(path, Encoding.UTF8).Trim();
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        return null;
    }

    private void PruneExpired()
    {
        var now = _clock();
        foreach (var kv in _challenges)
        {
            if (kv.Value.ExpiresAt <= now)
                _challenges.TryRemove(new KeyValuePair<string, ChallengeRecord>(kv.Key, kv.Value));
        }
    }

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] Base64UrlDecode(string input)
    {
        var s = input.Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 2: s += "=="; break;
            case 3: s += "="; break;
        }
        return Convert.FromBase64String(s);
    }
}
