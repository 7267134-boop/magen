namespace Magen.Core;

using System.Buffers.Binary;
using System.IO.Pipes;
using System.Runtime.CompilerServices;
using System.Text;
using MessagePack;
using Magen.AI;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Interception;
using Magen.Shared;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

// ============================================================================
// MAGENCORE.EXE COMPOSITION ROOT (Magen 3.2 Unified — Div 1..7 Canonical Merge).
// Explicit CLI verbs (ZERO passwords ever accepted on command line — STDIN only!):
// • --seed-install-credentials : atomic STDIN seeding of uninstall.hash.bin, recovery.email.bin & MGC2 dynamic-filtering.json
// • --grant-sandbox-acls       : least-privilege ReadAndExecute ACLs for S-1-15-2-1 on Worker root, models/, and artifacts/
// • --prepare-upgrade          : STDIN-authenticated 120s upgrade window via secured MessagePack IPC pipe
// • --prepare-uninstall        : STDIN password OR offline recovery key authorization for safe uninstall
// • --set-uninstall-password   : seeds DPAPI-protected PBKDF2 uninstall credential
// • --verify-uninstall         : verifies uninstall credential before removal
// • --install-ca               : user-consented Root CA provisioning
// • --uninstall-ca             : clean Root CA removal
// ============================================================================
internal static class Program
{
    public static Task<int> Main(string[] args)
    {
        if (args.Any(a => a.Equals("--seed-install-credentials", StringComparison.OrdinalIgnoreCase)))
            return SeedInstallCredentialsAsync(args);

        if (args.Any(a => a.Equals("--grant-sandbox-acls", StringComparison.OrdinalIgnoreCase)))
            return Task.FromResult(GrantSandboxAcls());

        if (args.Any(a => a.Equals("--prepare-upgrade", StringComparison.OrdinalIgnoreCase)))
            return PrepareUpgradeAsync();

        if (args.Any(a => a.Equals("--prepare-uninstall", StringComparison.OrdinalIgnoreCase)))
            return PrepareUninstallAsync();

        if (args.Any(a => a.Equals("--set-uninstall-password", StringComparison.OrdinalIgnoreCase)))
            return SeedUninstallPasswordAsync();

        if (args.Any(a => a.Equals("--verify-uninstall", StringComparison.OrdinalIgnoreCase)))
            return VerifyUninstallPasswordAsync();

        if (args.Any(a => a.Equals("--install-ca", StringComparison.OrdinalIgnoreCase)))
            return Task.FromResult(InstallRootCa());

        if (args.Any(a => a.Equals("--uninstall-ca", StringComparison.OrdinalIgnoreCase)))
            return Task.FromResult(UninstallRootCa());

        return RunServiceHostAsync(args);
    }

    private static async Task<int> RunServiceHostAsync(string[] args)
    {
        var builder = Host.CreateDefaultBuilder(args)
            .UseContentRoot(AppContext.BaseDirectory)
            .UseWindowsService(options => { options.ServiceName = "MagenCore"; })
            .ConfigureLogging(logging =>
            {
                logging.AddProvider(new MagenFileLoggerProvider());
            })
            .ConfigureServices((ctx, services) =>
            {
                var interceptionOptions = new InterceptionOptions();
                ctx.Configuration.GetSection("Interception").Bind(interceptionOptions);
                services.AddSingleton(interceptionOptions);

                var securityOptions = new SecurityHardeningOptions();
                ctx.Configuration.GetSection("SecurityHardening").Bind(securityOptions);
                services.AddSingleton(securityOptions);

                services.AddMagenInterception();
                services.AddMagenFastPath();
                services.AddMagenInspection();
                services.AddMagenAI();
                services.AddMagenCore();

                services.AddOptions<DnsOptions>().ValidateOnStart();
                services.AddOptions<ConfigApiOptions>().BindConfiguration("ConfigApi");
                services.AddHostedService<LoopbackConfigApi>();
            });

        await builder.Build().RunAsync().ConfigureAwait(false);
        return 0;
    }

    /// <summary>
    /// Magen 3.2 ([R06-P2-02] + [R21-P0-02]): Atomic installer credential seeder rejecting CLI passwords
    /// and delegating strictly to STDIN seeding (MGC2-encrypted config + trustee email).
    /// </summary>
    internal static async Task<int> SeedInstallCredentialsAsync(string[] args, string? secretsDir = null, string? configPath = null)
    {
        if (args.Any(IsForbiddenPasswordCliArg))
        {
            Console.Error.WriteLine("SECURITY_ERROR: Passing passwords via CLI arguments is forbidden. Pipe via STDIN.");
            return 4;
        }

        // CRIT-21 (SCR-20261222-10): Support --seed-file <path> for deferred WiX JScript CustomAction.
        // Reads UTF-8 BOM-free seed file from SYSTEM-only directory, zero-fills and deletes it in finally.
        int seedFileIdx = Array.FindIndex(args, a => string.Equals(a, "--seed-file", StringComparison.OrdinalIgnoreCase));
        if (seedFileIdx >= 0)
        {
            if (seedFileIdx + 1 >= args.Length || string.IsNullOrWhiteSpace(args[seedFileIdx + 1]))
            {
                Console.Error.WriteLine("ABORTED: --seed-file requires a valid path.");
                return 2;
            }
            string seedPath = args[seedFileIdx + 1];
            if (!File.Exists(seedPath))
            {
                Console.Error.WriteLine($"ABORTED: seed file not found: {seedPath}");
                return 2;
            }
            // CrossWave F-01: Reject symlinks/reparse points and oversized files BEFORE reading or deleting.
            var seedInfo = new FileInfo(seedPath);
            if ((seedInfo.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                Console.Error.WriteLine("ABORTED: --seed-file must not be a symlink or reparse point.");
                return 2;
            }
            const long maxSeedFileBytes = 65_536;
            if (seedInfo.Length <= 0 || seedInfo.Length > maxSeedFileBytes)
            {
                Console.Error.WriteLine("ABORTED: --seed-file size is out of allowed bounds (1..65536 bytes).");
                return 2;
            }
            bool safeToWipe = true;
            try
            {
                string content = await File.ReadAllTextAsync(seedPath, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true));
                using var sr = new StringReader(content);
                return await SeedInstallCredentialsFromStdinAsync(sr, secretsDir: secretsDir, configPath: configPath);
            }
            finally
            {
                if (safeToWipe)
                {
                    try
                    {
                        if (File.Exists(seedPath))
                        {
                            var wipeInfo = new FileInfo(seedPath);
                            if ((wipeInfo.Attributes & FileAttributes.ReparsePoint) == 0)
                            {
                                var len = wipeInfo.Length;
                                if (len > 0 && len <= maxSeedFileBytes)
                                    File.WriteAllBytes(seedPath, new byte[len]);
                                File.Delete(seedPath);
                            }
                        }
                    }
                    catch { /* best-effort wipe */ }
                }
            }
        }

        return await SeedInstallCredentialsFromStdinAsync(secretsDir: secretsDir, configPath: configPath);
    }

    /// <summary>
    /// Magen 3.2 installer verb (--seed-install-credentials --stdin): reads 3 lines
    /// (password, trusteeEmail, initialIntensity) strictly from StandardInput — NEVER command-line args!
    /// Seeds uninstall.hash.bin, recovery.email.bin, and MGC2-encrypted dynamic-filtering.json with SYSTEM-only ACLs.
    /// </summary>
    internal static Task<int> SeedInstallCredentialsFromStdinAsync(TextReader? reader = null, string? secretsDir = null, string? configPath = null)
    {
        // HIGH-88 (SCR-20261222-10):
        // What: Force UTF-8 Console.InputEncoding before reading STDIN credentials when no custom reader is injected.
        // How:  Sets Console.InputEncoding = new UTF8Encoding(false) inside a guarded try/catch for redirected hosts.
        // Why:  Matches Inno Setup Utf8Encode / WiX UTF-8 pipe so Hebrew and non-ASCII passwords survive round-trip.
        if (reader is null)
        {
            try { Console.InputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false); } catch { /* non-interactive host */ }
        }
        var input = reader ?? Console.In;
        var rawPassword = input.ReadLine();
        var password = rawPassword is null ? string.Empty : rawPassword.TrimEnd('\r', '\n');
        // CrossWave F-02: Strip a single leading UTF-8 BOM (\uFEFF) so BOM-prefixed files/streams never corrupt the password.
        if (password.Length > 0 && password[0] == '\uFEFF')
            password = password[1..];
        var trusteeEmail = input.ReadLine()?.Trim() ?? string.Empty;
        var intensityStr = input.ReadLine()?.Trim() ?? string.Empty;

        if (string.IsNullOrWhiteSpace(password) || password.Length < DpapiMachineSecretStore.MinPasswordLength)
        {
            Console.Error.WriteLine($"ABORTED: password must be at least {DpapiMachineSecretStore.MinPasswordLength} characters.");
            return Task.FromResult(2);
        }

        var store = OperatingSystem.IsWindows()
            ? new DpapiMachineSecretStore(dir: secretsDir)
            : new DpapiMachineSecretStore(dir: secretsDir, protect: (d, _) => (byte[])d.Clone(), unprotect: (d, _) => (byte[])d.Clone(), applyAcl: false);

        // HIGH-19 (SCR-20261221-01): Never allow silent overwrite of an already-seeded uninstall password (even with invalid/missing trustee email).
        if (store.HasPassword())
        {
            Console.Error.WriteLine("ERROR: uninstall password already configured; refusing overwrite.");
            return Task.FromResult(1);
        }

        if (!string.IsNullOrEmpty(trusteeEmail))
        {
            int atIdx = trusteeEmail.IndexOf('@');
            int lastAtIdx = trusteeEmail.LastIndexOf('@');
            int dotIdx = atIdx > 0 ? trusteeEmail.IndexOf('.', atIdx + 1) : -1;
            int lastDotIdx = atIdx > 0 ? trusteeEmail.LastIndexOf('.') : -1;
            bool hasConsecutiveDots = trusteeEmail.Contains("..", StringComparison.Ordinal);
            if (atIdx <= 0 || lastAtIdx != atIdx || dotIdx <= atIdx + 1 ||
                lastDotIdx >= trusteeEmail.Length - 2 || hasConsecutiveDots || trusteeEmail.Any(ch => char.IsWhiteSpace(ch) || char.IsControl(ch)))
            {
                Console.Error.WriteLine("ABORTED: trustee email format is invalid.");
                return Task.FromResult(2);
            }
        }

        int parsedIntensity = 50;
        if (!string.IsNullOrEmpty(intensityStr))
        {
            if (!int.TryParse(intensityStr, out parsedIntensity) || parsedIntensity < 0 || parsedIntensity > 100)
            {
                Console.Error.WriteLine("ABORTED: intensity must be an integer between 0 and 100.");
                return Task.FromResult(2);
            }
        }

        if (!string.IsNullOrWhiteSpace(trusteeEmail) && trusteeEmail.Contains('@'))
        {
            var (ok, err, offlineKey) = store.SetupPassword(password, trusteeEmail);
            if (!ok)
            {
                Console.Error.WriteLine($"ERROR: {err}");
                return Task.FromResult(1);
            }
            if (!string.IsNullOrWhiteSpace(offlineKey))
                Console.WriteLine($"OFFLINE_RECOVERY_KEY={offlineKey}");
        }
        else
        {
            store.SavePassword(password);
        }

        var intensity = parsedIntensity;
        var targetCfg = configPath ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Magen", "config", "dynamic-filtering.json");
        var cfgDir = Path.GetDirectoryName(targetCfg)!;
        SecureDirectoryAcl.EnsureSystemOnlyDirectory(cfgDir, allowAdminDuringInstaller: true);

        using var api = new LoopbackConfigApi(
            Microsoft.Extensions.Options.Options.Create(new ConfigApiOptions { ConfigFilePath = targetCfg }),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(cfgDir, "ui-session.token"),
            secretStore: store,
            configEncryptionKey32: store.TryGetOrCreateConfigEncryptionKey32());
        var initialJson = $"{{\"intensity\":{intensity},\"failsafe\":\"closed\",\"resources\":{{\"historyMb\":32,\"scoreCacheMb\":64,\"whitelistKb\":256,\"blacklistKb\":1024,\"diskCacheMb\":1024}},\"whitelist\":[],\"blacklist\":[]}}";
        var (cfgOk, cfgErr) = api.ApplyConfig(initialJson);
        if (!cfgOk)
        {
            Console.Error.WriteLine($"ERROR: initial MGC2 config write failed: {cfgErr}");
            return Task.FromResult(1);
        }

        Console.WriteLine($"OK: Magen 3.2 credentials and MGC2 config seeded (Intensity={intensity}).");
        return Task.FromResult(0);
    }

    /// <summary>
    /// Magen 3.2 installer verb (--grant-sandbox-acls): grants ReadAndExecute to ALL APPLICATION PACKAGES (S-1-15-2-1)
    /// on Worker root directory, <c>models/</c>, and <c>artifacts/</c> (never on <c>secrets/</c> or <c>config/</c>).
    /// </summary>
    internal static int GrantSandboxAcls(string? baseDir = null)
    {
        var root = baseDir ?? AppContext.BaseDirectory;
        var modelsDir = Path.Combine(root, "models");
        var artifactsDir = Path.Combine(root, "artifacts");

        var okRoot = SecureDirectoryAcl.GrantAppContainerReadExecute(root);
        var okModels = !Directory.Exists(modelsDir) || SecureDirectoryAcl.GrantAppContainerReadExecute(modelsDir);
        var okArtifacts = !Directory.Exists(artifactsDir) || SecureDirectoryAcl.GrantAppContainerReadExecute(artifactsDir);

        if (okRoot && okModels && okArtifacts)
        {
            Console.WriteLine($"OK: AppContainer ReadAndExecute (S-1-15-2-1) ACL granted on '{root}', models/, and artifacts/.");
            return 0;
        }
        Console.Error.WriteLine("ERROR: Failed to grant AppContainer ACLs.");
        return 1;
    }

    /// <summary>
    /// Magen 3.2 ([R06-P2-02]): Authenticates via STDIN and sends PREPARE_UPGRADE over the secured
    /// MessagePack IPC pipe to open a 120-second upgrade maintenance window in WatchdogArbiter.
    /// </summary>
    internal static async Task<int> PrepareUpgradeAsync()
    {
        if (!Console.IsInputRedirected)
            Console.Write("Enter Magen password to authorize upgrade window: ");

        var password = ReadMaskedPassword();
        if (string.IsNullOrWhiteSpace(password))
        {
            Console.Error.WriteLine("ABORTED: empty password.");
            return 2;
        }

        try
        {
            using var client = new NamedPipeClientStream(".", Constants.CommandPipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await client.ConnectAsync(5000).ConfigureAwait(false);

            // What/How/Why (SCR-20261222-11, MED-17):
            // Verify the MagenCommandPipe server runs as NT AUTHORITY\\SYSTEM before sending the Admin password.
            if (OperatingSystem.IsWindows() && !NamedPipeServerIdentityVerifier.VerifyPipeServerIsLocalSystem(client))
            {
                MagenTelemetry.Tamper("command-pipe-server-not-system");
                Console.Error.WriteLine("ABORTED: IPC pipe server identity is not NT AUTHORITY\\SYSTEM.");
                return 1;
            }

            var options = MessagePackSerializerOptions.Standard.WithSecurity(MessagePackSecurity.UntrustedData);
            var reqBytes = MessagePackSerializer.Serialize(
                new CommandFrame { Op = "PREPARE_UPGRADE", Password = password }, options);

            var lenBuf = new byte[4];
            BinaryPrimitives.WriteInt32BigEndian(lenBuf, reqBytes.Length);
            await client.WriteAsync(lenBuf).ConfigureAwait(false);
            await client.WriteAsync(reqBytes).ConfigureAwait(false);
            await client.FlushAsync().ConfigureAwait(false);

            var respLenBuf = new byte[4];
            int r = await client.ReadAsync(respLenBuf).ConfigureAwait(false);
            if (r != 4)
            {
                Console.Error.WriteLine("ERROR: Incomplete IPC reply.");
                return 1;
            }

            int respLen = BinaryPrimitives.ReadInt32BigEndian(respLenBuf);
            if (respLen is < 1 or > 65536)
            {
                Console.Error.WriteLine("ERROR: Invalid IPC reply frame length.");
                return 1;
            }

            var respBuf = new byte[respLen];
            int total = 0;
            while (total < respLen)
            {
                int n = await client.ReadAsync(respBuf.AsMemory(total)).ConfigureAwait(false);
                if (n <= 0) break;
                total += n;
            }
            // LOW-08 (SCR-20261226-21): Fail closed when IPC reply stream truncates mid-frame.
            if (total < respLen)
            {
                Console.Error.WriteLine($"ERROR: Truncated IPC reply ({total}/{respLen} bytes).");
                return 1;
            }

            var resp = MessagePackSerializer.Deserialize<ResponseFrame>(respBuf, options);
            if (resp.Ok)
            {
                Console.WriteLine($"OK: {resp.Detail}");
                return 0;
            }

            Console.Error.WriteLine($"DENIED: {resp.Detail}");
            return 1;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"ERROR: IPC prepare-upgrade failed ({ex.Message}).");
            return 1;
        }
    }

    /// <summary>
    /// Magen 3.2 safe uninstall verifier (--prepare-uninstall): accepts Magen password OR offline recovery key
    /// via StandardInput (or interactive prompt) so legitimate users are never bricked offline [R21-P0-02].
    /// </summary>
    /// <summary>
    /// CRIT-02 (SCR-20261221-01): Sends a framed MessagePack command over the secured MagenCommandPipe
    /// so elevated Admin CLI invocations never need direct read access to SYSTEM-only secrets\.
    /// Returns null only if the pipe is unavailable (e.g., service stopped or unit-test local mode).
    /// </summary>
    internal static bool IsForbiddenPasswordCliArg(string arg)
    {
        if (string.IsNullOrWhiteSpace(arg))
            return false;
        var a = arg.Trim();
        return a.Equals("--password", StringComparison.OrdinalIgnoreCase) ||
               a.StartsWith("--password=", StringComparison.OrdinalIgnoreCase) ||
               a.StartsWith("--password:", StringComparison.OrdinalIgnoreCase) ||
               a.Equals("-password", StringComparison.OrdinalIgnoreCase) ||
               a.StartsWith("-password=", StringComparison.OrdinalIgnoreCase) ||
               a.StartsWith("-password:", StringComparison.OrdinalIgnoreCase) ||
               a.Equals("/password", StringComparison.OrdinalIgnoreCase) ||
               a.StartsWith("/password=", StringComparison.OrdinalIgnoreCase) ||
               a.StartsWith("/password:", StringComparison.OrdinalIgnoreCase) ||
               a.Equals("--pwd", StringComparison.OrdinalIgnoreCase) ||
               a.StartsWith("--pwd=", StringComparison.OrdinalIgnoreCase) ||
               a.Equals("--admin-password", StringComparison.OrdinalIgnoreCase) ||
               a.StartsWith("--admin-password=", StringComparison.OrdinalIgnoreCase) ||
               a.StartsWith("--admin-password:", StringComparison.OrdinalIgnoreCase) ||
               a.StartsWith("--pwd:", StringComparison.OrdinalIgnoreCase) ||
               a.Equals("/pwd", StringComparison.OrdinalIgnoreCase) ||
               a.StartsWith("/pwd=", StringComparison.OrdinalIgnoreCase) ||
               a.Equals("--passwd", StringComparison.OrdinalIgnoreCase) ||
               a.StartsWith("--passwd=", StringComparison.OrdinalIgnoreCase) ||
               a.Equals("--pw", StringComparison.OrdinalIgnoreCase) ||
               a.StartsWith("--pw=", StringComparison.OrdinalIgnoreCase) ||
               a.Equals("/pw", StringComparison.OrdinalIgnoreCase) ||
               a.StartsWith("/pw=", StringComparison.OrdinalIgnoreCase) ||
               a.Equals("--seed-password", StringComparison.OrdinalIgnoreCase) ||
               a.StartsWith("--seed-password=", StringComparison.OrdinalIgnoreCase);
    }

    internal static byte[] EncodeMsgPackString(string s)
    {
        var bytes = Encoding.UTF8.GetBytes(s ?? string.Empty);
        if (bytes.Length <= 31)
        {
            var r = new byte[1 + bytes.Length];
            r[0] = (byte)(0xA0 | bytes.Length);
            Buffer.BlockCopy(bytes, 0, r, 1, bytes.Length);
            return r;
        }
        if (bytes.Length <= 255)
        {
            var r = new byte[2 + bytes.Length];
            r[0] = 0xD9;
            r[1] = (byte)bytes.Length;
            Buffer.BlockCopy(bytes, 0, r, 2, bytes.Length);
            return r;
        }
        if (bytes.Length <= ushort.MaxValue)
        {
            var big = new byte[3 + bytes.Length];
            big[0] = 0xDA;
            BinaryPrimitives.WriteUInt16BigEndian(big.AsSpan(1, 2), (ushort)bytes.Length);
            Buffer.BlockCopy(bytes, 0, big, 3, bytes.Length);
            return big;
        }
        var huge = new byte[5 + bytes.Length];
        huge[0] = 0xDB; // str32
        BinaryPrimitives.WriteUInt32BigEndian(huge.AsSpan(1, 4), (uint)bytes.Length);
        Buffer.BlockCopy(bytes, 0, huge, 5, bytes.Length);
        return huge;
    }

    private static ResponseFrame? TryDecodeResponseFrame(byte[] payload)
    {
        if (payload.Length < 3 || payload[0] != 0x92) return null;
        bool ok;
        if (payload[1] == 0xC3) ok = true;
        else if (payload[1] == 0xC2) ok = false;
        else return null;

        byte tag = payload[2];
        int strOffset;
        int strLen;
        if ((tag & 0xE0) == 0xA0) { strLen = tag & 0x1F; strOffset = 3; }
        else if (tag == 0xD9 && payload.Length >= 4) { strLen = payload[3]; strOffset = 4; }
        else if (tag == 0xDA && payload.Length >= 5) { strLen = BinaryPrimitives.ReadUInt16BigEndian(payload.AsSpan(3, 2)); strOffset = 5; }
        else return null;

        if (strOffset + strLen > payload.Length) return null;
        return new ResponseFrame { Ok = ok, Detail = Encoding.UTF8.GetString(payload, strOffset, strLen) };
    }

    internal static async Task<ResponseFrame?> TrySendCommandIpcAsync(
        string op,
        string password,
        string? pipeName = null,
        int connectTimeoutMs = 2500,
        bool skipServerIdentityCheckForTest = false)
    {
        try
        {
            using var client = new NamedPipeClientStream(".", pipeName ?? Constants.CommandPipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await client.ConnectAsync(connectTimeoutMs).ConfigureAwait(false);

            // What/How/Why (SCR-20261222-11 v2, MED-17):
            // Always verify server process is NT AUTHORITY\SYSTEM regardless of pipeName unless explicit test seam is set.
            if (OperatingSystem.IsWindows() && !skipServerIdentityCheckForTest && !NamedPipeServerIdentityVerifier.VerifyPipeServerIsLocalSystem(client))
            {
                MagenTelemetry.Tamper("command-pipe-server-not-system");
                return new ResponseFrame { Ok = false, Detail = "IPC pipe server is not NT AUTHORITY\\SYSTEM." };
            }

            var opPart = EncodeMsgPackString(op);
            var pwPart = EncodeMsgPackString(password);
            var reqBytes = new byte[1 + opPart.Length + pwPart.Length];
            reqBytes[0] = 0x92; // fixarray(2) matching CommandFrame [Key(0), Key(1)]
            Buffer.BlockCopy(opPart, 0, reqBytes, 1, opPart.Length);
            Buffer.BlockCopy(pwPart, 0, reqBytes, 1 + opPart.Length, pwPart.Length);

            var lenBuf = new byte[4];
            BinaryPrimitives.WriteInt32BigEndian(lenBuf, reqBytes.Length);
            await client.WriteAsync(lenBuf).ConfigureAwait(false);
            await client.WriteAsync(reqBytes).ConfigureAwait(false);
            await client.FlushAsync().ConfigureAwait(false);

            var respLenBuf = new byte[4];
            int lenRead = 0;
            while (lenRead < 4)
            {
                int r = await client.ReadAsync(respLenBuf.AsMemory(lenRead)).ConfigureAwait(false);
                if (r <= 0) return null;
                lenRead += r;
            }

            int respLen = BinaryPrimitives.ReadInt32BigEndian(respLenBuf);
            if (respLen is < 1 or > 65536) return null;

            var respBuf = new byte[respLen];
            int total = 0;
            while (total < respLen)
            {
                int n = await client.ReadAsync(respBuf.AsMemory(total)).ConfigureAwait(false);
                if (n <= 0) break;
                total += n;
            }
            if (total != respLen) return null;

            return TryDecodeResponseFrame(respBuf);
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or UnauthorizedAccessException or OperationCanceledException)
        {
            return null;
        }
    }

    internal static async Task<int> PrepareUninstallAsync(
        TextReader? reader = null,
        string? secretsDir = null,
        Func<string, string, Task<ResponseFrame?>>? ipcSender = null)
    {
        // When invoked against the live service (secretsDir is null), read credential and broker through MagenCommandPipe first (CRIT-02).
        if (secretsDir is null)
        {
            if (reader is null && !Console.IsInputRedirected)
                Console.Write("Enter Magen password or Offline Recovery Key: ");

            var brokerSecret = reader is not null
                ? (reader.ReadLine() ?? string.Empty)
                : ReadMaskedPassword();
            if (string.IsNullOrWhiteSpace(brokerSecret))
            {
                Console.Error.WriteLine("ABORTED: empty credential.");
                return 2;
            }

            var sender = ipcSender ?? ((op, pwd) => TrySendCommandIpcAsync(op, pwd));
            var ipcResp = await sender("PREPARE_UNINSTALL", brokerSecret).ConfigureAwait(false);
            if (ipcResp is not null)
            {
                if (ipcResp.Ok)
                {
                    Console.WriteLine($"OK: {ipcResp.Detail}");
                    return 0;
                }
                if ((ipcResp.Detail?.StartsWith("LOCKED_OUT", StringComparison.OrdinalIgnoreCase) ?? false))
                {
                    Console.Error.WriteLine(ipcResp.Detail);
                    return 3;
                }
                Console.Error.WriteLine($"DENIED: {ipcResp.Detail}");
                return 1;
            }

            // Fallback to local secret store only if service pipe is unreachable (fails closed if secrets\ is SYSTEM-only).
            var liveStore = new DpapiMachineSecretStore(dir: null);
            if (!liveStore.HasPassword())
            {
                Console.WriteLine("OK: No uninstall password was seeded; allowing clean uninstall.");
                return 0;
            }
            try
            {
                if (liveStore.IsLockedOut(out var liveRem))
                {
                    Console.Error.WriteLine($"LOCKED_OUT: retry in {(int)Math.Ceiling(liveRem.TotalSeconds)}s.");
                    return 3;
                }
                if (liveStore.TryStageUninstallAuthorization(brokerSecret, out var liveVia, out var liveStageToken))
                {
                    Console.WriteLine($"OK: uninstall authorized via {liveVia} (stage={liveStageToken}).");
                    return 0;
                }
                if (liveStore.IsLockedOut(out var liveNewRem))
                {
                    Console.Error.WriteLine($"LOCKED_OUT: invalid credential. Retry in {(int)Math.Ceiling(liveNewRem.TotalSeconds)}s.");
                    return 3;
                }
                Console.Error.WriteLine("DENIED: invalid uninstall credential.");
                return 1;
            }
            catch (TimeoutException)
            {
                Console.Error.WriteLine("LOCK_CONTENTION: timed out waiting for lockout synchronization mutex; retry.");
                return 4;
            }
        }

        try
        {
            var store = new DpapiMachineSecretStore(dir: secretsDir);
            if (!store.HasPassword())
            {
                Console.WriteLine("OK: No uninstall password was seeded; allowing clean uninstall.");
                return 0;
            }
            if (store.IsLockedOut(out var rem))
            {
                Console.Error.WriteLine($"LOCKED_OUT: retry in {(int)Math.Ceiling(rem.TotalSeconds)}s.");
                return 3;
            }

            if (reader is null && !Console.IsInputRedirected)
                Console.Write("Enter Magen password or Offline Recovery Key: ");

            var secret = reader is not null
                ? (reader.ReadLine() ?? string.Empty)
                : ReadMaskedPassword();
            if (string.IsNullOrWhiteSpace(secret))
            {
                Console.Error.WriteLine("ABORTED: empty credential.");
                return 2;
            }

            if (store.TryStageUninstallAuthorization(secret, out var via, out var stageToken))
            {
                Console.WriteLine($"OK: uninstall authorized via {via} (stage={stageToken}).");
                return 0;
            }

            if (store.IsLockedOut(out var newRemaining))
            {
                Console.Error.WriteLine($"LOCKED_OUT: invalid credential. Retry in {(int)Math.Ceiling(newRemaining.TotalSeconds)}s.");
                return 3;
            }

            Console.Error.WriteLine("DENIED: invalid uninstall credential.");
            return 1;
        }
        catch (TimeoutException)
        {
            Console.Error.WriteLine("LOCK_CONTENTION: timed out waiting for lockout synchronization mutex; retry.");
            return 4;
        }
    }

    internal static int InstallRootCa()
    {
        var (success, thumbprint, message) = CertificateAuthority.InstallRootCaInteractive();
        if (success)
        {
            Console.WriteLine($"OK: {message} (Thumbprint={thumbprint})");
            return 0;
        }

        Console.Error.WriteLine($"ERROR: {message}");
        return 1;
    }

    internal static int UninstallRootCa()
    {
        var (removedRoot, removedMy) = CertificateAuthority.UninstallRootCaInteractive();
        Console.WriteLine($"OK: Magen Local Filtering CA removed (Root={removedRoot}, My={removedMy}).");
        return 0;
    }

    internal static Task<int> SeedUninstallPasswordAsync(TextReader? reader = null, string? secretsDir = null)
    {
        if (reader is null && !Console.IsInputRedirected)
            Console.Write("Enter the Magen uninstall password: ");
        // INFO-02 (SCR-20261226-21): Preserve password whitespace consistently (only strip line terminator/BOM, never Trim()).
        var password = reader is not null
            ? (reader.ReadLine()?.TrimEnd('\r', '\n') ?? string.Empty)
            : ReadMaskedPassword();
        if (string.IsNullOrWhiteSpace(password) || password.Length < DpapiMachineSecretStore.MinPasswordLength)
        {
            Console.Error.WriteLine($"ABORTED: password must be at least {DpapiMachineSecretStore.MinPasswordLength} characters.");
            return Task.FromResult(2);
        }

        var store = OperatingSystem.IsWindows()
            ? new DpapiMachineSecretStore(dir: secretsDir)
            : new DpapiMachineSecretStore(dir: secretsDir, protect: (d, _) => (byte[])d.Clone(), unprotect: (d, _) => (byte[])d.Clone(), applyAcl: false);

        // HIGH-19 (SCR-20261221-01): Refuse overwrite if an uninstall password already exists.
        if (store.HasPassword())
        {
            Console.Error.WriteLine("ERROR: uninstall password already configured; refusing overwrite.");
            return Task.FromResult(1);
        }

        store.SavePassword(password);
        Console.WriteLine($"OK: uninstall credential saved (PBKDF2-SHA256/{Constants.Pbkdf2Iterations} + DPAPI LocalMachine).");
        return Task.FromResult(0);
    }

    internal static async Task<int> VerifyUninstallPasswordAsync(
        TextReader? reader = null,
        string? secretsDir = null,
        Func<string, string, Task<ResponseFrame?>>? ipcSender = null)
    {
        if (reader is null && !Console.IsInputRedirected)
            Console.Write("Enter the Magen uninstall password to confirm removal: ");
        var password = reader is not null
            ? (reader.ReadLine() ?? string.Empty)
            : ReadMaskedPassword();
        if (string.IsNullOrWhiteSpace(password))
        {
            Console.Error.WriteLine("ABORTED: empty password.");
            return 2;
        }

        // CRIT-02 (SCR-20261221-01): Broker through MagenCommandPipe when running against the live service.
        if (secretsDir is null)
        {
            var sender = ipcSender ?? ((op, pwd) => TrySendCommandIpcAsync(op, pwd));
            var ipcResp = await sender("VERIFY_UNINSTALL", password).ConfigureAwait(false);
            if (ipcResp is not null)
            {
                if (ipcResp.Ok)
                {
                    Console.WriteLine($"OK: {ipcResp.Detail}");
                    return 0;
                }
                if ((ipcResp.Detail?.StartsWith("LOCKED_OUT", StringComparison.OrdinalIgnoreCase) ?? false))
                {
                    Console.Error.WriteLine(ipcResp.Detail);
                    return 3;
                }
                Console.Error.WriteLine($"DENIED: {ipcResp.Detail}");
                return 1;
            }
        }

        var store = new DpapiMachineSecretStore(dir: secretsDir);
        if (store.IsLockedOut(out var remaining))
        {
            Console.Error.WriteLine($"LOCKED_OUT: too many failed attempts. Retry in {(int)Math.Ceiling(remaining.TotalSeconds)}s.");
            return 3;
        }

        // SCR-20261213-01 (F-094 / T-004): Fail-closed when unseeded or inaccessible —
        // --verify-uninstall must NEVER return 0 on unseeded/invalid credentials.
        if (!store.HasPassword())
        {
            Console.Error.WriteLine("DENIED: no uninstall credential configured.");
            return 1;
        }

        if (store.VerifyPassword(password))
        {
            Console.WriteLine("OK: uninstall credential verified.");
            return 0;
        }

        if (store.IsLockedOut(out var newRemaining))
        {
            Console.Error.WriteLine($"LOCKED_OUT: invalid password. Retry in {(int)Math.Ceiling(newRemaining.TotalSeconds)}s.");
            return 3;
        }

        Console.Error.WriteLine("DENIED: invalid uninstall password.");
        return 1;
    }

    internal static string ReadMaskedPassword()
        => ReadMaskedPassword(
            readKey: () => Console.ReadKey(intercept: true),
            readLine: Console.ReadLine,
            isInputRedirected: Console.IsInputRedirected);

    /// <summary>
    /// HIGH-20 (SCR-20261221-01): Safely reads a masked password from interactive console,
    /// falling back gracefully to ReadLine when no Win32 console handle is attached (e.g. MSI Custom Actions).
    /// </summary>
    internal static string ReadMaskedPassword(
        Func<ConsoleKeyInfo> readKey,
        Func<string?> readLine,
        bool isInputRedirected)
    {
        if (isInputRedirected)
            return readLine() ?? string.Empty;

        var buffer = new StringBuilder();
        while (true)
        {
            ConsoleKeyInfo key;
            try
            {
                key = readKey();
            }
            catch (InvalidOperationException)
            {
                return readLine() ?? string.Empty;
            }

            if (key.Key == ConsoleKey.Enter)
            {
                try { Console.WriteLine(); } catch (IOException) { }
                return buffer.ToString();
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                if (buffer.Length > 0)
                {
                    buffer.Length--;
                    try { Console.Write("\b \b"); } catch (IOException) { }
                }
                continue;
            }

            if (!char.IsControl(key.KeyChar))
            {
                buffer.Append(key.KeyChar);
                try { Console.Write('*'); } catch (IOException) { }
            }
        }
    }
}
