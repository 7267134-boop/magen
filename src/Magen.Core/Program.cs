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
    internal static Task<int> SeedInstallCredentialsAsync(string[] args)
    {
        if (args.Any(a => a.StartsWith("--password=", StringComparison.OrdinalIgnoreCase) ||
                          a.Equals("--password", StringComparison.OrdinalIgnoreCase)))
        {
            Console.Error.WriteLine("SECURITY_ERROR: Passing passwords via CLI arguments is forbidden. Pipe via STDIN.");
            return Task.FromResult(4);
        }

        return SeedInstallCredentialsFromStdinAsync();
    }

    /// <summary>
    /// Magen 3.2 installer verb (--seed-install-credentials --stdin): reads 3 lines
    /// (password, trusteeEmail, initialIntensity) strictly from StandardInput — NEVER command-line args!
    /// Seeds uninstall.hash.bin, recovery.email.bin, and MGC2-encrypted dynamic-filtering.json with SYSTEM-only ACLs.
    /// </summary>
    internal static Task<int> SeedInstallCredentialsFromStdinAsync(TextReader? reader = null, string? secretsDir = null, string? configPath = null)
    {
        var input = reader ?? Console.In;
        var password = input.ReadLine()?.Trim() ?? string.Empty;
        var trusteeEmail = input.ReadLine()?.Trim() ?? string.Empty;
        var intensityStr = input.ReadLine()?.Trim() ?? "50";

        if (string.IsNullOrWhiteSpace(password) || password.Length < DpapiMachineSecretStore.MinPasswordLength)
        {
            Console.Error.WriteLine($"ABORTED: password must be at least {DpapiMachineSecretStore.MinPasswordLength} characters.");
            return Task.FromResult(2);
        }

        var store = OperatingSystem.IsWindows()
            ? new DpapiMachineSecretStore(dir: secretsDir)
            : new DpapiMachineSecretStore(dir: secretsDir, protect: (d, _) => (byte[])d.Clone(), unprotect: (d, _) => (byte[])d.Clone(), applyAcl: false);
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

        var intensity = int.TryParse(intensityStr, out var parsed) ? Math.Clamp(parsed, 0, 100) : 50;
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
    internal static Task<int> PrepareUninstallAsync(TextReader? reader = null, string? secretsDir = null)
    {
        var store = new DpapiMachineSecretStore(dir: secretsDir);
        if (!store.HasPassword())
        {
            Console.WriteLine("OK: No uninstall password was seeded; allowing clean uninstall.");
            return Task.FromResult(0);
        }
        if (store.IsLockedOut(out var rem))
        {
            Console.Error.WriteLine($"LOCKED_OUT: retry in {(int)Math.Ceiling(rem.TotalSeconds)}s.");
            return Task.FromResult(3);
        }

        if (reader is null && !Console.IsInputRedirected)
            Console.Write("Enter Magen password or Offline Recovery Key: ");

        var secret = reader is not null
            ? (reader.ReadLine() ?? string.Empty)
            : ReadMaskedPassword();
        if (string.IsNullOrWhiteSpace(secret))
        {
            Console.Error.WriteLine("ABORTED: empty credential.");
            return Task.FromResult(2);
        }

        if (store.TryAuthorizeUninstallCredential(secret, out var via))
        {
            Console.WriteLine($"OK: uninstall authorized via {via}.");
            return Task.FromResult(0);
        }

        if (store.IsLockedOut(out var newRemaining))
        {
            Console.Error.WriteLine($"LOCKED_OUT: invalid credential. Retry in {(int)Math.Ceiling(newRemaining.TotalSeconds)}s.");
            return Task.FromResult(3);
        }

        Console.Error.WriteLine("DENIED: invalid uninstall credential.");
        return Task.FromResult(1);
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

    private static Task<int> SeedUninstallPasswordAsync()
    {
        if (!Console.IsInputRedirected)
            Console.Write("Enter the Magen uninstall password: ");
        var password = ReadMaskedPassword();
        if (string.IsNullOrWhiteSpace(password))
        {
            Console.Error.WriteLine("ABORTED: empty password.");
            return Task.FromResult(2);
        }

        var store = new DpapiMachineSecretStore();
        store.SavePassword(password);
        Console.WriteLine($"OK: uninstall credential saved (PBKDF2-SHA256/{Constants.Pbkdf2Iterations} + DPAPI LocalMachine).");
        return Task.FromResult(0);
    }

    private static Task<int> VerifyUninstallPasswordAsync()
    {
        var store = new DpapiMachineSecretStore();
        if (store.IsLockedOut(out var remaining))
        {
            Console.Error.WriteLine($"LOCKED_OUT: too many failed attempts. Retry in {(int)Math.Ceiling(remaining.TotalSeconds)}s.");
            return Task.FromResult(3);
        }

        if (!Console.IsInputRedirected)
            Console.Write("Enter the Magen uninstall password to confirm removal: ");
        var password = ReadMaskedPassword();
        if (string.IsNullOrWhiteSpace(password))
        {
            Console.Error.WriteLine("ABORTED: empty password.");
            return Task.FromResult(2);
        }

        // SCR-20261213-01 (F-094 / T-004): Fail-closed when unseeded or inaccessible —
        // --verify-uninstall must NEVER return 0 on unseeded/invalid credentials.
        if (!store.HasPassword())
        {
            Console.Error.WriteLine("DENIED: no uninstall credential configured.");
            return Task.FromResult(1);
        }

        if (store.VerifyPassword(password))
        {
            Console.WriteLine("OK: uninstall credential verified.");
            return Task.FromResult(0);
        }

        if (store.IsLockedOut(out var newRemaining))
        {
            Console.Error.WriteLine($"LOCKED_OUT: invalid password. Retry in {(int)Math.Ceiling(newRemaining.TotalSeconds)}s.");
            return Task.FromResult(3);
        }

        Console.Error.WriteLine("DENIED: invalid uninstall password.");
        return Task.FromResult(1);
    }

    internal static string ReadMaskedPassword()
    {
        if (Console.IsInputRedirected)
            return Console.ReadLine() ?? string.Empty;

        var buffer = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                Console.WriteLine();
                return buffer.ToString();
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                if (buffer.Length > 0)
                {
                    buffer.Length--;
                    Console.Write("\b \b");
                }
                continue;
            }

            if (!char.IsControl(key.KeyChar))
            {
                buffer.Append(key.KeyChar);
                Console.Write('*');
            }
        }
    }
}
