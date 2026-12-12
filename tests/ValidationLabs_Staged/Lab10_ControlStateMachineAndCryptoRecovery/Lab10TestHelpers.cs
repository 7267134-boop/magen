namespace Magen.Tests.ValidationLabs.Lab10_ControlStateMachineAndCryptoRecovery;

using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

internal static class Lab10TestHelpers
{
    public static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "src", "Magen.sln")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate Magen repository root containing src/Magen.sln.");
    }

    public static string FindProd01Directory()
    {
        var env = Environment.GetEnvironmentVariable("MAGEN_LAB10_PROD01_DIR");
        if (!string.IsNullOrWhiteSpace(env) && Directory.Exists(env))
            return env;

        const string defaultPath = "/var/tmp/magen_lab10/prod01";
        if (Directory.Exists(defaultPath))
            return defaultPath;

        throw new DirectoryNotFoundException("Could not locate 01-Production-Final-Release bundle directory.");
    }

    public static int GetFreeLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    public sealed record HttpTestResponse(
        int StatusCode,
        Dictionary<string, string> Headers,
        string Body,
        string RawResponse);

    public static async Task<HttpTestResponse> SendRawHttpAsync(int port, string rawRequest, int timeoutMs = 5000)
    {
        using var client = new TcpClient();
        using var cts = new CancellationTokenSource(timeoutMs);
        await client.ConnectAsync(IPAddress.Loopback, port, cts.Token);
        await using var stream = client.GetStream();

        var reqBytes = Encoding.UTF8.GetBytes(rawRequest);
        await stream.WriteAsync(reqBytes, cts.Token);
        await stream.FlushAsync(cts.Token);

        using var ms = new MemoryStream();
        var buf = new byte[4096];
        while (true)
        {
            int n;
            try
            {
                n = await stream.ReadAsync(buf, cts.Token);
            }
            catch (IOException)
            {
                break;
            }
            if (n <= 0) break;
            ms.Write(buf, 0, n);
        }

        var raw = Encoding.UTF8.GetString(ms.ToArray());
        var splitIdx = raw.IndexOf("\r\n\r\n", StringComparison.Ordinal);
        if (splitIdx < 0)
            return new HttpTestResponse(0, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase), raw, raw);

        var head = raw[..splitIdx];
        var body = raw[(splitIdx + 4)..];
        var lines = head.Split("\r\n");
        var statusLine = lines[0].Split(' ');
        var status = statusLine.Length >= 2 && int.TryParse(statusLine[1], out var code) ? code : 0;

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in lines.Skip(1))
        {
            var idx = line.IndexOf(':');
            if (idx > 0)
                headers[line[..idx].Trim()] = line[(idx + 1)..].Trim();
        }

        return new HttpTestResponse(status, headers, body, raw);
    }

    public static Task<HttpTestResponse> SendHttpAsync(
        int port,
        string method,
        string path,
        string? host = null,
        string? origin = null,
        string? bearerToken = null,
        string? xMagenToken = null,
        string? xMagenUnlock = null,
        string? body = null,
        string? contentType = "application/json",
        Dictionary<string, string>? extraHeaders = null,
        string? rawContentLengthOverride = null)
    {
        var sb = new StringBuilder();
        sb.Append($"{method} {path} HTTP/1.1\r\n");
        if (host is not null)
            sb.Append($"Host: {host}\r\n");
        else
            sb.Append($"Host: 127.0.0.1:{port}\r\n");

        if (origin is not null)
            sb.Append($"Origin: {origin}\r\n");
        if (bearerToken is not null)
            sb.Append($"Authorization: Bearer {bearerToken}\r\n");
        if (xMagenToken is not null)
            sb.Append($"X-Magen-Token: {xMagenToken}\r\n");
        if (xMagenUnlock is not null)
            sb.Append($"X-Magen-Unlock: {xMagenUnlock}\r\n");

        if (extraHeaders is not null)
        {
            foreach (var kv in extraHeaders)
                sb.Append($"{kv.Key}: {kv.Value}\r\n");
        }

        var bodyBytes = body is not null ? Encoding.UTF8.GetBytes(body) : Array.Empty<byte>();
        if (method is "PUT" or "POST")
        {
            if (contentType is not null)
                sb.Append($"Content-Type: {contentType}\r\n");
            sb.Append($"Content-Length: {rawContentLengthOverride ?? bodyBytes.Length.ToString()}\r\n");
        }
        else if (rawContentLengthOverride is not null)
        {
            sb.Append($"Content-Length: {rawContentLengthOverride}\r\n");
        }

        sb.Append("Connection: close\r\n\r\n");
        if (body is not null)
            sb.Append(body);

        return SendRawHttpAsync(port, sb.ToString());
    }

    public static async Task WaitForPortOpenAsync(int port, int timeoutMs = 5000)
    {
        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < timeoutMs)
        {
            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync(IPAddress.Loopback, port);
                return;
            }
            catch (SocketException)
            {
                await Task.Delay(25);
            }
        }
        throw new TimeoutException($"Loopback port {port} did not open within {timeoutMs}ms.");
    }

    public static (int ExitCode, string StdOut, string StdErr) RunProcess(
        string fileName,
        string arguments,
        string? workingDirectory = null,
        string? stdIn = null,
        int timeoutMs = 15000)
    {
        using var proc = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                WorkingDirectory = workingDirectory ?? FindRepoRoot(),
                RedirectStandardInput = stdIn is not null,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            }
        };
        proc.Start();
        if (stdIn is not null)
        {
            proc.StandardInput.Write(stdIn);
            proc.StandardInput.Close();
        }
        var stdoutTask = proc.StandardOutput.ReadToEndAsync();
        var stderrTask = proc.StandardError.ReadToEndAsync();
        if (!proc.WaitForExit(timeoutMs))
        {
            try { proc.Kill(entireProcessTree: true); } catch { }
            throw new TimeoutException($"Process '{fileName} {arguments}' timed out after {timeoutMs}ms.");
        }
        return (proc.ExitCode, stdoutTask.Result, stderrTask.Result);
    }
}

/// <summary>
/// Persistent Node.js V8 runtime harness that loads recovery-portal/apps-script/Code.gs
/// VERBATIM (zero edits) inside a vm.Context with minimal Google Apps Script shims
/// backed by Node's built-in node:crypto module.
/// </summary>
internal sealed class CodeGsNodeV8Session : IDisposable
{
    private readonly Process _proc;
    private readonly object _ioLock = new();
    private readonly string _harnessScriptPath;

    public CodeGsNodeV8Session(string codeGsPath)
    {
        _harnessScriptPath = Path.Combine(Path.GetTempPath(), $"magen_codegs_v8_harness_{Guid.NewGuid():N}.js");
        File.WriteAllText(_harnessScriptPath, BuildHarnessJs(), new UTF8Encoding(false));

        _proc = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = "node",
                Arguments = $"\"{_harnessScriptPath}\" \"{codeGsPath}\"",
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            }
        };
        _proc.Start();
    }

    public JsonDocument ExecuteCommand(object payload)
    {
        lock (_ioLock)
        {
            var line = JsonSerializer.Serialize(payload);
            _proc.StandardInput.WriteLine(line);
            _proc.StandardInput.Flush();

            var respLine = _proc.StandardOutput.ReadLine();
            if (respLine is null)
            {
                var err = _proc.StandardError.ReadToEnd();
                throw new InvalidOperationException($"Node.js V8 harness exited unexpectedly. Stderr: {err}");
            }
            return JsonDocument.Parse(respLine);
        }
    }

    public void Dispose()
    {
        try
        {
            if (!_proc.HasExited)
            {
                _proc.StandardInput.Close();
                if (!_proc.WaitForExit(2000))
                    _proc.Kill(entireProcessTree: true);
            }
        }
        catch { }
        finally
        {
            _proc.Dispose();
            try { if (File.Exists(_harnessScriptPath)) File.Delete(_harnessScriptPath); } catch { }
        }
    }

    private static string BuildHarnessJs() => """
'use strict';
const fs = require('fs');
const vm = require('vm');
const crypto = require('crypto');
const readline = require('readline');
const { performance } = require('perf_hooks');

const codeGsPath = process.argv[2];
const codeGsSource = fs.readFileSync(codeGsPath, 'utf8');

function toSignedBytes(buf) {
  const out = new Array(buf.length);
  for (let i = 0; i < buf.length; i++) {
    out[i] = buf[i] > 127 ? buf[i] - 256 : buf[i];
  }
  return out;
}

function fromSignedBytes(arr) {
  const buf = Buffer.alloc(arr.length);
  for (let i = 0; i < arr.length; i++) {
    buf[i] = arr[i] & 0xff;
  }
  return buf;
}

let propsStore = new Map();
let cacheStore = new Map();
let sentEmails = [];
let inboxThreads = [];
let remainingDailyQuota = 95;
let lockAvailable = true;

const sandbox = {
  console: { log: () => {}, error: () => {}, warn: () => {} },
  Logger: { log: () => {} },
  LockService: {
    getScriptLock: () => ({
      tryLock: () => lockAvailable,
      releaseLock: () => {}
    })
  },
  PropertiesService: {
    getScriptProperties: () => ({
      getProperty: (k) => propsStore.has(k) ? propsStore.get(k) : null,
      setProperty: (k, v) => propsStore.set(k, v)
    })
  },
  CacheService: {
    getScriptCache: () => ({
      get: (k) => cacheStore.has(k) ? cacheStore.get(k) : null,
      put: (k, v, _ttl) => cacheStore.set(k, String(v))
    })
  },
  ContentService: {
    MimeType: { JSON: 'application/json' },
    createTextOutput: (txt) => ({
      _text: txt,
      _mime: 'text/plain',
      setMimeType(m) { this._mime = m; return this; },
      getContent() { return this._text; }
    })
  },
  MailApp: {
    getRemainingDailyQuota: () => remainingDailyQuota,
    sendEmail: (opts) => {
      sentEmails.push({ to: opts.to, subject: opts.subject, body: opts.body });
      remainingDailyQuota = Math.max(0, remainingDailyQuota - 1);
    }
  },
  GmailApp: {
    search: (_q, _start, _max) => inboxThreads
  },
  ScriptApp: {
    getProjectTriggers: () => [],
    deleteTrigger: () => {},
    newTrigger: () => ({ timeBased: () => ({ everyMinutes: () => ({ create: () => {} }) }) })
  },
  Utilities: {
    DigestAlgorithm: { SHA_256: 'sha256' },
    Charset: { UTF_8: 'utf8' },
    computeDigest: (_alg, value, _charset) => {
      const buf = typeof value === 'string' ? Buffer.from(value, 'utf8') : fromSignedBytes(value);
      return toSignedBytes(crypto.createHash('sha256').update(buf).digest());
    },
    computeHmacSha256Signature: (msg, secret, _charset) => {
      const buf = crypto.createHmac('sha256', Buffer.from(String(secret), 'utf8'))
        .update(Buffer.from(String(msg), 'utf8')).digest();
      return toSignedBytes(buf);
    },
    computeRsaSha256Signature: (data, privateKeyPem) => {
      const signer = crypto.createSign('RSA-SHA256');
      signer.update(Buffer.from(String(data), 'utf8'));
      signer.end();
      return toSignedBytes(signer.sign(privateKeyPem));
    },
    base64Decode: (b64) => toSignedBytes(Buffer.from(String(b64), 'base64')),
    base64DecodeWebSafe: (b64url) => {
      const std = String(b64url).replace(/-/g, '+').replace(/_/g, '/');
      const padded = std + '='.repeat((4 - (std.length % 4)) % 4);
      return toSignedBytes(Buffer.from(padded, 'base64'));
    },
    base64EncodeWebSafe: (signedArr) => {
      return fromSignedBytes(signedArr).toString('base64').replace(/\+/g, '-').replace(/\//g, '_');
    },
    newBlob: (signedArr) => ({
      getDataAsString: (_enc) => fromSignedBytes(signedArr).toString('utf8')
    }),
    formatDate: (date, _tz, _fmt) => {
      const d = new Date(date);
      const y = d.getUTCFullYear();
      const m = String(d.getUTCMonth() + 1).padStart(2, '0');
      const day = String(d.getUTCDate()).padStart(2, '0');
      return `${y}${m}${day}`;
    }
  }
};

const ctx = vm.createContext(sandbox);
vm.runInContext(codeGsSource, ctx, { filename: 'Code.gs' });

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  if (!line.trim()) return;
  try {
    const cmd = JSON.parse(line);
    if (cmd.op === 'reset') {
      propsStore = new Map();
      cacheStore = new Map();
      sentEmails = [];
      inboxThreads = [];
      remainingDailyQuota = 95;
      lockAvailable = true;
      if (cmd.privateKeyPem) propsStore.set('MAGEN_RSA_PRIVATE_KEY_PEM', cmd.privateKeyPem);
      if (cmd.hmacSecret) propsStore.set('MAGEN_PORTAL_HMAC_SECRET', cmd.hmacSecret);
      if (typeof cmd.remainingQuota === 'number') remainingDailyQuota = cmd.remainingQuota;
      if (typeof cmd.dailyCount === 'number') {
        const todayKey = 'daily_quota_' + sandbox.Utilities.formatDate(new Date(), 'UTC', 'yyyyMMdd');
        cacheStore.set(todayKey, String(cmd.dailyCount));
      }
      if (typeof cmd.lockAvailable === 'boolean') lockAvailable = cmd.lockAvailable;
      process.stdout.write(JSON.stringify({ ok: true }) + '\n');
      return;
    }

    if (cmd.op === 'doPost') {
      const beforeEmails = sentEmails.length;
      const t0 = performance.now();
      const out = ctx.doPost({ postData: { contents: cmd.rawBody } });
      const elapsedMs = performance.now() - t0;
      const responseJson = JSON.parse(out.getContent());
      const newEmails = sentEmails.slice(beforeEmails);
      process.stdout.write(JSON.stringify({
        ok: true,
        elapsedMs,
        response: responseJson,
        sentEmails: newEmails
      }) + '\n');
      return;
    }

    if (cmd.op === 'decryptDirect') {
      const u8 = ctx.signedToUint8_(sandbox.Utilities.base64Decode(cmd.cipherBase64));
      const parsedKey = ctx.parseRsaPrivateKeyPem_(cmd.privateKeyPem);
      const t0 = performance.now();
      const plainU8 = ctx.rsaOaepSha256DecryptPem_(u8, cmd.privateKeyPem);
      const elapsedMs = performance.now() - t0;
      process.stdout.write(JSON.stringify({
        ok: true,
        elapsedMs,
        useCrt: parsedKey ? Boolean(parsedKey.useCrt) : false,
        modulusBytes: parsedKey ? parsedKey.k : 0,
        decryptedText: plainU8 ? Buffer.from(plainU8).toString('utf8') : null
      }) + '\n');
      return;
    }

    if (cmd.op === 'pollRecoveryInbox') {
      const beforeEmails = sentEmails.length;
      const markedRead = [];
      inboxThreads = (cmd.messages || []).map((m, idx) => ({
        getMessages: () => [{
          isUnread: () => m.unread !== false,
          getFrom: () => m.from || '',
          getSubject: () => m.subject || 'Recovery',
          getPlainBody: () => m.body || '',
          markRead: () => { markedRead.push(idx); }
        }]
      }));
      const t0 = performance.now();
      ctx.pollRecoveryInbox();
      const elapsedMs = performance.now() - t0;
      process.stdout.write(JSON.stringify({
        ok: true,
        elapsedMs,
        sentEmails: sentEmails.slice(beforeEmails),
        markedRead
      }) + '\n');
      return;
    }

    process.stdout.write(JSON.stringify({ ok: false, error: 'unknown op' }) + '\n');
  } catch (err) {
    process.stdout.write(JSON.stringify({ ok: false, error: String(err && err.stack || err) }) + '\n');
  }
});
""";
}
