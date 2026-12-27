namespace Magen.Core;

using System.Globalization;
using System.Text;
using Microsoft.Extensions.Logging;

/// <summary>
/// Lightweight, zero-dependency rolling file logger writing MagenCore lifecycle &amp;
/// filtering diagnostics to <c>%ProgramData%\Magen\logs\magen-core.log</c>.
/// Ensures service-mode (Session 0) logs are always readable by Magen.App.exe and Magen.AdminQA.exe.
/// </summary>
internal sealed class MagenFileLoggerProvider : ILoggerProvider
{
    private static readonly long MaxFileBytes = 4L * 1024L * 1024L;
    private readonly string _logPath;
    private readonly object _writeLock = new();
    // LOW-11 (SCR-20261226-21): Reuse a persistent StreamWriter (FileShare.ReadWrite) instead of open/close per log line.
    private StreamWriter? _writer;
    private long _currentBytes;
    private volatile bool _disposed;

    public MagenFileLoggerProvider(string? logFilePath = null)
    {
        _logPath = string.IsNullOrWhiteSpace(logFilePath)
            ? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Magen", "logs", "magen-core.log")
            : logFilePath;
    }

    public ILogger CreateLogger(string categoryName) => new MagenFileLogger(this, categoryName);

    internal void WriteLine(LogLevel level, string category, string message, Exception? exception)
    {
        if (_disposed || level == LogLevel.None)
            return;

        var shortLevel = level switch
        {
            LogLevel.Trace => "TRC",
            LogLevel.Debug => "DBG",
            LogLevel.Information => "INF",
            LogLevel.Warning => "WRN",
            LogLevel.Error => "ERR",
            LogLevel.Critical => "CRT",
            _ => "LOG"
        };

        var sb = new StringBuilder(160);
        sb.Append('[');
        sb.Append(DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture));
        sb.Append("] [");
        sb.Append(shortLevel);
        sb.Append("] [");
        sb.Append(category);
        sb.Append("] ");
        sb.AppendLine(message);
        if (exception is not null)
        {
            sb.AppendLine(exception.ToString());
        }

        var line = sb.ToString();
        lock (_writeLock)
        {
            if (_disposed)
                return;

            try
            {
                if (_writer is null)
                {
                    var dir = Path.GetDirectoryName(_logPath);
                    if (!string.IsNullOrWhiteSpace(dir))
                        Directory.CreateDirectory(dir);
                    var fs = new FileStream(_logPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
                    _currentBytes = fs.Length;
                    _writer = new StreamWriter(fs, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)) { AutoFlush = true };
                }

                if (_currentBytes >= MaxFileBytes)
                {
                    var backup = _logPath + ".1";
                    try
                    {
                        _writer.Dispose();
                        _writer = null;
                        if (File.Exists(backup)) File.Delete(backup);
                        File.Move(_logPath, backup);
                    }
                    catch
                    {
                        // Best-effort rotation; reopen and continue appending if locked.
                    }
                    var fs = new FileStream(_logPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
                    _currentBytes = fs.Length;
                    _writer = new StreamWriter(fs, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)) { AutoFlush = true };
                }

                _writer.Write(line);
                _currentBytes += Encoding.UTF8.GetByteCount(line);
            }
            catch
            {
                // Diagnostic file logging must never crash the core filtering service.
            }
        }
    }

    public void Dispose()
    {
        lock (_writeLock)
        {
            _disposed = true;
            try { _writer?.Dispose(); } catch { /* best-effort */ }
            _writer = null;
        }
    }

    private sealed class MagenFileLogger(MagenFileLoggerProvider provider, string category) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Information;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (!IsEnabled(logLevel))
                return;

            var text = formatter(state, exception);
            if (string.IsNullOrEmpty(text) && exception is null)
                return;

            provider.WriteLine(logLevel, category, text, exception);
        }
    }
}
