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
                var dir = Path.GetDirectoryName(_logPath);
                if (!string.IsNullOrWhiteSpace(dir))
                    Directory.CreateDirectory(dir);

                if (File.Exists(_logPath) && new FileInfo(_logPath).Length >= MaxFileBytes)
                {
                    var backup = _logPath + ".1";
                    try
                    {
                        if (File.Exists(backup)) File.Delete(backup);
                        File.Move(_logPath, backup);
                    }
                    catch
                    {
                        // Best-effort rotation; continue appending if locked.
                    }
                }

                File.AppendAllText(_logPath, line, Encoding.UTF8);
            }
            catch
            {
                // Diagnostic file logging must never crash the core filtering service.
            }
        }
    }

    public void Dispose()
    {
        _disposed = true;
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
