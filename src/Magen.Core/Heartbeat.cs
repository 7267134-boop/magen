namespace Magen.Core;

using System.Globalization;

/// <summary>
/// Heartbeat frame codec (Magen 2.4).
/// Wire format: "HEARTBEAT|{UTC ISO-8601}" or "HEARTBEAT|{UTC ISO-8601}|{PID}" every Constants.HeartbeatInterval.
/// Uses InvariantCulture + RoundtripKind for locale-independent parsing.
/// </summary>
internal static class HeartbeatCodec
{
    public const string Prefix = "HEARTBEAT|";

    public static string Encode(DateTimeOffset utcNow)
        => $"{Prefix}{utcNow.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture)}";

    public static string Encode(DateTimeOffset utcNow, int processId)
        => processId > 0
            ? $"{Prefix}{utcNow.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture)}|{processId}"
            : Encode(utcNow);

    /// <summary>Parses a heartbeat line. False => corrupt/hung writer => watchdog restart path.</summary>
    public static bool TryDecode(string? line, out DateTimeOffset timestamp)
        => TryDecode(line, out timestamp, out _);

    /// <summary>Parses a heartbeat line and extracts the optional sender PID if present.</summary>
    public static bool TryDecode(string? line, out DateTimeOffset timestamp, out int? processId)
    {
        timestamp = default;
        processId = null;

        if (line is null || !line.StartsWith(Prefix, StringComparison.Ordinal))
            return false;

        var payload = line[Prefix.Length..];
        var sepIdx = payload.IndexOf('|');
        string tsPart;
        if (sepIdx >= 0)
        {
            tsPart = payload[..sepIdx];
            var pidPart = payload[(sepIdx + 1)..];
            if (int.TryParse(pidPart, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedPid) && parsedPid > 0)
                processId = parsedPid;
            else
                return false;
        }
        else
        {
            tsPart = payload;
        }

        return DateTimeOffset.TryParse(
            tsPart,
            CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind,
            out timestamp);
    }
}
