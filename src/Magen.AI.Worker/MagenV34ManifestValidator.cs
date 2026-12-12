using System;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;

namespace Magen.AI.Worker;

/// <summary>
/// Magen 3.4 Fail-Fast Startup Manifest Verifier (SHA-256 + contract version check).
/// </summary>
public static class MagenV34ManifestValidator
{
    public static bool VerifyArtifactSha256(string filePath, string expectedHexSha256)
    {
        if (!File.Exists(filePath)) return false;
        using var fs = File.OpenRead(filePath);
        byte[] hash = SHA256.HashData(fs);
        string actual = Convert.ToHexString(hash).ToLowerInvariant();
        return string.Equals(actual, expectedHexSha256.Trim().ToLowerInvariant(), StringComparison.Ordinal);
    }

    public static void ValidateContractVersion(string manifestJsonPath, string expectedPrefix = "3.4")
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(manifestJsonPath));
        string ver = doc.RootElement.GetProperty("version").GetString() ?? "";
        if (!ver.StartsWith(expectedPrefix, StringComparison.Ordinal))
            throw new InvalidOperationException($"Manifest contract mismatch: expected {expectedPrefix}*, got '{ver}'.");
    }
}
