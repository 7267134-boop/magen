namespace Magen.CoreService.Pipeline.Tdl;

using System;
using System.IO;
using System.IO.Compression;

/// <summary>
/// Manages the decompression and re-compression of HTTP payloads passing through the Proxy.
/// Essential for "Dual-Pipeline Compression" which prevents the StreamingRewriter from crashing
/// over GZIP payloads.
/// </summary>
public static class CompressionHandler
{
    /// <summary>
    /// Decompresses Gzip/Deflate byte arrays into plaintext HTML.
    /// </summary>
    public static byte[] Decompress(byte[] compressedBytes, string encodingType)
    {
        if (compressedBytes == null || compressedBytes.Length == 0) return Array.Empty<byte>();

        using var memoryStream = new MemoryStream(compressedBytes);
        using Stream decompressionStream = encodingType.ToLowerInvariant() switch
        {
            "gzip" => new GZipStream(memoryStream, CompressionMode.Decompress),
            "deflate" => new DeflateStream(memoryStream, CompressionMode.Decompress),
            "br" => new BrotliStream(memoryStream, CompressionMode.Decompress),
            _ => memoryStream // Unrecognized or Identity (none), return as-is
        };

        if (decompressionStream == memoryStream) return compressedBytes; // No compression

        using var resultStream = new MemoryStream();
        decompressionStream.CopyTo(resultStream);
        return resultStream.ToArray();
    }

    /// <summary>
    /// Re-compresses the plaintext HTML byte array back into the requested format 
    /// (after mutations) before sending it to the client.
    /// </summary>
    public static byte[] Compress(byte[] plainBytes, string encodingType)
    {
        if (plainBytes == null || plainBytes.Length == 0) return Array.Empty<byte>();

        using var memoryStream = new MemoryStream();
        using (Stream compressionStream = encodingType.ToLowerInvariant() switch
        {
            "gzip" => new GZipStream(memoryStream, CompressionLevel.Fastest),
            "deflate" => new DeflateStream(memoryStream, CompressionLevel.Fastest),
            "br" => new BrotliStream(memoryStream, CompressionLevel.Fastest),
            _ => memoryStream
        })
        {
            if (compressionStream != memoryStream)
            {
                compressionStream.Write(plainBytes, 0, plainBytes.Length);
            }
            else
            {
                // Unrecognized or Identity, return as-is
                return plainBytes;
            }
        } // Dispose flushes the compress stream into the memory stream

        return memoryStream.ToArray();
    }
}
