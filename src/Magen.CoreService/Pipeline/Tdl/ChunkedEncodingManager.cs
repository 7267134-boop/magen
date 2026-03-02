namespace Magen.CoreService.Pipeline.Tdl;

using System;
using System.Text;
using Microsoft.Extensions.Logging;

/// <summary>
/// Converts regular HTTP streams into Chunked Transfer Encoding.
/// When the StreamingRewriter alters the HTML size, the original Content-Length 
/// provided by the server immediately becomes invalid, which breaks TCP.
/// 
/// This manager strips Content-Length and encodes the payload into valid Hex-Chunks
/// so the Proxy can return dynamic streaming sizes without dropping the connection.
/// </summary>
public sealed class ChunkedEncodingManager
{
    private readonly ILogger<ChunkedEncodingManager> _logger;
    private bool _headersModified;

    public ChunkedEncodingManager(ILogger<ChunkedEncodingManager> logger)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <summary>
    /// Encodes a raw byte payload into a valid Chunked string representation:
    /// [Hex Size] \r\n
    /// [Payload] \r\n
    /// </summary>
    public byte[] EncodeChunk(byte[] payload)
    {
        if (payload == null || payload.Length == 0)
        {
            return Array.Empty<byte>();
        }

        string hexSize = payload.Length.ToString("X") + "\r\n";
        byte[] sizeBytes = Encoding.ASCII.GetBytes(hexSize);
        byte[] crlf = Encoding.ASCII.GetBytes("\r\n");

        byte[] chunkedOutput = new byte[sizeBytes.Length + payload.Length + crlf.Length];
        
        Buffer.BlockCopy(sizeBytes, 0, chunkedOutput, 0, sizeBytes.Length);
        Buffer.BlockCopy(payload, 0, chunkedOutput, sizeBytes.Length, payload.Length);
        Buffer.BlockCopy(crlf, 0, chunkedOutput, sizeBytes.Length + payload.Length, crlf.Length);

        return chunkedOutput;
    }

    /// <summary>
    /// Generates the zero-length termination chunk that signals the end of the HTTP response.
    /// "0\r\n\r\n"
    /// </summary>
    public byte[] GetTerminatingChunk()
    {
        return Encoding.ASCII.GetBytes("0\r\n\r\n");
    }
}
