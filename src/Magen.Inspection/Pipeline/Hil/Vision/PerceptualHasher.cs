namespace Magen.Inspection.Pipeline.Hil.Vision;

using System;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;
using System.Collections.Generic;
using System.Numerics;

/// <summary>
/// Perceptual image hashing (pHash) for near-duplicate detection.
///
/// <para><b>Algorithm</b>:
///   1. Resize input to 32ֳ—32 and convert to greyscale.
///   2. Apply a full 32ֳ—32 Discrete Cosine Transform (DCT-II).
///   3. Extract only the top-left 8ֳ—8 low-frequency coefficients.
///   4. Compute median of these 64 coefficients (excluding DC at [0,0]).
///   5. Generate a 64-bit fingerprint: bit=1 if coefficient ג‰¥ median.
/// </para>
///
/// <para><b>Comparison</b>:
///   Hamming distance = popcount(hash1 ^ hash2).
///   Distance ג‰₪ threshold ג†’ perceptual match.
/// </para>
///
/// <para>
/// The blacklist hash database is <b>not</b> built in.  Use
/// <see cref="LoadBlacklist"/> or <see cref="AddBlacklistHash"/> to
/// supply known-bad fingerprints externally.
/// </para>
/// </summary>
internal sealed class PerceptualHasher
{
    private readonly HilConfiguration _config;

    // Blacklist of known-bad perceptual hashes.
    private readonly HashSet<ulong> _blacklist = new();

    // Pre-computed DCT-II cosine coefficients for 32-point transform.
    // _dctCoeff[n, k] = cos(ֿ€(2n+1)k / 64)  for n,k גˆˆ [0,31]
    private static readonly double[,] DctCoeff32 = PrecomputeDctCoefficients(32);

    public PerceptualHasher(HilConfiguration config)
    {
        _config = config ?? throw new ArgumentNullException(nameof(config));
    }

    /// <summary>Number of hashes in the loaded blacklist.</summary>
    public int BlacklistCount => _blacklist.Count;

    // ג”€ג”€ Blacklist management ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>Adds a single known-bad hash to the blacklist.</summary>
    public void AddBlacklistHash(ulong hash) => _blacklist.Add(hash);

    /// <summary>Bulk-loads known-bad hashes from an enumerable.</summary>
    public void LoadBlacklist(IEnumerable<ulong> hashes)
    {
        foreach (var h in hashes)
            _blacklist.Add(h);
    }

    // ג”€ג”€ Hashing ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Computes the 64-bit perceptual hash of an image.
    /// </summary>
    /// <param name="pixels">Raw pixel data.</param>
    /// <param name="width">Source image width.</param>
    /// <param name="height">Source image height.</param>
    /// <param name="channels">Bytes per pixel (1=grey, 3=RGB, 4=RGBA).</param>
    public ulong ComputeHash(ReadOnlySpan<byte> pixels, int width, int height, int channels = 4)
    {
        // ג”€ג”€ Step 1: Resize to 32ֳ—32 greyscale ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        var grey32 = ResizeToGreyscale(pixels, width, height, channels, 32, 32);

        // ג”€ג”€ Step 2: Full 32ֳ—32 DCT-II ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        // We compute the full 2D DCT but only need the top-left 8ֳ—8
        // low-frequency coefficients for the hash.
        var lowFreq = new double[64]; // 8ֳ—8 coefficients
        ApplyDct32x32_ExtractLowFreq(grey32, lowFreq);

        // ג”€ג”€ Step 3: Compute median (excluding DC term at [0]) ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        var sorted = new double[63];
        Array.Copy(lowFreq, 1, sorted, 0, 63);
        Array.Sort(sorted);
        double median = sorted[31]; // middle of 63 values

        // ג”€ג”€ Step 4: Generate 64-bit fingerprint ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        ulong hash = 0;
        for (int i = 0; i < 64; i++)
        {
            if (lowFreq[i] >= median)
                hash |= 1UL << i;
        }

        return hash;
    }

    // ג”€ג”€ Comparison ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Returns the Hamming distance between two perceptual hashes.
    /// Uses hardware popcount when available.
    /// </summary>
    public static int HammingDistance(ulong a, ulong b)
        => BitOperations.PopCount(a ^ b);

    /// <summary>
    /// Checks whether <paramref name="hash"/> matches any entry in the
    /// blacklist within the configured Hamming threshold.
    /// Returns the best (lowest) distance found, or -1 if no match.
    /// </summary>
    public int FindBlacklistMatch(ulong hash)
    {
        int bestDistance = int.MaxValue;

        foreach (ulong blHash in _blacklist)
        {
            int dist = HammingDistance(hash, blHash);
            if (dist <= _config.PHashHammingThreshold)
            {
                if (dist < bestDistance)
                    bestDistance = dist;

                if (dist == 0) break; // perfect match
            }
        }

        return bestDistance <= _config.PHashHammingThreshold ? bestDistance : -1;
    }

    // ג”€ג”€ Internal helpers ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Nearest-neighbour resize + greyscale conversion.
    /// Greyscale via BT.601 luminance: Y = 0.299R + 0.587G + 0.114B.
    /// </summary>
    private static double[] ResizeToGreyscale(
        ReadOnlySpan<byte> src, int srcW, int srcH, int channels, int dstW, int dstH)
    {
        var dst = new double[dstW * dstH];
        double xRatio = (double)srcW / dstW;
        double yRatio = (double)srcH / dstH;

        for (int dy = 0; dy < dstH; dy++)
        {
            int sy = Math.Min((int)(dy * yRatio), srcH - 1);
            for (int dx = 0; dx < dstW; dx++)
            {
                int sx = Math.Min((int)(dx * xRatio), srcW - 1);
                int offset = (sy * srcW + sx) * channels;

                dst[dy * dstW + dx] = channels == 1
                    ? src[offset]
                    : 0.299 * src[offset] + 0.587 * src[offset + 1] + 0.114 * src[offset + 2];
            }
        }

        return dst;
    }

    /// <summary>
    /// Applies a full 2D DCT-II on the 32ֳ—32 image, but only extracts
    /// the top-left 8ֳ—8 low-frequency coefficients into <paramref name="output"/>.
    ///
    /// The 2D DCT is separable, so we compute it as two sequential 1D DCTs:
    ///   1. Row-wise 1D DCT (32 rows ֳ— 32 cols ג†’ only first 8 output cols kept)
    ///   2. Column-wise 1D DCT on the 32ֳ—8 intermediate ג†’ only first 8 output rows kept
    ///
    /// This avoids the full O(32ג´) = O(1M) of a naive 2D DCT.
    /// Actual cost: O(32ֲ² ֳ— 8 ֳ— 2) = O(16K) ג€” a 64ֳ— improvement.
    /// </summary>
    private static void ApplyDct32x32_ExtractLowFreq(double[] image, double[] output)
    {
        const int N = 32;
        const int K = 8; // only need low-frequency 8ֳ—8

        // ג”€ג”€ Row-wise 1D DCT: for each row, compute first K frequency bins ג”€ג”€
        // Result: intermediate[row * K + freqCol]  (32 rows ֳ— 8 freq columns)
        var intermediate = new double[N * K];

        for (int row = 0; row < N; row++)
        {
            for (int k = 0; k < K; k++)
            {
                double sum = 0;
                int rowOffset = row * N;
                for (int n = 0; n < N; n++)
                {
                    sum += image[rowOffset + n] * DctCoeff32[n, k];
                }
                intermediate[row * K + k] = sum;
            }
        }

        // ג”€ג”€ Column-wise 1D DCT on intermediate: 8 columns, first K rows ג”€ג”€
        // Result: output[freqRow * K + freqCol]  = 8ֳ—8 = 64 values
        for (int col = 0; col < K; col++)
        {
            for (int k = 0; k < K; k++)
            {
                double sum = 0;
                for (int n = 0; n < N; n++)
                {
                    sum += intermediate[n * K + col] * DctCoeff32[n, k];
                }
                output[k * K + col] = sum;
            }
        }
    }

    /// <summary>
    /// Pre-computes the DCT-II cosine coefficient matrix for an N-point transform.
    /// C(n, k) = cos(ֿ€(2n+1)k / 2N)
    /// </summary>
    private static double[,] PrecomputeDctCoefficients(int n)
    {
        var m = new double[n, n];
        double denom = 2.0 * n;
        for (int row = 0; row < n; row++)
        {
            for (int k = 0; k < n; k++)
            {
                m[row, k] = Math.Cos(Math.PI * (2.0 * row + 1.0) * k / denom);
            }
        }
        return m;
    }
}

