# SCR-20261226-18 — Wave 18: `Magen.Inspect` Media & Video Parsers MEDIUM (`MED-89..MED-101`)

- **Date:** 2026-12-26
- **Status:** Implemented & Dry-Run Build Verified (CI pipelined)
- **Scope:** 13 MEDIUM bugs in `src/Magen.Inspect/`

## Summary of Fixes

| Bug ID | File | Fix Summary |
| :--- | :--- | :--- |
| `MED-89` | `VideoStreamExtractor.cs` | Walk leading `free`/`wide`/`skip` ISOBMFF padding boxes in `SniffFormat`; raise early-reject probe threshold to `4096` bytes; treat `UnsupportedFormat` as fail-closed when `failClosedWhenUnscanned == true`. |
| `MED-90` | `VideoStreamExtractor.cs` | Iterate all entries (up to 64) in `ParseMp4Stsd` so secondary `encv`/`sinf` sample entries after clear `avc1` trigger DRM fail-closed blocking. |
| `MED-91` | `VideoStreamExtractor.cs` | Support EBML/WebM `TrackNumber > 64` via lazy `HashSet<ulong>? VideoTrackNumbers` fallback in `ParseState`. |
| `MED-92` | `VideoStreamExtractor.cs` | Parse HLS/DASH up to `512 KiB`, strip UTF-8 BOM, remove HLS early break so late `#EXT-X-KEY` tags are caught, enforce exact `METHOD=NONE` attribute parsing, and parse DASH via DTD-prohibited `XmlReader`. |
| `MED-93` | `VideoStreamExtractor.cs` | Reassemble split PES headers in `ParseMpegTsKeyframeReal`, continue across non-IDR P/B access units until genuine H.264 IDR (`5`) or HEVC IRAP (`16..21`), and stop marking SPS/PPS-only as IDR. |
| `MED-94` | `VideoStreamExtractor.cs` | Replace flat byte scan in `TryExtractMp4CodecExtradata` with strict recursive `moov -> trak -> mdia -> minf -> stbl -> stsd -> sampleEntry` traversal (ignores spoofed `udta`/`free`/`mdat`). |
| `MED-95` | `PixelHeuristicsEngine.cs` | Guard `isPureSolidTile` and `isBimodalDocument` with `peakCellSkinRatio < Math.Max(0.35, cal.SkinRatioBlock)`. |
| `MED-96` | `PixelHeuristicsEngine.cs` | Walk PNG chunks from offset 8 to `acTL` or `IDAT`/`IEND` in `MayBeAnimatedContainer`. |
| `MED-97` | `PixelHeuristicsEngine.cs`, `ImagePhashChannel.cs` | Add shared `ApplyExifOrientation` helper covering all 8 `SKEncodedOrigin` values on downscaled bitmaps only (`64x64`, `384x384`). |
| `MED-98` | `ImagePhashChannel.cs` | Decode valid 8.4–30 MP PNG/BMP via low-memory scanline sampling (or escalate with `rejectedAsOversizedOrBomb = false`) while keeping `> 30 MP` / `> 16384 px` hard-blocked as decompression bombs. |
| `MED-100` | `ImagePhashChannel.cs` | Check both canonical and mirror hashes in `Decide()` strictly at `Constants.MihDefaultMaxHamming` (4); compute true minimum Hamming distance in `TryLookupMirrorInvariant`. |
| `MED-101` | `ImagePhashChannel.cs` | Align `TryDecodeToLuma32x32` with `TryComputeHashAndMirrorFromRgba64x64` via shared `DownsampleRgba64ToLuma32`; fix double `eps` deadband in `PackDct64Hash` (`v > median`). |
| `MED-99` | `FastVideoFrameScanner.cs` | Gate `TemporalSkinAccumulator` burst/peak/window-block tracking with `!PortraitDamped`; track `_lastIntensity` so raising intensity forces re-evaluation and prevents `staticDuplicate` from suppressing escalation. |

## Verification Tests Added
- `tests/Magen.Tests/Wave18/Wave18_AgentA_VideoContainerParsersTests.cs`
- `tests/Magen.Tests/Wave18/Wave18_AgentB_PixelPeakApngAndExifTests.cs`
- `tests/Magen.Tests/Wave18/Wave18_AgentC_PhashBombMirrorAndParityTests.cs`
- `tests/Magen.Tests/Wave18/Wave18_AgentD_TemporalSkinAndEscalationTests.cs`
