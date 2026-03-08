namespace Magen.CoreService.Ipc;

using System;
using System.Runtime.InteropServices;

/// <summary>
/// The Unified Verdict Data Model (UVDM) - representing a single block of
/// evidence or decision made by a filtering component.
///
/// Designed with <see cref="LayoutKind.Sequential"/> and Pack=1 to ensure it
/// is exactly 48 bytes long with zero padding, allowing it to be safely copied
/// to/from unmanaged memory via pointers.
/// </summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public struct UvdmVerdict
{
    /// <summary>
    /// ID of the DOM element experiencing the verdict. Max 37 chars + null terminator.
    /// Used for surgical DOM alteration.
    /// char[38] = 76 bytes (C# char is 2 bytes).
    /// </summary>
    public unsafe fixed char DomAnchorId[38];

    /// <summary>Which engine made this decision.</summary>
    public SourceLayer Source;

    /// <summary>Probability of violation (0.0 to 1.0).</summary>
    public float ProbabilityScore;

    /// <summary>Normalised X origin (0.0 to 1.0).</summary>
    public float RegionX;
    
    /// <summary>Normalised Y origin (0.0 to 1.0).</summary>
    public float RegionY;
    
    /// <summary>Normalised Width (0.0 to 1.0).</summary>
    public float RegionW;
    
    /// <summary>Normalised Height (0.0 to 1.0).</summary>
    public float RegionH;

    /// <summary>Action required (if Decisive/Early Exit).</summary>
    public ActionDirective DecisiveAction;

    /// <summary>
    /// Padding to align struct to exactly 104 bytes.
    /// Layout: 76 (DomAnchorId) + 1 (Source) + 4 (Prob) + 4×4 (Regions) + 1 (Action) + 6 (Pad) = 104.
    /// </summary>
    public unsafe fixed byte Padding[6];
}
