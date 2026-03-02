namespace Magen.CoreService.Ipc;

using System;
using System.Runtime.InteropServices;

/// <summary>
/// Status of an <see cref="FCO"/> request within the shared memory lifecycle.
/// </summary>
public enum FcoStatus : byte
{
    /// <summary>Memory block is empty/available for writing.</summary>
    Empty = 0,
    
    /// <summary>Proxy has written the payload and it is ready for ingestion.</summary>
    PendingAnalysis = 1,
    
    /// <summary>Pipeline is actively analyzing this payload.</summary>
    Processing = 2,
    
    /// <summary>TDL has formed a decision; UVDM data is populated and ready for Proxy to read.</summary>
    Completed = 3,
    
    /// <summary>An error occurred; Proxy should fail-closed or bypass based on policy.</summary>
    Error = 4
}

/// <summary>
/// The Source Layer identifying which engine produced the UVDM verdict.
/// Maps directly to the UVDM specification.
/// </summary>
public enum SourceLayer : byte
{
    Unknown = 0,
    Dns = 10,
    HilTextAc = 20,
    HilTextNbc = 21,
    HilImageSkin = 30,
    HilImagePHash = 31,
    HilLinkBloom = 40,
    HilVideoSum = 50,
    AiVision = 60,
    AiNlp = 61
}

/// <summary>
/// The Decisive Action a layer can enforce immediately (Early Exit).
/// </summary>
public enum ActionDirective : byte
{
    None = 0,
    Allow = 1,         // Whitelisted
    BlockConnection = 2, // Hard kill TCP (e.g., DNS Blacklist or pHash match)
    RemoveNode = 3,    // Surgical excision of HTML element
    BlurNode = 4       // CSS blurring of HTML element coordinates
}
