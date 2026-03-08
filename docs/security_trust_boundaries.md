# Magen Security & Trust Boundaries

This diagram visualizes the separation of privileges, detailing component residency in Kernel Mode, User Mode (SYSTEM), and User Mode (Standard User), along with the explicitly defended transitions.

```mermaid
flowchart TD
    subgraph User["Standard User Space (Low Privilege)"]
        Browser["Web Browser"]
        Malware["Rogue Process"]
    end

    subgraph System["NT AUTHORITY\SYSTEM (High Privilege)"]
        Core["Magen.CoreService\n(Network Brain)"]
        Watchdog["Magen.WatchdogService\n(Crash Monitor)"]
        Analyzer["Magen.Analyzer\n(AI Inference)"]
    end

    subgraph Kernel["Kernel Space (Ring 0)"]
        WFP["Windows Filtering Platform\n(Fail-Closed Enforcer)"]
        WinDivert["WinDivert.sys\n(Packet Injection)"]
        WMI["WMI Event Trace\n(Win32_ProcessStopTrace)"]
    end

    %% Network Flow
    Browser -- "HTTP(S) Request" --> WFP
    WFP -- "Blocks by Default" -.-> Malware
    WFP -- "Permit (Dynamic)" --> WinDivert
    WinDivert <-->|"Extract & Reroute"| Core

    %% IPC and Watchdog Transitions
    Watchdog <-->|"NamedPipe/Heartbeat"| Core
    Watchdog <-->|"WMI Subscribe (Kernel)"| WMI
    
    %% Analytics IPC
    Core <-->|"Zero-Copy Ring Buffer"| Analyzer
    
    classDef highPriv fill:#f9f,stroke:#333,stroke-width:2px;
    classDef kernelPriv fill:#ff9,stroke:#333,stroke-width:2px;
    class WFP,WinDivert,WMI kernelPriv;
    class Core,Watchdog,Analyzer highPriv;
```
