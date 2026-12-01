Lab 06 — Live KestrelMitmProxy, TLS Drip-Feed, HTTP Smuggling, Compression & Bypass Red-Team (Staged Test Suite)
Status: STAGED_CODE_READY_PENDING_LIVE_VM_EXECUTION
Total Staged Test Cases: 325 across 5 xUnit suites + 1 shared harness (Lab06ProxyTestHarness.cs)
Target Path in Repo: tests/Magen.Tests/ValidationLabs/Lab06_LiveMitmProxyTlsAndSmuggling/
Staged Files Inventory
1. Lab06ProxyTestHarness.cs — Shared live MitmProxyCore + CertificateAuthority loopback harness (127.0.0.1 & [::1]), Post-Quantum TLS 1.3 ClientHello frame builder (X25519MLKEM768 >= 2,400B across 2 TLS records), compression bomb builder, and thread-safe Lab06ScorecardCollector JSON emitter.
2. LiveProxyThroughputTtfbAndConnectionPoolTests.cs (60 tests) — Direct vs. MITM TLS ECDSA P-256 TTFB benchmarks, 10 MB throughput (MB/s), 50 concurrent clients on UpstreamConnectionPool, Keep-Alive longevity (up to 60 sequential requests), and dual-stack IPv4/IPv6 binding.
3. TlsPostQuantumFragmentationAndSniSpoofTests.cs (65 tests) — 1-byte / random-chunk TCP drip-feed of 2,400B+ Post-Quantum TLS 1.3 ClientHello across 2 TLS records, strict SniExtractor malformed/duplicate/IP-literal rejection, exact /32 & /128 IP matching (rejecting /24 CDN neighbor spoofing), Punycode IDN, IP SAN literals, and X.500 DN Injection neutralization.
4. HttpRequestSmugglingAndDomainFrontingTests.cs (70 tests) — RFC 9112 ValidateRequestFraming & ValidateResponseFraming smuggling matrix (CL.TE, TE.CL, TE.TE, xchunked, missing/duplicate Host, space/tab before colon, obs-fold, bare CR/LF, NUL) + live Domain Fronting on Request #1, #2, and #5 over a single Keep-Alive TLS tunnel.
5. ChunkedBoundarySplittingAndCompressionBombTests.cs (70 tests) — Transfer-Encoding: chunked mid-tag and mid-UTF-8 Hebrew boundary splitting, gzip/br/deflate decompression on HTML & raster images, 10 KB -> 50 MB compression bomb OOM defense, and MIME-spoofing magic-byte sniffing.
6. SsrfDohWebsocketAndSseStreamingTests.cs (60 tests) — 24 SSRF bypass vectors ([::ffff:127.0.0.1]:8099, octal/decimal/hex IP, 0.0.0.0, 169.254.169.254, RFC1918), 18 DoH endpoint blocks, live text/event-stream (SSE) zero-buffering incremental delivery, and live Upgrade: websocket (101 Switching Protocols) bidirectional relay.
Exact Live Execution Commands (Once Linux VM Recovers)
# 1. Extract Magen 3.2 Unified Full Source (File ID: 1rDoE9MRuwgax8xiL6XPMqjjlKaklybro)
mkdir -p magen_lab06
unzip -q -o downloads/Magen-3.2-Unified-Full-Source-With-Tests-Tools-Training.zip -d magen_lab06


# 2. Copy all 6 .cs files from this folder into:
#    magen_lab06/tests/Magen.Tests/ValidationLabs/Lab06_LiveMitmProxyTlsAndSmuggling/


# 3. Build Release x64 (if MitmProxyCore constructor has extra DI params, update ONLY Lab06ProxyTestHarness.cs)
export DOTNET_ROOT="$HOME/.dotnet"
export PATH="$HOME/.dotnet:$PATH"
export DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_NOLOGO=1
export LD_LIBRARY_PATH="/tmp/magen_linux_natives/lib:$LD_LIBRARY_PATH"


cd magen_lab06
dotnet build src/Magen.sln -c Release -p:Platform=x64 -p:EnableWindowsTargeting=true -m:2 --disable-build-servers
cp -f /tmp/magen_linux_natives/lib/*.so tests/Magen.Tests/bin/x64/Release/net10.0-windows/


# 4. Run all 325 live Lab 06 tests & emit real TRX XML + JSON Scorecard
dotnet vstest tests/Magen.Tests/bin/x64/Release/net10.0-windows/Magen.Tests.dll \
  --TestCaseFilter:"FullyQualifiedName~Lab06_LiveMitmProxyTlsAndSmuggling" \
  --logger:"trx;LogFileName=Lab06-LiveMitmProxyTlsAndSmuggling-TestResults.xml"
Post-Run Upload Targets in Google Drive
* 02-Generated-Test-Suites-Code (1QbjnWQpc-elb_vEvWpancAeFUzCpACMZ): Lab06-LiveMitmProxyTlsAndSmuggling-Tests.zip
* 03-Execution-Results-Benchmarks-And-Telemetry (12g4EryYSLuOXTOGDQOL-lDk5pFr52eyT): Lab06-LiveMitmProxyTlsAndSmuggling-TestResults.xml + Lab06-MitmProxy-Speed-And-RedTeam-Scorecard.json
* 04-Refinement-Ledger-And-Upgrade-Proposals (1nUPH_GzuRrjLDgYjwGF3BbXgysLRAD6V): Update Lab06-MitmProxy-TLS-Smuggling-BugAudit-And-Refinement-Ledger-HE with live measured TTFB/MB/s numbers.