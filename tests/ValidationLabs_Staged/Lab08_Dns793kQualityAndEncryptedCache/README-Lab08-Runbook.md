Magen 3.2 Unified — Lab 08 Execution Runbook (לסוכנים וצ'אטים עתידיים)
1. מה מוכן בתיקייה זו (328 טסטים מוכנים להרצה מיידית)
כל 6 קבצי הבדיקות מוכנים להורדה ישירה לתוך: tests/Magen.Tests/ValidationLabs/Lab08_Dns793kQualityAndEncryptedCache/


1. Empirical793kDatasetDeepQualityAuditTests.cs (76 טסטים) — כולל מפיק אוטומטי ל-Lab08-Dns793k-And-EncryptedCache-Scorecard.json דרך משתנה הסביבה MAGEN_LAB08_SCORECARD_OUT.
2. DnsHeuristicDgaPunycodeAndScunthorpeTests.cs (63 טסטים)
3. EncryptedCacheEpochRotationAndTierJumpTests.cs (45 טסטים)
4. SlowDripPoisoningAndMultiTenantCloudDefenseTests.cs (59 טסטים)
5. DnsWireProtocolEchDoHAndFuzzTests.cs (50 טסטים + CsCheck + 25,000 מוטציות Fuzz)
6. Lab08EdgeCaseAndStressMatrixTests.cs (35 טסטים משלימים)
2. פקודות הרצה חיה ב-Linux VM (מיד לאחר חזרת ה-VM לפעולה)
export DOTNET_ROOT="$HOME/.dotnet"
export PATH="$DOTNET_ROOT:$DOTNET_ROOT/tools:$PATH"
export DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_NOLOGO=1
export LD_LIBRARY_PATH="/tmp/magen_linux_natives/lib:${LD_LIBRARY_PATH:-}"
export MAGEN_LAB08_SCORECARD_OUT="/var/tmp/magen_lab08/Lab08-Dns793k-And-EncryptedCache-Scorecard.json"


dotnet build src/Magen.sln -c Release -p:EnableWindowsTargeting=true -p:Platform=x64 -m:2 --disable-build-servers


dotnet tests/Magen.Tests/bin/x64/Release/net10.0-windows/Magen.Tests.dll \
  -namespace Magen.Tests.ValidationLabs.Lab08_Dns793kQualityAndEncryptedCache \
  -xml /var/tmp/magen_lab08/Lab08-Dns793k-EncryptedCache-TestResults.xml
3. לאן להעלות את תוצרי ההרצה החיה
* Lab08-Dns793k-EncryptedCache-TestResults.xml + Lab08-Dns793k-And-EncryptedCache-Scorecard.json -> לתיקייה 03-Execution-Results-Benchmarks-And-Telemetry (12g4EryYSLuOXTOGDQOL-lDk5pFr52eyT).
* פנקס 6 הצעות הליטוש המלא (LAB08-REF-01..06) כבר שמור בתיקייה 04-Refinement-Ledger-And-Upgrade-Proposals (1nUPH_GzuRrjLDgYjwGF3BbXgysLRAD6V): Lab08-StaticAudit-Refinement-Ledger-And-Agent-Handoff-Blueprint-HE (1tKga2P6lWxIIWgfKn_zo0frrbvS0ctMYA7mW60C2d0U).