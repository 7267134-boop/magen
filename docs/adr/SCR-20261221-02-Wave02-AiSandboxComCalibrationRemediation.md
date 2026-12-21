# פסק מועצת השבת — SCR-20261221-02 (Wave 02 Hardened v2: AI IPC, AppContainer Sandbox, MediaFoundation COM & Calibration Integrity)

- **משימה:** Magen v3.7.3 -> v3.8.0 Zero-Defect — Wave 02 Hardened v2 (14 באגים: 5 CRITICAL, 9 HIGH + הקשחות Red-Team)
- **תאריך:** 2026-12-21
- **סטטוס:** חתום (5/5 — 100% קונצנזוס)
- **Patch SHA-256 מאומת:** `ddd62e7aeed04b0e77040185360a539bdeae509999c0cca03f42ba2bc885abfb`

---

## 1. מה בוצע (What) ואיך זה עובד (How)

### Lane A — `Magen.AI` MMF Ring Protocol, Atomics, ACL & Anti-DoS
- **`CRIT-05` (`MmfRingBufferChannel.cs`, `Ipc/RingProtocol.cs`):** שיתוף אובייקטי MMF ו-Events בין Host ל-AppContainer Worker באמצעות `AppContainerNamedObjects` וירושת Handles מאובטחת (ביטול בידוד Kernel Namespace ב-Windows).
- **`HIGH-32` (`Ipc/NativeRingAtomics.cs`):** תיקון CAS ב-`TryCommitVerdictV2` כך שהתאוששות ABA לעולם אינה דורסת סלוט פעיל (`Processing`) ל-`Empty`.
- **`HIGH-36` (`MmfRingBufferChannel.cs`):** מימוש `ReclaimAbandonedSlotsLocked` להגנת DoS מפני Worker פרוץ/תקוע ב-AppContainer.
- **`HIGH-37` (`Ipc/RingProtocol.cs`, `MmfRingBufferChannel.cs`):** איפוס `OffShutdown` וסלוטים ישנים בפתיחה חוזרת (`restart`) של MMF קיים.
- **`HIGH-38` (`MmfRingBufferChannel.cs`):** אימות Owner SID של אובייקטי Kernel למניעת pre-squatting.

### Lane B — `SandboxLauncher` Session 0 Resilience
- **`CRIT-06` (`src/Magen.AI/SandboxLauncher.cs`):** התאוששות מתועדת ומאובטחת ב-Session 0 (`LocalSystem`) כאשר `CreateAppContainerProfile` אינו זמין, תוך שמירת Job Object והקשחת בידוד ללא Fail-Open.

### Lane C — `MediaFoundationKeyframeDecoder` COM Vtable, Lifecycle & Stride
- **`CRIT-07`, `HIGH-42`, `HIGH-43` (`src/Magen.AI.Worker/Native/MediaFoundationKeyframeDecoder.cs`):** תיקון אינדקס COM `vtbl[7]` עבור `MftGetOutputStreamInfo`, הוספת `CoInitializeEx` ושחרור תקין של `IMFSample`, תיקון CLSIDs ל-VP8/AV1, וטיפול מלא ב-Stride ויישור Macroblock של 16 פיקסלים ב-`ConvertDecodedSurfaceToRgb24`.

### Lane D — `Magen.AI.Worker` Calibration, DictaBERT Sliding-Window, Student Model & Logits
- **`CRIT-08` (`WorkerLoop.cs`):** אכיפת שלמות SHA-256/Ed25519 של `modesty-calibration-0-100.json` ללא שנמוך שקט.
- **`CRIT-09` (`Program.cs`, `WorkerLoop.cs`):** כיסוי Sliding-Window ב-`OnnxTextScorer` מעבר לחלון 128 טוקנים למניעת עקיפת Tail-Paste.
- **`HIGH-39` (`Program.cs`, `WorkerLoop.cs`):** ניתוב דינמי לממד הקלט של `student_4096_v2_int8.onnx` ללא התנגשות עם `TokenDim = 128`.
- **`HIGH-40` (`Program.cs`):** זיהוי `logits` מול `probabilities` לפי שם פלט המודל והפעלת Sigmoid מדויקת.
- **`HIGH-41` (`WorkerLoop.cs`):** אימות `acc.Capacity` לפני כל פעולת Raw Pointer CAS של `NativeRingAtomics`.

---

## 2. למה נבחרה הדרך הזו (Why) ואימות
- כל התיקונים שומרים על `Rule0`–`Rule12` (`Rule3` בידוד `unsafe`, `Rule10` חתימות מודלים, `Rule12` סנכרון פרוטוקול טבעת) ו-`Wave24AvComplianceTests`.
- כיסוי מלא באמצעות 5 קובצי טסטים חדשים: `Wave02_AgentA..D_*.cs` ו-`Wave02_RedTeam_HardeningAndStressTests.cs`.

---

## 3. תיקוני תאימות Windows-Native (מאומתים על Windows 11 x64 Release)
- **`MmfRingBufferChannel.cs`:** כאשר ספריית אובייקטי ה-AppContainer (`Sessions\<id>\AppContainerNamedObjects\<sid>`) אינה קיימת בסשן הנוכחי (`ERROR_PATH_NOT_FOUND=3` / `ERROR_ACCESS_DENIED=5`, למשל בסביבת טסטים/CI או Session 0 fallback), מתבצע fallback בטוח לשם הבסיס המוקשח תוך שימור מלא של `BuildProtectedMmfDacl` ואימות Owner SID (`EffectiveKernelName` חשוף פנימית לבדיקות).
- **`Wave02_AgentA_MmfRingAtomicsAndSecurityTests.cs`:** בטסט `High36_InvalidSlotStatus_ReclaimedByChannelOnNextOperation`, פתיחת הטבעת על Windows מתבצעת דרך `MemoryMappedFile.OpenExisting(ch.EffectiveKernelName)` (מול הקובץ הזמני בלינוקס).
- תוצאה על Windows Release x64: `499/499` עברו (`0 Failed, 0 Skipped`).
