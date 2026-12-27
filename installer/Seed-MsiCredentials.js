// CRIT-21 (SCR-20261222-10):
// Deferred WiX v4 JScript CustomAction executed inside msiexec.exe (Impersonate="no", SYSTEM).
// Reads hidden CustomActionData ("<installDir>\n<password>\n<trusteeEmail>\n<intensity>"),
// writes a BOM-free UTF-8 temp file inside %ProgramData%\Magen\secrets (SYSTEM-only ACL created
// by CA_GrantSandboxAcls), invokes Magen.Core.exe --seed-install-credentials --seed-file "<tmp>"
// with ZERO secrets on the command line, wipes/deletes the temp file in finally, and returns
// IDOK (1) on success or IDABORT (3) on failure so Windows Installer rolls back cleanly.

function writeUtf8NoBom(filePath, text) {
    var utf8 = new ActiveXObject("ADODB.Stream");
    utf8.Type = 2; // adTypeText
    utf8.Charset = "utf-8";
    utf8.Open();
    utf8.WriteText(text);
    utf8.Position = 0;
    utf8.Type = 1; // adTypeBinary
    // CrossWave F-14: Verify 3-byte UTF-8 BOM (0xEF 0xBB 0xBF) before skipping.
    if (utf8.Size >= 3) {
        utf8.Position = 0;
        var bomProbe = new ActiveXObject("ADODB.Stream");
        bomProbe.Type = 2; // adTypeText
        bomProbe.Charset = "iso-8859-1";
        bomProbe.Open();
        utf8.CopyTo(bomProbe, 3);
        bomProbe.Position = 0;
        var b3 = bomProbe.ReadText(3);
        bomProbe.Close();
        if (b3.length === 3 && b3.charCodeAt(0) === 0xEF && b3.charCodeAt(1) === 0xBB && b3.charCodeAt(2) === 0xBF) {
            utf8.Position = 3;
        } else {
            utf8.Position = 0;
        }
    }
    var out = new ActiveXObject("ADODB.Stream");
    out.Type = 1; // adTypeBinary
    out.Open();
    utf8.CopyTo(out);
    out.SaveToFile(filePath, 2); // adSaveCreateOverWrite
    out.Close();
    utf8.Close();
}

function SeedInstallCredentials() {
    var IDOK = 1;
    var IDABORT = 3;
    var fso = new ActiveXObject("Scripting.FileSystemObject");
    var shell = new ActiveXObject("WScript.Shell");
    var tmpPath = "";

    try {
        var raw = Session.Property("CustomActionData");
        if (!raw || raw.length === 0) {
            return IDABORT;
        }
        var lines = raw.split(/\r?\n/);
        if (lines.length < 4) {
            return IDABORT;
        }
        var installDir = lines[0];
        var password = lines[1];
        var email = lines[2];
        var intensity = lines[3];

        if (!installDir || !password || password.length < 8) {
            return IDABORT;
        }
        if (installDir.charAt(installDir.length - 1) !== "\\") {
            installDir += "\\";
        }
        var coreExe = installDir + "Magen.Core.exe";
        if (!fso.FileExists(coreExe)) {
            return IDABORT;
        }

        var progData = shell.ExpandEnvironmentStrings("%ProgramData%");
        var secretsDir = progData + "\\Magen\\secrets";
        if (!fso.FolderExists(secretsDir)) {
            fso.CreateFolder(secretsDir);
        }
        // CrossWave F-05: Unpredictable per-invocation suffix (GUID + random fallback) to prevent filename prediction.
        var randSuffix = "";
        try {
            var typeLib = new ActiveXObject("Scriptlet.TypeLib");
            randSuffix = String(typeLib.Guid).replace(/[^0-9A-Fa-f]/g, "");
        } catch (guidErr) {
            randSuffix = String(new Date().getTime()) + "-" + String(Math.floor(Math.random() * 1000000000));
        }
        tmpPath = secretsDir + "\\.msi-seed-" + randSuffix + ".tmp";

        var payload = password + "\n" + email + "\n" + intensity + "\n";
        writeUtf8NoBom(tmpPath, payload);

        var cmd = "\"" + coreExe + "\" --seed-install-credentials --seed-file \"" + tmpPath + "\"";
        var rc = shell.Run(cmd, 0, true);
        return (rc === 0) ? IDOK : IDABORT;
    } catch (e) {
        return IDABORT;
    } finally {
        try {
            if (tmpPath && fso.FileExists(tmpPath)) {
                try {
                    var wipeTs = fso.OpenTextFile(tmpPath, 2, false);
                    wipeTs.Write("0000000000000000000000000000000000000000000000000000000000000000");
                    wipeTs.Close();
                } catch (wipeErr) { /* best-effort zero-fill */ }
                fso.DeleteFile(tmpPath, true);
            }
        } catch (cleanupErr) {
            // Best-effort cleanup; Magen.Core.exe also zero-fills & deletes tmpPath in finally.
        }
    }
}
