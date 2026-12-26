namespace Magen.AdminQA;

using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;

public partial class MainWindow : Window
{
    private readonly AdminQaEngine _engine = new();
    private readonly CancellationTokenSource _windowCts = new();
    private readonly DispatcherTimer _liveTimer;
    private readonly ObservableCollection<ExperimentFeedRow> _feed = new();
    private readonly Random _rng = new();

    private readonly string[] _randomSearchQueries =
    {
        "מזג אוויר ירושלים",
        "היסטוריה של ארץ ישראל",
        "OpenAI programming documentation",
        "מתכון לחלה לשבת",
        "חדשות מדע וטכנולוגיה",
        "wikipedia mathematics",
        "שעון עולמי",
        "computer networking basics"
    };

    private readonly string[] _randomDomains =
    {
        "pornhub.com",
        "xvideos.com",
        "xnxx.com",
        "bet365.com",
        "gov.il",
        "moodle.org",
        "wikipedia.org",
        "example.com",
        "microsoft.com",
        "stackoverflow.com"
    };

    private static readonly SolidColorBrush ModeDeepBrush = CreateFrozenBrush(124, 58, 237);
    private static readonly SolidColorBrush ModeFocusedBrush = CreateFrozenBrush(79, 70, 229);
    private static readonly SolidColorBrush LiveOnBrush = CreateFrozenBrush(21, 128, 61);
    private static readonly SolidColorBrush LivePausedBrush = CreateFrozenBrush(100, 116, 139);

    private QaApiConfig? _cachedConfig;
    private bool _deepMode;
    private bool _liveEnabled = true;
    private bool _suppressSlider;
    private bool _polling;
    private bool _pollPending;

    private static SolidColorBrush CreateFrozenBrush(byte r, byte g, byte b)
    {
        var br = new SolidColorBrush(Color.FromRgb(r, g, b));
        br.Freeze();
        return br;
    }

    public MainWindow()
    {
        InitializeComponent();
        GridExperimentFeed.ItemsSource = _feed;
        PwdLabPassword.Password = _engine.LabPassword;

        _liveTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        _liveTimer.Tick += async (_, _) =>
        {
            try
            {
                await PollLiveTelemetryAsync();
            }
            catch (Exception ex)
            {
                ShowBanner($"שגיאה בעדכון טלמטריה: {ex.Message}", true);
            }
        };

        Loaded += MainWindow_Loaded;
        Closed += MainWindow_Closed;
    }

    private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        try
        {
            // What/How/Why (SCR-20261226-23, LOW-53): Load config once on startup instead of twice.
            await PollLiveTelemetryAsync(loadInitialConfig: false, queueIfBusy: true);
            await LoadConfigIntoUiAsync();
            _liveTimer.Start();
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בטעינת מעבדת QA: {ex.Message}", true);
        }
    }

    private void MainWindow_Closed(object? sender, EventArgs e)
    {
        _liveTimer.Stop();
        // What/How/Why (SCR-20261226-19, MED-104): Cancel pending UI operations before disposing HttpClient.
        _windowCts.Cancel();
        _engine.Dispose();
        _windowCts.Dispose();
    }

    private async Task PollLiveTelemetryAsync(bool loadInitialConfig = true, bool queueIfBusy = false)
    {
        if (_polling)
        {
            if (queueIfBusy) _pollPending = true;
            return;
        }
        _polling = true;
        try
        {
            var core = AdminQaEngine.GetServiceStatus("MagenCore");
            var wd = AdminQaEngine.GetServiceStatus("MagenWatchdog");
            var procs = AdminQaEngine.ReadMagenProcesses();
            var aiAlive = procs.Any(p => p.Name.Equals("Magen.AI.Worker", StringComparison.OrdinalIgnoreCase));
            var proxies = AdminQaEngine.ReadAllUserProxies();
            var activeProxyCount = proxies.Count(p => p.Enabled && p.ProxyServer.Contains("127.0.0.1:8080", StringComparison.OrdinalIgnoreCase));
            var ports = AdminQaEngine.ReadMagenPorts();

            PillCore.Text = $"Core: {core}";
            PillCore.Foreground = core == "Running" ? Brushes.LightGreen : Brushes.Salmon;

            PillWatchdog.Text = $"Watchdog: {wd}";
            PillWatchdog.Foreground = wd == "Running" ? Brushes.LightGreen : Brushes.Gold;

            PillAiWorker.Text = aiAlive ? "AI Worker: פעיל" : "AI Worker: כבוי";
            PillAiWorker.Foreground = aiAlive ? Brushes.LightGreen : Brushes.Gold;

            PillProxy.Text = activeProxyCount > 0 ? $"Proxy: פעיל ({activeProxyCount} משתמשים)" : "Proxy: כבוי";
            PillProxy.Foreground = activeProxyCount > 0 ? Brushes.LightGreen : Brushes.Salmon;

            var apiRes = await _engine.CallLoopbackApiAsync(HttpMethod.Get, "/api/status", null, false);
            if (apiRes.Ok)
            {
                PillApi.Text = $"API :8099 OK ({apiRes.LatencyMs:F0} ms)";
                PillApi.Foreground = Brushes.LightGreen;
                if (loadInitialConfig && _cachedConfig is null)
                    await LoadConfigIntoUiAsync();
            }
            else
            {
                PillApi.Text = "API :8099 כבוי";
                PillApi.Foreground = Brushes.Salmon;
            }

            PillAutoUnlock.Text = _engine.AutoUnlockEnabled
                ? (_engine.IsUnlocked ? "Auto-Unlock: פתוח ✅" : "Auto-Unlock: מוכן")
                : "Auto-Unlock: כבוי";
            PillAutoUnlock.Foreground = _engine.AutoUnlockEnabled ? Brushes.LightGreen : Brushes.Gold;

            GridProcesses.ItemsSource = procs;
            GridUserProxies.ItemsSource = proxies;
            GridPorts.ItemsSource = ports;
            TxtInterceptionMode.Text = $"Interception.Mode: {AdminQaEngine.GetInterceptionModeFromDisk()}";

            var logs = await _engine.CollectLiveLogsAsync(TxtLogFilter.Text, _deepMode);
            GridLiveLogs.ItemsSource = logs;

            TxtFooter.Text = $"עודכן בלייב: {DateTime.Now:HH:mm:ss} | מצב: {(_deepMode ? "עומק מלא" : "ממוקד")}";
        }
        catch { }
        finally
        {
            _polling = false;
            if (_pollPending)
            {
                _pollPending = false;
                _ = PollLiveTelemetryAsync(loadInitialConfig: true, queueIfBusy: false);
            }
        }
    }

    private async Task LoadConfigIntoUiAsync()
    {
        var cfg = await _engine.GetConfigAsync();
        if (cfg is null) return;
        _cachedConfig = cfg;
        BtnQaSaveConfig.IsEnabled = true;
        _suppressSlider = true;
        try
        {
            SliderQaIntensity.Value = Math.Clamp(cfg.Intensity, 0, 100);
            TxtQaIntensity.Text = $"{cfg.Intensity} / 100";
            TxtQaWhitelist.Text = string.Join(Environment.NewLine, cfg.Whitelist ?? Array.Empty<string>());
            TxtQaBlacklist.Text = string.Join(Environment.NewLine, cfg.Blacklist ?? Array.Empty<string>());
        }
        finally
        {
            _suppressSlider = false;
        }
    }

    private void BtnToggleMode_Click(object sender, RoutedEventArgs e)
    {
        _deepMode = !_deepMode;
        BtnToggleMode.Content = _deepMode ? "🔬 מצב עומק מלא (EventLog+)" : "🎯 מצב ממוקד (לחץ לעומק)";
        BtnToggleMode.Background = _deepMode ? ModeDeepBrush : ModeFocusedBrush;
    }

    private void BtnToggleLive_Click(object sender, RoutedEventArgs e)
    {
        _liveEnabled = !_liveEnabled;
        if (_liveEnabled)
        {
            _liveTimer.Start();
            BtnToggleLive.Content = "🟢 LIVE 2s";
            BtnToggleLive.Background = LiveOnBrush;
        }
        else
        {
            _liveTimer.Stop();
            BtnToggleLive.Content = "⏸️ מושהה";
            BtnToggleLive.Background = LivePausedBrush;
        }
    }

    private void ChkAutoUnlock_Changed(object sender, RoutedEventArgs e)
    {
        _engine.AutoUnlockEnabled = ChkAutoUnlock.IsChecked == true;
    }

    private void SliderQaIntensity_ValueChanged(object sender, RoutedPropertyChangedEventArgs<double> e)
    {
        if (_suppressSlider || TxtQaIntensity is null) return;
        TxtQaIntensity.Text = $"{(int)Math.Round(e.NewValue)} / 100";
    }

    private void QaTier_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button b && b.Tag is string s && int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v))
        {
            SliderQaIntensity.Value = v;
            TxtQaIntensity.Text = $"{v} / 100";
        }
    }

    // ── Tab 1 Actions ──

    private async void BtnDeployInstant_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            BtnDeployInstant.IsEnabled = false;
            var enteredPwd = PwdLabPassword.Password.Trim();
            if (!string.IsNullOrWhiteSpace(enteredPwd))
                _engine.LabPassword = enteredPwd;
            TxtDeployLog.Clear();
            var intensity = (int)Math.Round(SliderQaIntensity.Value);
            var (ok, _) = await _engine.DeployMagenInstantAsync(intensity, line =>
            {
                if (_windowCts.IsCancellationRequested) return;
                Dispatcher.BeginInvoke(() =>
                {
                    if (_windowCts.IsCancellationRequested) return;
                    TxtDeployLog.AppendText(line + Environment.NewLine);
                    TxtDeployLog.ScrollToEnd();
                });
            }, _windowCts.Token);

            ShowBanner(ok ? "✅ מגן 3.7.3 + Magen.App.exe הותקנו והופעלו במיידי!" : "⚠️ ההתקנה הסתיימה עם אזהרות — ראה לוג למעלה.", !ok);
            await PollLiveTelemetryAsync();
            await LoadConfigIntoUiAsync();
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בהתקנה מהירה: {ex.Message}", true);
        }
        finally
        {
            BtnDeployInstant.IsEnabled = true;
        }
    }

    private async void BtnCleanUninstall_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            BtnCleanUninstall.IsEnabled = false;
            var enteredPwd = PwdLabPassword.Password.Trim();
            if (!string.IsNullOrWhiteSpace(enteredPwd))
                _engine.LabPassword = enteredPwd;
            TxtDeployLog.Clear();
            var (ok, _) = await _engine.UninstallMagenCleanAsync(line =>
            {
                if (_windowCts.IsCancellationRequested) return;
                Dispatcher.BeginInvoke(() =>
                {
                    if (_windowCts.IsCancellationRequested) return;
                    TxtDeployLog.AppendText(line + Environment.NewLine);
                    TxtDeployLog.ScrollToEnd();
                });
            }, _windowCts.Token);
            ShowBanner(ok ? "✅ השירותים הוסרו והפרוקסי אופס באופן נקי." : "⚠️ שגיאה בהסרה.", !ok);
            await PollLiveTelemetryAsync();
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בהסרה: {ex.Message}", true);
        }
        finally
        {
            BtnCleanUninstall.IsEnabled = true;
        }
    }

    private async void BtnSvcStart_Click(object sender, RoutedEventArgs e) => await RunSvcActionAsync("start");
    private async void BtnSvcStop_Click(object sender, RoutedEventArgs e) => await RunSvcActionAsync("stop");
    private async void BtnSvcRestart_Click(object sender, RoutedEventArgs e) => await RunSvcActionAsync("restart");

    private async Task RunSvcActionAsync(string action)
    {
        try
        {
            var msg = await _engine.ControlServicesAsync(action);
            ShowBanner(msg, false);
            await PollLiveTelemetryAsync();
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בשליטה בשירותים: {ex.Message}", true);
        }
    }

    private void BtnLaunchUserApp_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var appPath = Path.Combine(AdminQaEngine.DefaultInstallDir, "Magen.App.exe");
            if (!File.Exists(appPath))
            {
                ShowBanner($"לא נמצא {appPath}. הפעל קודם 'התקן והפעל מגן מיד'.", true);
                return;
            }
            Process.Start(new ProcessStartInfo(appPath) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בהפעלת Magen.App: {ex.Message}", true);
        }
    }

    private async void BtnQaSaveConfig_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            // SCR-20261222-09 (HIGH-84): Refuse to save before initial config load to preserve Updates preferences.
            if (_cachedConfig is null)
            {
                ShowBanner("יש להמתין לטעינת ההגדרות מהשירות לפני שמירה.", true);
                return;
            }

            var enteredPwd = PwdLabPassword.Password.Trim();
            if (!string.IsNullOrWhiteSpace(enteredPwd))
            {
                _engine.LabPassword = enteredPwd;
                _engine.SaveQaState();
            }
            var cfg = AdminQaEngine.BuildSaveConfigPayload(
                _cachedConfig,
                (int)Math.Round(SliderQaIntensity.Value),
                ParseLines(TxtQaWhitelist.Text),
                ParseLines(TxtQaBlacklist.Text));

            var (ok, detail) = await _engine.SaveConfigAsync(cfg);
            if (ok) _cachedConfig = cfg;
            ShowBanner(ok ? $"✅ {detail}" : $"❌ {detail}", !ok);
            AddFeed("CONFIG", $"Intensity={cfg.Intensity}", ok ? "✅ SAVED" : "❌ ERR", detail, 0);
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בשמירת הגדרות: {ex.Message}", true);
        }
    }

    private async void BtnQaReloadConfig_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            await LoadConfigIntoUiAsync();
            ShowBanner("ההגדרות נטענו מהשירות.", false);
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בטעינת הגדרות: {ex.Message}", true);
        }
    }

    // ── Tab 2 Actions: Live DNS Batch, Live Images & Random Web Search ──

    private async void BtnRunDnsBatch_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var domains = ParseLines(TxtDnsBatch.Text);
            if (domains.Length == 0) return;

            var wl = new HashSet<string>(ParseLines(TxtQaWhitelist.Text), StringComparer.OrdinalIgnoreCase);
            var bl = new HashSet<string>(ParseLines(TxtQaBlacklist.Text), StringComparer.OrdinalIgnoreCase);

            var tasks = domains.Select(d =>
            {
                var hint = bl.Contains(d) ? "שחורה אישית" : (wl.Contains(d) ? "לבנה אישית" : "מאגר/רגיל");
                return _engine.ProbeDnsSinkholeAsync(d, hint);
            });
            var results = await Task.WhenAll(tasks);
            GridDnsResults.ItemsSource = results;

            var blocked = results.Count(r => r.Verdict.Contains("BLOCKED"));
            var allowed = results.Count(r => r.Verdict.Contains("ALLOWED"));
            ShowBanner($"בדיקת DNS חיה הסתיימה: {blocked} נחסמו, {allowed} הותרו מתוך {results.Length} דומיינים.", false);
            foreach (var r in results.Take(6))
                AddFeed("DNS :53353", r.Domain, r.Verdict, $"{r.Rcode} -> {r.ResolvedIp}", r.LatencyMs);
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בבדיקת DNS: {ex.Message}", true);
        }
    }

    private void BtnDnsAddPersonal_Click(object sender, RoutedEventArgs e)
    {
        var all = ParseLines(TxtDnsBatch.Text)
            .Concat(ParseLines(TxtQaWhitelist.Text))
            .Concat(ParseLines(TxtQaBlacklist.Text))
            .Distinct(StringComparer.OrdinalIgnoreCase);
        TxtDnsBatch.Text = string.Join(Environment.NewLine, all);
    }

    private void BtnDnsAddRandom_Click(object sender, RoutedEventArgs e)
    {
        var pick = _randomDomains.OrderBy(_ => _rng.Next()).Take(4);
        var all = ParseLines(TxtDnsBatch.Text).Concat(pick).Distinct(StringComparer.OrdinalIgnoreCase);
        TxtDnsBatch.Text = string.Join(Environment.NewLine, all);
    }

    private void BtnImgSynthClean_Click(object sender, RoutedEventArgs e) => ShowImageResult(_engine.AnalyzeSyntheticImage("clean"));
    private void BtnImgSynthDoc_Click(object sender, RoutedEventArgs e) => ShowImageResult(_engine.AnalyzeSyntheticImage("document"));
    private void BtnImgSynthSkin_Click(object sender, RoutedEventArgs e) => ShowImageResult(_engine.AnalyzeSyntheticImage("skin"));

    private void BtnImgUpload_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "בחר תמונה לבדיקת סינון חיה",
            Filter = "קבצי תמונה|*.png;*.jpg;*.jpeg;*.bmp;*.webp;*.gif|כל הקבצים|*.*"
        };
        if (dlg.ShowDialog() != true) return;
        try
        {
            ShowImageResult(_engine.AnalyzeLocalImageFile(dlg.FileName));
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בפענוח תמונה: {ex.Message}", true);
        }
    }

    private async void BtnImgUrl_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var url = TxtImgUrl.Text.Trim();
            if (string.IsNullOrWhiteSpace(url)) return;
            TxtImgVerdict.Text = "מוריד תמונה דרך פרוקסי מגן (127.0.0.1:8080) ומנתח...";
            var res = await _engine.FetchAndAnalyzeImageViaProxyAsync(url);
            ShowImageResult(res);
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בבדיקת תמונה מ-URL: {ex.Message}", true);
        }
    }

    private void ShowImageResult(ImageAnalysisResult r)
    {
        ImgPreview.Source = r.Preview;
        TxtImgVerdict.Text =
            $"מקור: {r.SourceLabel}\n" +
            $"סטטוס: {r.HttpStatus} | זמן: {r.LatencyMs} ms\n" +
            $"מידות: {r.Width}x{r.Height} ({r.ByteLength:N0} B)\n" +
            $"שיעור עור (YCbCr/RGB): {r.SkinRatioPercent}% (סף נוכחי לעוצמה {_engine.ActiveIntensity}: {r.ThresholdPercent}%)\n" +
            $"הכרעה: {r.Verdict}";
        AddFeed("IMAGE", r.SourceLabel, r.Verdict, $"Skin={r.SkinRatioPercent}% | {r.HttpStatus}", r.LatencyMs);
    }

    private async void BtnRunWebSearch_Click(object sender, RoutedEventArgs e)
        => await ExecuteWebSearchAsync(TxtSearchQuery.Text.Trim());

    private async void BtnRunRandomSearch_Click(object sender, RoutedEventArgs e)
    {
        var q = _randomSearchQueries[_rng.Next(_randomSearchQueries.Length)];
        TxtSearchQuery.Text = q;
        await ExecuteWebSearchAsync(q);
    }

    private async Task ExecuteWebSearchAsync(string query)
    {
        try
        {
            var engineName = (CmbSearchEngine.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "DuckDuckGo";
            TxtSearchOutput.Text = $"שולח בקשה חיה דרך פרוקסי מגן 127.0.0.1:8080 ({engineName})...";
            var res = await _engine.RunLiveWebSearchViaProxyAsync(engineName, query);
            TxtSearchOutput.Text =
                $"מנוע: {res.Engine}\n" +
                $"שאילתה: {res.Query}\n" +
                $"URL: {res.Url}\n" +
                $"סטטוס: {res.Status} | גודל: {res.Bytes:N0} B | זמן: {res.LatencyMs} ms\n" +
                $"הכרעה: {res.Verdict}\n\n" +
                $"תקציר תוכן:\n{res.Snippet}";
            AddFeed("SEARCH", $"{res.Engine}: {res.Query}", res.Verdict, $"{res.Status} ({res.Bytes:N0} B)", res.LatencyMs);
        }
        catch (Exception ex)
        {
            TxtSearchOutput.Text = $"שגיאה בחיפוש: {ex.Message}";
        }
    }

    private async void BtnTestBlockedConnect_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var r = await _engine.ProbeProxyConnectAsync("pornhub.com", 443);
            var verdict = r.HttpStatus == 403 ? "⛔ BLOCKED (HTTP 403)" : $"⚠️ HTTP {r.HttpStatus}";
            TxtSearchOutput.Text = $"בדיקת CONNECT ישירה ל-127.0.0.1:8080 עבור pornhub.com:443\nתגובה: {r.StatusLine}\nזמן: {r.LatencyMs} ms\nהכרעה: {verdict}";
            AddFeed("MITM :8080", "CONNECT pornhub.com:443", verdict, r.StatusLine, r.LatencyMs);
        }
        catch (Exception ex)
        {
            TxtSearchOutput.Text = $"שגיאה: {ex.Message}";
        }
    }

    // ── Tab 3: 12-Check Suite & Filter Explainer ──

    private async void BtnRun12Checks_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            BtnRun12Checks.IsEnabled = false;
            TxtSuiteSummary.Text = "מריץ 12 בדיקות מערכת חיות...";
            var rows = await _engine.Run12CheckSuiteAsync();
            GridSuiteChecks.ItemsSource = rows;
            var pass = rows.Count(r => r.Status == "PASS");
            var fail = rows.Count(r => r.Status == "FAIL");
            TxtSuiteSummary.Text = $"סיכום: {pass}/12 PASS | {fail} FAIL";
            ShowBanner($"בדיקת 12 הנקודות הסתיימה: {pass} עברו, {fail} נכשלו.", fail > 0);
            AddFeed("SUITE-12", "VM Full Verification", $"{pass}/12 PASS", $"FAIL={fail}", rows.Sum(r => r.LatencyMs));
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בהרצת 12 הבדיקות: {ex.Message}", true);
        }
        finally
        {
            BtnRun12Checks.IsEnabled = true;
        }
    }

    private async void BtnExplainFilter_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var url = TxtExplainUrl.Text.Trim();
            var host = Uri.TryCreate(url, UriKind.Absolute, out var u) ? u.Host : url;
            var sb = new StringBuilder();
            sb.AppendLine($"=== ניתוח סינון חי (L0 -> L4) עבור: {host} ===");

            var dnsProbe = await _engine.ProbeDnsSinkholeAsync(host, "explain");
            sb.AppendLine($"[L1 Live DNS :53353] {dnsProbe.Verdict} | RCODE={dnsProbe.Rcode} | IP={dnsProbe.ResolvedIp} ({dnsProbe.LatencyMs} ms)");

            var proxyProbe = await _engine.ProbeProxyConnectAsync(host, 443);
            sb.AppendLine($"[L1/L0.5 MITM :8080] CONNECT -> {proxyProbe.StatusLine} ({proxyProbe.LatencyMs} ms)");

            var dbHits = await _engine.SearchDns793kAsync(host, 5);
            if (dbHits.Count > 0)
            {
                sb.AppendLine($"[793K DNS DB] נמצאו {dbHits.Count} התאמות:");
                foreach (var h in dbHits)
                    sb.AppendLine($"   - {h.Domain} | {h.CategoriesHebrew} (mask={h.CategoryMask})");
            }
            else
            {
                sb.AppendLine("[793K DNS DB] הדומיין לא מופיע ברשימת החסימה הסטטית (יעבור לבדיקת L2-L4).");
            }

            var dry = await _engine.CallLoopbackApiAsync(HttpMethod.Post, "/api/diagnostics/dry-run",
                new { url, sample = TxtExplainSample.Text });
            sb.AppendLine("[API Dry-Run]");
            sb.AppendLine(dry.Body);

            TxtExplainOut.Text = sb.ToString();
            AddFeed("EXPLAIN", host, dnsProbe.Verdict, $"MITM HTTP {proxyProbe.HttpStatus}", dnsProbe.LatencyMs);
        }
        catch (Exception ex)
        {
            TxtExplainOut.Text = $"שגיאה בניתוח: {ex.Message}";
        }
    }

    // ── Tab 4: Benchmarks ──

    private async void BtnRunBench_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var iters = (sender is Button b && b.Tag is string s && int.TryParse(s, out var n)) ? n : 5;
            ShowBanner($"מריץ בדיקת מהירות מבוקרת ({iters} איטרציות)...", false);
            var rows = await _engine.RunSpeedBenchmarksAsync(iters);
            GridBenchmarks.ItemsSource = rows;
            ShowBanner($"בדיקת המהירות ({iters} איטרציות) הושלמה בהצלחה.", false);
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בבדיקת מהירות: {ex.Message}", true);
        }
    }

    // ── Tab 5: Network & Rescue Controls ──

    private async void BtnApplyProxyAll_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var count = AdminQaEngine.EnableProxyAllUsers();
            ShowBanner($"✅ פרוקסי 127.0.0.1:8080 הוחל על {count} כוורות משתמש.", false);
            await PollLiveTelemetryAsync();
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בהחלת פרוקסי: {ex.Message}", true);
        }
    }

    private async void BtnRescueDisableProxy_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var count = AdminQaEngine.DisableProxyAllUsers();
            ShowBanner($"🛟 מצב חילוץ: פרוקסי המערכת בוטל (ProxyEnable=0) ב-{count} כוורות משתמש.", false);
            await PollLiveTelemetryAsync();
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בביטול פרוקסי: {ex.Message}", true);
        }
    }

    private async void BtnFlushDns_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var msg = await AdminQaEngine.FlushDnsCacheAsync();
            ShowBanner(msg, false);
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בניקוי DNS: {ex.Message}", true);
        }
    }

    private void BtnClearVerdictCache_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var msg = AdminQaEngine.ClearVerdictCacheDir();
            ShowBanner(msg, false);
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בניקוי מטמון: {ex.Message}", true);
        }
    }

    private async void BtnSwitchMode_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (sender is not Button b || b.Tag is not string mode) return;
            if (AdminQaEngine.SetInterceptionModeOnDisk(mode))
            {
                ShowBanner($"Interception.Mode עודכן ל-{mode}. הפעל מחדש את השירותים להחלה.", false);
                await PollLiveTelemetryAsync();
            }
            else
            {
                ShowBanner("לא נמצא C:\\Program Files\\Magen\\appsettings.json.", true);
            }
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בהחלפת מצב יירוט: {ex.Message}", true);
        }
    }

    // ── Tab 6: Live Logs & 793K Search + Export ──

    private async void BtnRefreshLogsNow_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var logs = await _engine.CollectLiveLogsAsync(TxtLogFilter.Text, _deepMode);
            GridLiveLogs.ItemsSource = logs;
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בריענון לוגים: {ex.Message}", true);
        }
    }

    private async void BtnSearch793k_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var q = TxtDns793kQuery.Text.Trim();
            var rows = await _engine.SearchDns793kAsync(q, 150);
            GridDns793k.ItemsSource = rows;
            ShowBanner($"חיפוש ב-793K DNS עבור '{q}': נמצאו {rows.Count} תוצאות.", false);
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בחיפוש 793K: {ex.Message}", true);
        }
    }

    private async void BtnExportReport_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var dlg = new SaveFileDialog
            {
                Title = "שמור דוח QA מלא",
                FileName = $"magen-qa-report-{DateTime.Now:yyyyMMdd-HHmmss}.json",
                Filter = "JSON Report|*.json"
            };
            if (dlg.ShowDialog() != true) return;
            var report = new
            {
                exportedAtUtc = DateTimeOffset.UtcNow,
                machineName = Environment.MachineName,
                services = new
                {
                    magenCore = AdminQaEngine.GetServiceStatus("MagenCore"),
                    magenWatchdog = AdminQaEngine.GetServiceStatus("MagenWatchdog")
                },
                interceptionMode = AdminQaEngine.GetInterceptionModeFromDisk(),
                rootCaInstalled = AdminQaEngine.IsRootCaInstalled(),
                userProxies = AdminQaEngine.ReadAllUserProxies(),
                ports = AdminQaEngine.ReadMagenPorts(),
                processes = AdminQaEngine.ReadMagenProcesses(),
                suiteChecks = await _engine.Run12CheckSuiteAsync(),
                experiments = _feed.ToArray()
            };
            File.WriteAllText(dlg.FileName, JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true }), Encoding.UTF8);
            ShowBanner($"✅ דוח QA מלא נשמר ל-{dlg.FileName}", false);
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בייצוא דוח: {ex.Message}", true);
        }
    }

    private void AddFeed(string type, string target, string verdict, string detail, double ms)
    {
        _feed.Insert(0, new ExperimentFeedRow(DateTime.Now.ToString("HH:mm:ss"), type, target, verdict, detail, ms));
        while (_feed.Count > 120) _feed.RemoveAt(_feed.Count - 1);
    }

    private static string[] ParseLines(string text)
        => text.Split(new[] { '\r', '\n', ',', ';' }, StringSplitOptions.RemoveEmptyEntries)
               .Select(s => s.Trim().ToLowerInvariant())
               .Where(s => s.Length > 0)
               .Distinct(StringComparer.OrdinalIgnoreCase)
               .ToArray();

    private void ShowBanner(string message, bool isError)
    {
        BannerTxt.Text = message;
        Banner.Background = isError
            ? new SolidColorBrush(Color.FromRgb(127, 29, 29))
            : new SolidColorBrush(Color.FromRgb(20, 83, 45));
        Banner.BorderBrush = isError
            ? new SolidColorBrush(Color.FromRgb(239, 68, 68))
            : new SolidColorBrush(Color.FromRgb(34, 197, 94));
        Banner.Visibility = Visibility.Visible;
    }
}
