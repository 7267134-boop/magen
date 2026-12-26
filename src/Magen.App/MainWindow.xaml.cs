namespace Magen.App;

using System.Globalization;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;

public partial class MainWindow : Window
{
    private static readonly int PollIntervalSeconds = 3;
    private static readonly int MinPasswordLength = 8;

    private static readonly SolidColorBrush BannerErrorBg = CreateFrozenBrush(127, 29, 29);
    private static readonly SolidColorBrush BannerOkBg = CreateFrozenBrush(20, 83, 45);
    private static readonly SolidColorBrush BannerErrorBorder = CreateFrozenBrush(239, 68, 68);
    private static readonly SolidColorBrush BannerOkBorder = CreateFrozenBrush(34, 197, 94);
    // What/How/Why (SCR-20261226-23, INFO-15): Reuse frozen brushes instead of allocating on every timer tick.
    private static readonly SolidColorBrush ApiConnectedBrush = CreateFrozenBrush(22, 101, 52);
    private static readonly SolidColorBrush ApiDisconnectedBrush = CreateFrozenBrush(127, 29, 29);

    private readonly MagenApiClient _api = new();
    private readonly CancellationTokenSource _windowCts = new();
    private readonly DispatcherTimer _pollTimer;
    private DashboardConfigDto? _loadedConfig;
    private bool _suppressSliderEvents;
    private bool _isRefreshing;
    private bool _refreshPending;

    private static SolidColorBrush CreateFrozenBrush(byte r, byte g, byte b)
    {
        var br = new SolidColorBrush(Color.FromRgb(r, g, b));
        br.Freeze();
        return br;
    }

    public MainWindow()
    {
        InitializeComponent();
        _pollTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromSeconds(PollIntervalSeconds)
        };
        // SCR-20261222-09 (HIGH-85): Guard async void timer tick so transient faults never terminate WPF Dispatcher.
        _pollTimer.Tick += async (_, _) =>
        {
            try
            {
                await RefreshLiveStatusAsync();
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"[Magen.App] PollTimer fault: {ex.Message}");
            }
        };

        Loaded += MainWindow_Loaded;
        Closed += MainWindow_Closed;
    }

    private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        try
        {
            // Refresh WinINet in the user's interactive session so browsers immediately respect Magen's proxy.
            var (proxyOn, proxyServer) = MagenApiClient.ReadCurrentUserProxy();
            if (proxyOn && proxyServer.Contains("127.0.0.1:8080", StringComparison.OrdinalIgnoreCase))
            {
                MagenApiClient.NotifyCurrentSessionWinInet();
            }

            await RefreshAllAsync();
            _pollTimer.Start();
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בטעינה ראשונית: {ex.Message}", isError: true);
        }
    }

    private void MainWindow_Closed(object? sender, EventArgs e)
    {
        _pollTimer.Stop();
        // What/How/Why (SCR-20261226-19, MED-104): Cancel in-flight window operations before disposing HttpClient.
        _windowCts.Cancel();
        _api.Dispose();
        _windowCts.Dispose();
    }

    private async Task RefreshAllAsync()
    {
        // What/How/Why (SCR-20261226-23, LOW-53): Load details exactly once on startup/explicit refresh (no duplicate call).
        await RefreshLiveStatusAsync(loadInitialDetails: false, queueIfBusy: true);
        await LoadConfigIntoUiAsync();
        await RefreshLogsAndAuditAsync();
        await RefreshAuthSummaryAsync();
    }

    private async Task RefreshLiveStatusAsync(bool loadInitialDetails = true, bool queueIfBusy = false)
    {
        if (_isRefreshing)
        {
            if (queueIfBusy) _refreshPending = true;
            return;
        }
        _isRefreshing = true;
        try
        {
            // What/How/Why (SCR-20261226-19, MED-105): Offload synchronous SCM/Registry RPCs from the UI thread.
            var (coreSvc, watchdogSvc, proxyOn, proxySrv) = await Task.Run(() =>
            {
                var c = MagenApiClient.QueryServiceState("MagenCore");
                var w = MagenApiClient.QueryServiceState("MagenWatchdog");
                var (pOn, pSrv) = MagenApiClient.ReadCurrentUserProxy();
                return (c, w, pOn, pSrv);
            }, _windowCts.Token);

            TxtCoreSvc.Text = $"שירות ליבה: {coreSvc}";
            TxtCoreSvc.Foreground = coreSvc == "פעיל" ? Brushes.LightGreen : Brushes.Salmon;

            TxtWatchdogSvc.Text = $"שירות השגחה: {watchdogSvc}";
            TxtWatchdogSvc.Foreground = watchdogSvc == "פעיל" ? Brushes.LightGreen : Brushes.Gold;

            if (proxyOn && proxySrv.Contains("127.0.0.1:8080", StringComparison.OrdinalIgnoreCase))
            {
                TxtProxyState.Text = $"פרוקסי מערכת: פעיל ({proxySrv})";
                TxtProxyState.Foreground = Brushes.LightGreen;
            }
            else if (proxyOn)
            {
                TxtProxyState.Text = $"פרוקסי מערכת: אחר ({proxySrv})";
                TxtProxyState.Foreground = Brushes.Gold;
            }
            else
            {
                TxtProxyState.Text = "פרוקסי מערכת: כבוי";
                TxtProxyState.Foreground = Brushes.Salmon;
            }

            if (_api.IsUnlocked)
            {
                TxtUnlockState.Text = $"מצב הגדרות: פתוח ({_api.UnlockRemainingSeconds} שנ׳)";
                TxtUnlockState.Foreground = Brushes.LightGreen;
                BtnUnlock.Content = "🔒 נעל כעת";
            }
            else
            {
                TxtUnlockState.Text = "מצב הגדרות: נעול בסיסמה";
                TxtUnlockState.Foreground = Brushes.Gold;
                BtnUnlock.Content = "🔓 פתיחת נעילה";
            }

            var status = await _api.GetStatusAsync();
            if (status is not null)
            {
                TxtApiState.Text = $"מחובר — מגן {status.Version} ({status.Status})";
                BadgeApi.Background = ApiConnectedBrush;
                if (loadInitialDetails && _loadedConfig is null)
                {
                    await LoadConfigIntoUiAsync();
                    await RefreshLogsAndAuditAsync();
                    await RefreshAuthSummaryAsync();
                }
            }
            else
            {
                TxtApiState.Text = "לא מחובר ל-127.0.0.1:8099";
                BadgeApi.Background = ApiDisconnectedBrush;
            }

            TxtFooterTime.Text = $"עודכן: {DateTime.Now:HH:mm:ss}";
        }
        catch
        {
            // Keep UI responsive on transient polling failures.
        }
        finally
        {
            _isRefreshing = false;
            if (_refreshPending)
            {
                _refreshPending = false;
                _ = RefreshLiveStatusAsync(loadInitialDetails: true, queueIfBusy: false);
            }
        }
    }

    private async Task LoadConfigIntoUiAsync()
    {
        var cfg = await _api.GetConfigAsync();
        if (cfg is null)
            return;

        _loadedConfig = cfg;
        BtnSaveConfig.IsEnabled = true;
        _suppressSliderEvents = true;
        try
        {
            SliderIntensity.Value = Math.Clamp(cfg.Intensity, 0, 100);
            UpdateIntensityLabels(cfg.Intensity);

            var diskMb = cfg.Resources?.DiskCacheMb ?? 1024;
            SliderDiskCache.Value = Math.Clamp(diskMb, 0, 4096);
            TxtDiskCacheMb.Text = $"{diskMb} MB";

            TxtWhitelist.Text = string.Join(Environment.NewLine, cfg.Whitelist ?? Array.Empty<string>());
            TxtBlacklist.Text = string.Join(Environment.NewLine, cfg.Blacklist ?? Array.Empty<string>());
        }
        finally
        {
            _suppressSliderEvents = false;
        }
    }

    private async Task RefreshLogsAndAuditAsync()
    {
        var blocks = await _api.GetRecentBlocksAsync(100);
        GridRecentBlocks.ItemsSource = blocks;

        var (valid, total, chainRows) = await _api.GetAuditChainAsync(100);
        GridAuditChain.ItemsSource = chainRows;
        TxtAuditChainStatus.Text = valid
            ? $"✅ שרשרת ביקורת HMAC-SHA256 תקינה ומאומתת ({total} רשומות)"
            : $"⚠️ לא ניתן לאמת שרשרת ביקורת ({total} רשומות)";
        TxtAuditChainStatus.Foreground = valid ? Brushes.LightGreen : Brushes.Gold;

        TxtCoreLogTail.Text = await Task.Run(() => MagenApiClient.ReadCoreLogTail(80));
        TxtCoreLogTail.ScrollToEnd();
    }

    private async Task RefreshAuthSummaryAsync()
    {
        var auth = await _api.GetAuthStatusAsync();
        if (auth is null)
        {
            TxtAuthSummary.Text = "לא ניתן לקרוא את מצב האימות (וודא ששירות MagenCore פעיל).";
            return;
        }

        var email = string.IsNullOrWhiteSpace(auth.MaskedRecoveryEmail) ? "לא הוגדר" : auth.MaskedRecoveryEmail;
        var lockText = auth.IsLockedOut ? $"נעול זמנית ({auth.LockoutRemainingSeconds} שנ׳)" : "פעיל (ללא נעילה)";
        var hasPwd = auth.HasPassword;
        if (SetupPasswordCard is not null)
            SetupPasswordCard.Visibility = hasPwd ? Visibility.Collapsed : Visibility.Visible;
        TxtAuthSummary.Text =
            $"סיסמה מוגדרת: {(hasPwd ? "כן ✅" : "לא")}  |  " +
            $"הצפנת הגדרות MGC2: {(auth.ConfigEncrypted ? "פעילה ✅" : "לא")}  |  " +
            $"אימייל נאמן: {email}  |  " +
            $"סטטוס נעילה: {lockText}";
    }

    private void SliderIntensity_ValueChanged(object sender, RoutedPropertyChangedEventArgs<double> e)
    {
        if (_suppressSliderEvents || TxtIntensityBig is null) return;
        UpdateIntensityLabels((int)Math.Round(e.NewValue));
    }

    private void SliderDiskCache_ValueChanged(object sender, RoutedPropertyChangedEventArgs<double> e)
    {
        if (_suppressSliderEvents || TxtDiskCacheMb is null) return;
        TxtDiskCacheMb.Text = $"{(int)Math.Round(e.NewValue)} MB";
    }

    private void TierQuick_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is string tag && int.TryParse(tag, NumberStyles.Integer, CultureInfo.InvariantCulture, out var val))
        {
            SliderIntensity.Value = val;
            UpdateIntensityLabels(val);
        }
    }

    private void UpdateIntensityLabels(int value)
    {
        TxtIntensityBig.Text = $"{value} / 100";
        TxtTierName.Text = value switch
        {
            <= 14 => "דרגה 1 (0–14): בסיסי / נקי — חסימת תכנים קשים והימורים",
            <= 29 => "דרגה 2 (15–29): מוגן משפחתי — הגנה למשפחה וילדים",
            <= 44 => "דרגה 3 (30–44): מתקדם מסורתי — סינון טקסט ותמונות מתקדם",
            <= 59 => "דרגה 4 (45–59): דתי-לאומי מאוזן — הגנה מאוזנת לכלל האתרים",
            <= 74 => "דרגה 5 (60–74): תורני מוקפד — סינון צניעות מחמיר",
            <= 89 => "דרגה 6 (75–89): חרדי (אתרוג) — חסימה הרמטית לתמונות ורשתות",
            _ => "דרגה 7 (90–100): מהדרין מוחלט (נטפרי) — סינון מרבי ומוחלט"
        };
    }

    private async void BtnRefresh_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            await RefreshAllAsync();
            ShowBanner("הנתונים רועננו בהצלחה מהשירות המקומי.", isError: false);
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה ברענון: {ex.Message}", isError: true);
        }
    }

    private async void BtnUnlock_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (_api.IsUnlocked)
            {
                _api.LockSession();
                await RefreshLiveStatusAsync();
                ShowBanner("הגדרות מגן ננעלו מחדש.", isError: false);
                return;
            }

            if (await PromptAndUnlockAsync("הזן את סיסמת מגן לפתיחת נעילת שינויים ל-5 דקות:"))
            {
                await RefreshLiveStatusAsync();
                ShowBanner("נעילת הניהול נפתחה בהצלחה ל-5 דקות.", isError: false);
            }
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בפתיחת נעילה: {ex.Message}", isError: true);
        }
    }

    private async Task<bool> PromptAndUnlockAsync(string prompt)
    {
        var dlg = new UnlockDialog(prompt) { Owner = this };
        if (dlg.ShowDialog() != true || string.IsNullOrEmpty(dlg.Password))
            return false;

        var res = await _api.UnlockAsync(dlg.Password);
        if (!res.Ok)
        {
            ShowBanner($"פתיחת הנעילה נדחתה: {res.Error}", isError: true);
            return false;
        }
        return true;
    }

    // SCR-20261222-09 (HIGH-84): Pure config payload builder that preserves existing Updates & Failsafe preferences.
    internal static DashboardConfigDto BuildConfigSavePayload(
        DashboardConfigDto loadedConfig,
        int intensity,
        int diskCacheMb,
        string[] whitelist,
        string[] blacklist)
    {
        ArgumentNullException.ThrowIfNull(loadedConfig);
        var baseResources = loadedConfig.Resources ?? new ResourceLimitsDto(32, 64, 256, 1024, 1024);
        return new DashboardConfigDto(
            Intensity: Math.Clamp(intensity, 0, 100),
            Resources: baseResources with { DiskCacheMb = Math.Clamp(diskCacheMb, 0, 4096) },
            Failsafe: string.IsNullOrWhiteSpace(loadedConfig.Failsafe) ? "closed" : loadedConfig.Failsafe,
            Whitelist: whitelist ?? Array.Empty<string>(),
            Blacklist: blacklist ?? Array.Empty<string>(),
            Updates: loadedConfig.Updates);
    }

    private async void BtnSaveConfig_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            // SCR-20261222-09 (HIGH-84): Refuse to save before initial GET /api/config completes to prevent wiping Updates/preferences.
            if (_loadedConfig is null)
            {
                ShowBanner("יש להמתין לטעינת ההגדרות מהשירות לפני שמירה.", isError: true);
                return;
            }

            BtnSaveConfig.IsEnabled = false;
            var payload = BuildConfigSavePayload(
                _loadedConfig,
                (int)Math.Round(SliderIntensity.Value),
                (int)Math.Round(SliderDiskCache.Value),
                ParseDomainLines(TxtWhitelist.Text),
                ParseDomainLines(TxtBlacklist.Text));

            var res = await _api.SaveConfigAsync(payload);
            if (!res.Ok && res.RequiresUnlock)
            {
                if (await PromptAndUnlockAsync("השינוי המבוקש מקל על מדיניות הסינון. הזן סיסמת ניהול לאישור:"))
                {
                    res = await _api.SaveConfigAsync(payload);
                }
                else
                {
                    ShowBanner("השמירה בוטלה — נדרש אימות סיסמה להקלת מדיניות.", isError: true);
                    return;
                }
            }

            if (res.Ok)
            {
                _loadedConfig = payload;
                ShowBanner($"✅ ההגדרות נשמרו בהצלחה והוצפנו (MGC2) — עוצמה נוכחית: {payload.Intensity}/100.", isError: false);
                await RefreshLogsAndAuditAsync();
                await RefreshLiveStatusAsync();
            }
            else
            {
                ShowBanner($"שמירת ההגדרות נכשלה: {res.Error}", isError: true);
            }
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בשמירה: {ex.Message}", isError: true);
        }
        finally
        {
            BtnSaveConfig.IsEnabled = _loadedConfig is not null;
        }
    }

    private async void BtnRefreshLogs_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            await RefreshLogsAndAuditAsync();
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה ברענון יומנים: {ex.Message}", isError: true);
        }
    }

    private async void BtnRunDryRun_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var res = await _api.DryRunAsync(TxtDryRunUrl.Text.Trim(), TxtDryRunSample.Text);
            if (res.Ok)
            {
                try
                {
                    using var doc = JsonDocument.Parse(res.Body);
                    TxtDryRunResult.Text = JsonSerializer.Serialize(doc.RootElement, new JsonSerializerOptions { WriteIndented = true });
                }
                catch
                {
                    TxtDryRunResult.Text = res.Body;
                }
            }
            else
            {
                TxtDryRunResult.Text = $"שגיאה ({res.StatusCode}): {res.Error}";
            }
        }
        catch (Exception ex)
        {
            TxtDryRunResult.Text = $"שגיאה: {ex.Message}";
        }
    }

    private async void BtnChangePassword_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            // What/How/Why (SCR-20261226-23, LOW-55): Reject whitespace-only passwords in change flow.
            if (string.IsNullOrWhiteSpace(PwdNew.Password) || PwdNew.Password.Length < MinPasswordLength)
            {
                ShowBanner("הסיסמה החדשה חייבת להכיל לפחות 8 תווים.", isError: true);
                return;
            }
            if (PwdNew.Password != PwdNewConfirm.Password)
            {
                ShowBanner("הסיסמה החדשה ואימות הסיסמה אינם תואמים.", isError: true);
                return;
            }

            var email = string.IsNullOrWhiteSpace(TxtNewTrusteeEmail.Text) ? null : TxtNewTrusteeEmail.Text.Trim();
            var res = await _api.ChangePasswordAsync(PwdCurrent.Password, PwdNew.Password, email);
            if (res.Ok)
            {
                PwdCurrent.Clear();
                PwdNew.Clear();
                PwdNewConfirm.Clear();
                _api.LockSession();
                await RefreshAuthSummaryAsync();
                await RefreshLiveStatusAsync();
                ShowBanner("✅ סיסמת מגן עודכנה בהצלחה.", isError: false);
            }
            else
            {
                ShowBanner($"עדכון הסיסמה נכשל: {res.Error}", isError: true);
            }
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בעדכון סיסמה: {ex.Message}", isError: true);
        }
    }

    private async void BtnIssueChallenge_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var res = await _api.IssueRecoveryChallengeAsync();
            if (!res.Ok)
            {
                ShowBanner($"הפקת אתגר שחזור נכשלה: {res.Error}", isError: true);
                return;
            }

            using var doc = JsonDocument.Parse(res.Body);
            var code = doc.RootElement.TryGetProperty("challengeCode", out var c) ? c.GetString() ?? "" : res.Body;
            TxtChallengeOut.Text = code;
            ShowBanner("אתגר MAGEN-R2 הופק — שלח אותו לנאמן לקבלת טוקן איפוס חתום.", isError: false);
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בהפקת אתגר: {ex.Message}", isError: true);
        }
    }

    private void BtnCopyChallenge_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(TxtChallengeOut.Text))
        {
            try
            {
                // SCR-20261222-09 (HIGH-85): Guard Clipboard.SetText against COMException (CLIPBRD_E_CANT_OPEN).
                Clipboard.SetText(TxtChallengeOut.Text);
                ShowBanner("קוד האתגר הועתק ללוח.", isError: false);
            }
            catch (Exception ex)
            {
                ShowBanner($"לא ניתן להעתיק ללוח כרגע ({ex.Message}) — העתק ידנית מהתיבה.", isError: true);
            }
        }
    }

    private async void BtnSetupPassword_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            // What/How/Why (SCR-20261226-23, LOW-55): Reject whitespace-only passwords in initial setup flow.
            if (string.IsNullOrWhiteSpace(PwdSetupNew.Password) || PwdSetupNew.Password.Length < MinPasswordLength)
            {
                ShowBanner("יש להזין סיסמה חדשה באורך 8 תווים לפחות.", isError: true);
                return;
            }
            if (PwdSetupNew.Password != PwdSetupConfirm.Password)
            {
                ShowBanner("אימות הסיסמה אינו תואם.", isError: true);
                return;
            }
            var res = await _api.SetupPasswordAsync(PwdSetupNew.Password, TxtSetupTrusteeEmail.Text.Trim(), _windowCts.Token);
            if (res.Ok)
            {
                PwdSetupNew.Clear();
                PwdSetupConfirm.Clear();
                SetupPasswordCard.Visibility = Visibility.Collapsed;
                await RefreshAuthSummaryAsync();
                ShowBanner("✅ סיסמת הניהול הראשונית הוגדרה בהצלחה.", isError: false);
            }
            else
            {
                ShowBanner($"הגדרת הסיסמה הראשונית נכשלה: {res.Error}", isError: true);
            }
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה בהגדרת סיסמה ראשונית: {ex.Message}", isError: true);
        }
    }

    private async void BtnVerifyToken_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(TxtChallengeOut.Text) || string.IsNullOrWhiteSpace(TxtRecoveryToken.Text))
            {
                ShowBanner("יש למלא את קוד האתגר MAGEN-R2 ואת טוקן האיפוס.", isError: true);
                return;
            }
            // What/How/Why (SCR-20261226-23, LOW-55): Reject whitespace-only passwords in recovery flows.
            if (string.IsNullOrWhiteSpace(PwdRecoveryNew.Password) || PwdRecoveryNew.Password.Length < MinPasswordLength)
            {
                ShowBanner("יש להזין סיסמה חדשה באורך 8 תווים לפחות.", isError: true);
                return;
            }
            if (PwdRecoveryNew.Password != PwdRecoveryNewConfirm.Password)
            {
                ShowBanner("הסיסמה החדשה ואימות הסיסמה אינם תואמים.", isError: true);
                return;
            }
            var res = await _api.VerifyRecoveryTokenAsync(TxtChallengeOut.Text.Trim(), TxtRecoveryToken.Text.Trim(), PwdRecoveryNew.Password, _windowCts.Token);
            if (res.Ok)
            {
                PwdRecoveryNew.Clear();
                PwdRecoveryNewConfirm.Clear();
                TxtRecoveryToken.Clear();
                _api.LockSession();
                await RefreshAuthSummaryAsync();
                await RefreshLiveStatusAsync();
                ShowBanner("✅ הסיסמה אופסה בהצלחה באמצעות טוקן הנאמן.", isError: false);
            }
            else
            {
                ShowBanner($"אימות טוקן השחזור נכשל: {res.Error}", isError: true);
            }
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה באיפוס סיסמה: {ex.Message}", isError: true);
        }
    }

    private async void BtnOfflineKeyReset_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(TxtRecoveryToken.Text))
            {
                ShowBanner("יש להזין את מפתח השחזור הלא-מקוון.", isError: true);
                return;
            }
            // What/How/Why (SCR-20261226-23, LOW-55): Reject whitespace-only passwords in recovery flows.
            if (string.IsNullOrWhiteSpace(PwdRecoveryNew.Password) || PwdRecoveryNew.Password.Length < MinPasswordLength)
            {
                ShowBanner("יש להזין סיסמה חדשה באורך 8 תווים לפחות.", isError: true);
                return;
            }
            if (PwdRecoveryNew.Password != PwdRecoveryNewConfirm.Password)
            {
                ShowBanner("הסיסמה החדשה ואימות הסיסמה אינם תואמים.", isError: true);
                return;
            }
            var res = await _api.ResetWithOfflineKeyAsync(TxtRecoveryToken.Text.Trim(), PwdRecoveryNew.Password, _windowCts.Token);
            if (res.Ok)
            {
                PwdRecoveryNew.Clear();
                PwdRecoveryNewConfirm.Clear();
                TxtRecoveryToken.Clear();
                _api.LockSession();
                await RefreshAuthSummaryAsync();
                await RefreshLiveStatusAsync();
                ShowBanner("✅ הסיסמה אופסה בהצלחה באמצעות מפתח השחזור הלא-מקוון.", isError: false);
            }
            else
            {
                ShowBanner($"איפוס באמצעות מפתח אופליין נכשל: {res.Error}", isError: true);
            }
        }
        catch (Exception ex)
        {
            ShowBanner($"שגיאה באיפוס אופליין: {ex.Message}", isError: true);
        }
    }

    private static string[] ParseDomainLines(string text)
        => text.Split(new[] { '\r', '\n', ',', ';' }, StringSplitOptions.RemoveEmptyEntries)
               .Select(s => s.Trim().ToLowerInvariant())
               .Where(s => s.Length > 0)
               .Distinct(StringComparer.OrdinalIgnoreCase)
               .ToArray();

    private void ShowBanner(string message, bool isError)
    {
        BannerText.Text = message;
        BannerBox.Background = isError ? BannerErrorBg : BannerOkBg;
        BannerBox.BorderBrush = isError ? BannerErrorBorder : BannerOkBorder;
        BannerBox.Visibility = Visibility.Visible;
    }
}
