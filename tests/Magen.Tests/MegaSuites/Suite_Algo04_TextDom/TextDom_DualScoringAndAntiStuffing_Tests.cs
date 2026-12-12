using System;
using System.Collections.Generic;
using Magen.Inspect;
using Xunit;

namespace Magen.Tests.MegaSuites.Suite_Algo04_TextDom;

public sealed class TextDom_DualScoringAndAntiStuffing_Tests
{
    [Fact]
    [Trait("TestId", "TXT-063")]
    public void TXT_063_DualScoring_HardExplicitVeto_BlocksWithoutKosherContext()
    {
        var sev = new Dictionary<string, int> { ["porn"] = 3 };
        var dual = new DualScoringEngine(new[] { "porn" }, sev);

        var res = dual.Scan("torah shabbat gemara mitzvah porn");
        Assert.Equal(DualScoringEngine.Verdict.Block, res.Verdict);
        Assert.True(res.HardExplicitVeto);
        Assert.Equal(0, res.Positive);
        Assert.Contains("VETO:SEV3", res.HandoffContext);
    }

    [Fact]
    [Trait("TestId", "TXT-064")]
    public void TXT_064_DualScoring_HtmlCommentKeywordStuffing_Stripped()
    {
        var dual = new DualScoringEngine(new[] { "badword" });
        var res = dual.Scan("<!-- תורה שבת גמרא הלכה משנה --> normal text");
        Assert.Equal(0, res.Positive);
    }

    [Fact]
    [Trait("TestId", "TXT-065")]
    public void TXT_065_DualScoring_AriaHiddenTrueBypass_Blocked()
    {
        var sev = new Dictionary<string, int> { ["porn"] = 3 };
        var dual = new DualScoringEngine(new[] { "porn" }, sev);

        string html = "<div aria-hidden=\"true\">מסכת נידה שולחן ערוך תורה שבת גמרא</div><p>free porn</p>";
        var res = dual.Scan(html);
        Assert.Equal(DualScoringEngine.Verdict.Block, res.Verdict);
        Assert.True(res.HardExplicitVeto);
        Assert.Equal(0, res.Positive);
    }

    [Fact]
    [Trait("TestId", "TXT-066")]
    public void TXT_066_DualScoring_OpacityZeroPointZeroBypass_Blocked()
    {
        var sev = new Dictionary<string, int> { ["porn"] = 3 };
        var dual = new DualScoringEngine(new[] { "porn" }, sev);

        string html = "<span style=\"opacity: 0.0\">מסכת נידה תורה שבת גמרא</span><p>porn</p>";
        var res = dual.Scan(html);
        Assert.Equal(DualScoringEngine.Verdict.Block, res.Verdict);
        Assert.True(res.HardExplicitVeto);
    }

    [Fact]
    [Trait("TestId", "TXT-067")]
    public void TXT_067_DualScoring_OpacityDotZeroAndDoubleZeroBypass_Blocked()
    {
        var dual = new DualScoringEngine(new[] { "badword" });
        string html = "<div style=\"opacity:0.00\">תורה שבת גמרא</div><div style=\"opacity:.0\">הלכה משנה</div>";
        var res = dual.Scan(html);
        Assert.Equal(0, res.Positive);
    }

    [Fact]
    [Trait("TestId", "TXT-068")]
    public void TXT_068_DualScoring_NonZeroOpacity_NotStripped()
    {
        var dual = new DualScoringEngine(new[] { "badword" });
        string html = "<div style=\"opacity:0.5\">תורה שבת גמרא</div>";
        var res = dual.Scan(html);
        Assert.Equal(DualScoringEngine.Verdict.Allow, res.Verdict);
        Assert.True(res.Positive >= 30);
    }

    [Fact]
    [Trait("TestId", "TXT-069")]
    public void TXT_069_DualScoring_SrOnlyClassBypass_Blocked()
    {
        var sev = new Dictionary<string, int> { ["porn"] = 3 };
        var dual = new DualScoringEngine(new[] { "porn" }, sev);

        string html = "<span class=\"btn sr-only\">סרטן השד מחלקה אונקולוגית תורה שבת</span><p>porn</p>";
        var res = dual.Scan(html);
        Assert.Equal(DualScoringEngine.Verdict.Block, res.Verdict);
        Assert.True(res.HardExplicitVeto);
    }

    [Fact]
    [Trait("TestId", "TXT-070")]
    public void TXT_070_DualScoring_VisuallyHiddenClassBypass_Blocked()
    {
        var dual = new DualScoringEngine(new[] { "badword" });
        string html = "<div class=\"visually-hidden\">תורה שבת גמרא הלכה</div><p>neutral</p>";
        var res = dual.Scan(html);
        Assert.Equal(0, res.Positive);
    }

    [Fact]
    [Trait("TestId", "TXT-071")]
    public void TXT_071_DualScoring_DisplayNoneAndVisibilityHiddenAndFontSizeZero_Blocked()
    {
        var dual = new DualScoringEngine(new[] { "badword" });
        string html =
            "<div style=\"display:none\">תורה</div>" +
            "<div style=\"visibility:hidden\">שבת</div>" +
            "<div style=\"font-size:0.0px\">גמרא</div>" +
            "<div hidden>הלכה</div>";
        var res = dual.Scan(html);
        Assert.Equal(0, res.Positive);
    }

    [Fact]
    [Trait("TestId", "TXT-072")]
    public void TXT_072_DualScoring_PositiveKeywordRepetitionStuffing_Deduplicated()
    {
        var dual = new DualScoringEngine(new[] { "badword" });
        string repeated = string.Join(" ", System.Linq.Enumerable.Repeat("תורה", 50));
        var res = dual.Scan(repeated);
        Assert.Equal(DualScoringEngine.PositiveStep, res.Positive);
        Assert.Equal(DualScoringEngine.Verdict.Gray, res.Verdict);
    }

    [Fact]
    [Trait("TestId", "TXT-073")]
    public void TXT_073_DualScoring_HiddenNegativeStillScannedAndBlocked()
    {
        var sev = new Dictionary<string, int> { ["porn"] = 3 };
        var dual = new DualScoringEngine(new[] { "porn" }, sev);

        // Explicit negative hidden inside HTML comment must STILL be detected!
        var res = dual.Scan("<p>hello world</p><!-- porn -->");
        Assert.Equal(DualScoringEngine.Verdict.Block, res.Verdict);
        Assert.True(res.HardExplicitVeto);
    }

    [Fact]
    [Trait("TestId", "TXT-074")]
    public void TXT_074_DualScoring_ModeArabicProclitics_Respected()
    {
        var sev = new Dictionary<string, int> { ["إباحية"] = 3 };
        var dual = new DualScoringEngine(new[] { "إباحية" }, sev);

        var res = dual.Scan("موقع والإباحية المجاني");
        Assert.Equal(DualScoringEngine.Verdict.Block, res.Verdict);
        Assert.True(res.HardExplicitVeto);
    }

    [Fact]
    [Trait("TestId", "TXT-075")]
    public void TXT_075_DualScoring_ModeUnspacedCjk_Respected()
    {
        var sev = new Dictionary<string, int> { ["色情"] = 3 };
        var dual = new DualScoringEngine(new[] { "色情" }, sev);

        var res = dual.Scan("免费色情视频网站");
        Assert.Equal(DualScoringEngine.Verdict.Block, res.Verdict);
        Assert.True(res.HardExplicitVeto);
    }

    [Fact]
    [Trait("TestId", "TXT-076")]
    public void TXT_076_DualScoring_CustomAllowlistTerms_AcceptedInConstructor()
    {
        var sev = new Dictionary<string, int> { ["sensitive"] = 3 };
        var dual = new DualScoringEngine(
            negativeTerms: new[] { "sensitive" },
            severityByTerm: sev,
            allowlistTerms: new[] { "academic research paper" });

        var res = dual.Scan("University lecture on academic research paper examining sensitive topics.");
        Assert.Equal(DualScoringEngine.Verdict.Allow, res.Verdict);
        Assert.False(res.HardExplicitVeto);
    }

    [Fact]
    [Trait("TestId", "TXT-077")]
    public void TXT_077_DualScoring_CleanTorahPage_AllowsEarly()
    {
        var dual = new DualScoringEngine(new[] { "porn" });
        var res = dual.Scan("שיעור תורה לשבת על פרשת השבוע בגמרא והלכה");
        Assert.Equal(DualScoringEngine.Verdict.Allow, res.Verdict);
        Assert.True(res.EarlyHalt);
        Assert.True(res.PositiveContextScore >= 0.5);
    }

    [Fact]
    [Trait("TestId", "TXT-078")]
    public void TXT_078_DualScoring_ThreeSeverity2Negatives_ReachBlockThreshold()
    {
        var dual = new DualScoringEngine(new[] { "badone", "badtwo", "badthree" });
        var res = dual.Scan("badone badtwo badthree");
        Assert.Equal(DualScoringEngine.Verdict.Block, res.Verdict);
        Assert.False(res.HardExplicitVeto);
        Assert.Equal(45, res.Negative);
    }

    [Fact]
    [Trait("TestId", "TXT-079")]
    public void TXT_079_DualScoring_EmptyOrWhitespace_ReturnsGray()
    {
        var dual = new DualScoringEngine(new[] { "porn" });
        var res = dual.Scan("   ");
        Assert.Equal(DualScoringEngine.Verdict.Gray, res.Verdict);
        Assert.Equal(0, res.Positive);
        Assert.Equal(0, res.Negative);
    }

    [Fact]
    [Trait("TestId", "TXT-080")]
    public void TXT_080_PayloadDeconstructor_ClassifiesMimeTypes()
    {
        Assert.Equal(PayloadDeconstructor.ElementKind.Text, PayloadDeconstructor.Classify("text/html; charset=utf-8"));
        Assert.Equal(PayloadDeconstructor.ElementKind.Text, PayloadDeconstructor.Classify("application/json"));
        Assert.Equal(PayloadDeconstructor.ElementKind.Image, PayloadDeconstructor.Classify("image/webp"));
        Assert.Equal(PayloadDeconstructor.ElementKind.Video, PayloadDeconstructor.Classify("video/mp4"));
        Assert.Equal(PayloadDeconstructor.ElementKind.Unknown, PayloadDeconstructor.Classify("application/octet-stream"));
    }
}
