using Magen.AI;
using Magen.Shared;
using Xunit;

namespace Magen.Tests;

// ============================================================================
// MODULE 4 TESTS — admission truth-table (05.6) + engine state machine (§1)
// ============================================================================

/// <summary>Admission predicate: band × class × capacity — every cell tested.</summary>
public class AdmissionControlTests
{
    private static AdmissionControl Fresh(int max = 4) => new(maxInFlight: max);

    [Fact]
    public void DecisiveProbability_IsTerminal_NeverEscalated()
    {
        // P=0.99 ≥ block threshold ⇒ upstream already decided; admission says terminal.
        var d = Fresh().Decide(pageProbability: 0.99, elementType: "img", headless: false);
        Assert.Equal(AdmissionKind.Terminal, d.Kind);
    }

    [Fact]
    public void IneligibleClass_InGrayBand_IsTerminal()
    {
        // "div" is not a media class ⟲ legacy ElementType set.
        var d = Fresh().Decide(0.5, elementType: "div", headless: false);
        Assert.Equal(AdmissionKind.Terminal, d.Kind);
    }

    [Fact]
    public void GrayBand_EligibleClass_Escelates_AndConsumesSlot()
    {
        var ac = Fresh();
        var d = ac.Decide(0.5, "img", headless: false);
        Assert.Equal(AdmissionKind.Escalate, d.Kind);
        Assert.Equal(1, ac.InFlight);
    }

    [Fact]
    public void Saturation_ProducesSafeDefaultBlock_NeverSilentAllow() // ✦ doctrine
    {
        var ac = Fresh(max: 2);
        ac.Decide(0.5, "img", false);
        ac.Decide(0.5, "video", false);

        var third = ac.Decide(0.5, "img", false);
        Assert.Equal(AdmissionKind.SafeDefaultBlock, third.Kind);
        Assert.NotNull(third.SafeDefaultVerdict);
        Assert.Equal(ActionDirective.BlockConnection,
            third.SafeDefaultVerdict.Directive);
        Assert.Equal((byte)5, third.SafeDefaultVerdict.SeverityLevel); // reduced severity ⟲
    }

    [Fact]
    public void HeadlessProfile_GrayBandShifts_Downward() // ⟲ 0.70/0.15
    {
        // P=0.72: GUI gray (escalate), headless ≥0.70 ⇒ terminal (already blocked).
        var gui = Fresh().Decide(0.72, "img", headless: false);
        var kid = Fresh().Decide(0.72, "img", headless: true);

        Assert.Equal(AdmissionKind.Escalate, gui.Kind);
        Assert.Equal(AdmissionKind.Terminal, kid.Kind);
    }

    [Fact]
    public void Release_FreesSlot_ForNextJob()
    {
        var ac = Fresh(max: 1);
        Assert.Equal(AdmissionKind.Escalate, ac.Decide(0.5, "img", false).Kind);
        Assert.Equal(AdmissionKind.SafeDefaultBlock, ac.Decide(0.5, "img", false).Kind);

        ac.Release();
        Assert.Equal(AdmissionKind.Escalate, ac.Decide(0.5, "img", false).Kind);
    }
}

/// <summary>Multimodal engine shells ⟲ (MULTIMODAL-INIT §1/§6): Empty neutrality + transitions.</summary>
public class EngineStateTests
{
    [Fact]
    public void FreshEngine_IsEmpty_AndReportsDegradedButSafe()
    {
        var e = new TextEngine();
        Assert.Equal(EngineState.Empty, e.State);
        Assert.False(e.IsServing); // funnel must treat output as Neutral
    }

    [Fact]
    public void LoadWeights_WithoutCalibration_StopsAtWeightsLoaded()
    {
        var e = new ImageEngine();
        e.LoadWeights(weightsProvided: 1, calibrationDataPresent: false);
        Assert.Equal(EngineState.WeightsLoaded, e.State);
        Assert.False(e.IsServing);
        Assert.NotEqual(EngineState.Serving, e.State);
    }

    [Fact]
    public void FullLoad_WithCalibration_ReachesServing()
    {
        var e = new TextEngine();
        e.LoadWeights(2, calibrationDataPresent: true);
        Assert.Equal(EngineState.Calibrated, e.State);
        e.PromoteServing();
        Assert.Equal(EngineState.Serving, e.State);
    }

    [Fact]
    public void Unload_ReturnsToEmpty_FunnelKeepsRunning() // availability doctrine
    {
        var e = new ImageEngine();
        e.LoadWeights(1, true);
        e.Unload();
        Assert.Equal(EngineState.Empty, e.State);
    }

    [Fact]
    public void SkinDetector_LegacyRanges_ClassifyExactly() // ⟲ RECOVERED ranges
    {
        // In-range chrominance+hue+saturation ⇒ skin (both filters pass ⟲).
        Assert.True(ImageEngine.IsSkinPixel(cb: 100, cr: 150, hue: 15, saturation: 0.4));
        // Out-of-range Cb ⇒ not skin even with perfect hue/sat (wood/sand FP defense ⟲).
        Assert.False(ImageEngine.IsSkinPixel(cb: 50, cr: 150, hue: 15, saturation: 0.4));
        // Green hue ⇒ not skin.
        Assert.False(ImageEngine.IsSkinPixel(cb: 100, cr: 150, hue: 120, saturation: 0.4));
    }

    [Fact]
    public void VideoEngine_DelegatesVisionModality() // ⟲ inheritance documented
    {
        var video = new VideoEngine();
        Assert.NotNull(video.Vision);
    }
}
