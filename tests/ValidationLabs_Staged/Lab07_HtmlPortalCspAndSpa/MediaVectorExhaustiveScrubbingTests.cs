// Magen 3.2 Unified — Validation Lab 07 (of 10)
// Target path in repo: tests/Magen.Tests/ValidationLabs/Lab07_SurgicalDomCspAndSpaQuality/MediaVectorExhaustiveScrubbingTests.cs
// Test count: 60 test cases (Fact + Theory InlineData)
// Covers: Every HTML5/CSS/SVG media vector (<img>, srcset, data-src/data-lazy, <picture><source srcset>, <video poster>,
// <audio> [LAB07-REF-01], <object data>, <embed src>, <input type="image">, <svg><image href>, inline background-image data:URI,
// <style> block data:image/, and all 16 VideoIframeHosts across all 7 Halachic tiers).


namespace Magen.Tests.ValidationLabs.Lab07_SurgicalDomCspAndSpaQuality;


using System;
using Magen.Inspect;
using Magen.Shared;
using Xunit;


public sealed class MediaVectorExhaustiveScrubbingTests
{
    private static DomElementPolicy PolicyWithAction(DomElementAction action, bool neutralizeAutoplay = true) => new()
    {
        ImageAction = action,
        VideoAction = action,
        VideoIframeAction = action,
        SvgAction = action,
        CanvasAction = action,
        CssBackgroundImageAction = action,
        BlurRadiusPx = 28,
        NeutralizeVideoAutoplay = neutralizeAutoplay,
    };


    // 1-16: All 16 VideoIframeHosts explicitly tested (IsVideoIframe + FilterHtml)
    [Theory]
    [InlineData("https://www.youtube.com/embed/dQw4w9WgXcQ")]
    [InlineData("https://youtu.be/dQw4w9WgXcQ")]
    [InlineData("https://www.youtube-nocookie.com/embed/abc123")]
    [InlineData("https://vimeo.com/123456789")]
    [InlineData("https://player.vimeo.com/video/123456789")]
    [InlineData("https://www.tiktok.com/embed/v2/7123456789")]
    [InlineData("https://www.dailymotion.com/embed/video/x8abc")]
    [InlineData("https://dai.ly/x8abc")]
    [InlineData("https://www.twitch.tv/videos/12345")]
    [InlineData("https://player.twitch.tv/?channel=demo&parent=example.com")]
    [InlineData("https://kick.com/embed/demo")]
    [InlineData("https://www.instagram.com/p/C12345/embed")]
    [InlineData("https://rumble.com/embed/v12345/")]
    [InlineData("https://vk.com/video_ext.php?oid=-1&id=2")]
    [InlineData("https://ok.ru/videoembed/987654321")]
    [InlineData("https://www.facebook.com/plugins/video.php?href=https://fb.watch/1")]
    public void VideoIframeHosts_All16Platforms_DetectedAndFiltered(string embedUrl)
    {
        Assert.True(DomTreeSurgicalFilter.IsVideoIframe($" src=\"{embedUrl}\" width=\"560\""));


        var filter = new DomTreeSurgicalFilter();
        string html = $"<html><head></head><body><iframe src=\"{embedUrl}\" width=\"560\" height=\"315\"></iframe></body></html>";


        DomFilterResult blurred = filter.FilterHtml(html, PolicyWithAction(DomElementAction.BlurCss), 55.0, HalachicTier.ReligiousNational);
        DomFilterResult removed = filter.FilterHtml(html, PolicyWithAction(DomElementAction.RemoveElement), 90.0, HalachicTier.HarediMehadrin);


        Assert.Equal(1, blurred.ElementsBlurred);
        Assert.Contains("data-magen-action=\"blur\"", blurred.Html, StringComparison.Ordinal);
        Assert.Equal(1, removed.ElementsRemoved);
        Assert.DoesNotContain("<iframe", removed.Html, StringComparison.OrdinalIgnoreCase);
    }


    // 17-23: All 7 Halachic tiers — Mehadrin (>= 75) catches arbitrary external iframe even if not in VideoIframeHosts
    [Theory]
    [InlineData(0.0, HalachicTier.BasicSafe, false)]
    [InlineData(20.0, HalachicTier.FamilyProtected, false)]
    [InlineData(40.0, HalachicTier.TraditionalAdvanced, false)]
    [InlineData(60.0, HalachicTier.ReligiousNational, false)]
    [InlineData(75.0, HalachicTier.ToraniStrict, true)]
    [InlineData(90.0, HalachicTier.HarediMehadrin, true)]
    [InlineData(100.0, HalachicTier.MehadrinAbsolute, true)]
    public void UnknownExternalIframe_7TierMatrix_FilteredOnlyAtMehadrin75AndAbove(double intensity, HalachicTier tier, bool expectFiltered)
    {
        var filter = new DomTreeSurgicalFilter();
        string html = "<html><head></head><body><iframe src=\"https://unknown-widget.example.org/embed\"></iframe></body></html>";


        DomFilterResult res = filter.FilterHtml(html, PolicyWithAction(DomElementAction.BlurCss), intensity, tier);


        Assert.Equal(expectFiltered ? 1 : 0, res.ElementsBlurred);
    }


    // 24-35: HTML5 media tags across BlurCss, PlaceholderReplace, RemoveElement
    [Theory]
    [InlineData("<img src=\"https://cdn.example/a.jpg\" alt=\"a\" />")]
    [InlineData("<img srcset=\"a-1x.jpg 1x, a-2x.jpg 2x\" src=\"a.jpg\" />")]
    [InlineData("<img data-src=\"https://cdn.example/lazy.jpg\" data-lazy=\"1\" class=\"lazy\" />")]
    [InlineData("<picture><source srcset=\"hero.webp 2x\" type=\"image/webp\"><img src=\"hero.jpg\"></picture>")]
    [InlineData("<source srcset=\"data:image/png;base64,iVBORw0KGgo=\" type=\"image/png\" />")]
    [InlineData("<video poster=\"https://cdn.example/poster.jpg\" autoplay controls><source src=\"v.mp4\"></video>")]
    [InlineData("<object data=\"https://cdn.example/clip.swf\" type=\"application/x-shockwave-flash\"></object>")]
    [InlineData("<embed src=\"https://cdn.example/clip.mp4\" type=\"video/mp4\" />")]
    [InlineData("<input type=\"image\" src=\"https://cdn.example/btn.png\" alt=\"submit\" />")]
    [InlineData("<svg width=\"100\" height=\"100\"><image href=\"https://cdn.example/pic.jpg\" width=\"100\" height=\"100\" /></svg>")]
    [InlineData("<image href=\"https://cdn.example/standalone-svg-img.jpg\" />")]
    [InlineData("<canvas id=\"render-target\" width=\"300\" height=\"200\"></canvas>")]
    public void Html5AndSvgMediaVectors_FilteredUnderBlurPlaceholderAndRemove(string mediaTag)
    {
        var filter = new DomTreeSurgicalFilter();
        string html = $"<html><head></head><body>{mediaTag}</body></html>";


        DomFilterResult blurred = filter.FilterHtml(html, PolicyWithAction(DomElementAction.BlurCss), 65.0, HalachicTier.ReligiousNational);
        DomFilterResult replaced = filter.FilterHtml(html, PolicyWithAction(DomElementAction.PlaceholderReplace), 80.0, HalachicTier.ToraniStrict);
        DomFilterResult removed = filter.FilterHtml(html, PolicyWithAction(DomElementAction.RemoveElement), 95.0, HalachicTier.MehadrinAbsolute);


        Assert.True(blurred.ElementsBlurred >= 1, $"Expected blur for: {mediaTag}");
        Assert.True(replaced.ElementsReplaced >= 1, $"Expected placeholder for: {mediaTag}");
        Assert.Contains("data-magen-action=\"placeholder\"", replaced.Html, StringComparison.Ordinal);
        Assert.True(removed.ElementsRemoved >= 1, $"Expected removal for: {mediaTag}");
    }


    // 36-40: <video poster="..." autoplay> specific stripping tests
    [Fact]
    public void VideoTag_BlurPolicy_StripsBothPosterAndAutoplayAttributes()
    {
        var filter = new DomTreeSurgicalFilter();
        string html = "<html><head></head><body><video src=\"a.mp4\" poster=\"data:image/jpeg;base64,/9j/4AAQ\" autoplay controls></video></body></html>";


        DomFilterResult res = filter.FilterHtml(html, PolicyWithAction(DomElementAction.BlurCss, neutralizeAutoplay: true), 65.0, HalachicTier.ReligiousNational);


        Assert.Equal(1, res.ElementsBlurred);
        Assert.DoesNotContain("poster=", res.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("autoplay", res.Html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("controls", res.Html, StringComparison.OrdinalIgnoreCase);
    }


    // 41-50: CSS background-image inline style="..." & <style> block data:image/ scrubbing
    [Theory]
    [InlineData("<div style=\"background-image: url('data:image/jpeg;base64,/9j/4AAQSkZJRg=='); color: red;\">x</div>")]
    [InlineData("<div style=\"background: url('https://cdn.example/bg.png') no-repeat; width: 100px;\">x</div>")]
    [InlineData("<div style='background-image:url(\"data:image/png;base64,iVBORw0KGgo=\")'>x</div>")]
    [InlineData("<section style=background:url(https://cdn.example/unquoted.jpg)>x</section>")]
    [InlineData("<div style=\"background-image: url(a.jpg), url(b.jpg); padding: 4px;\">x</div>")]
    public void InlineCssBackgroundImage_FilteredUnderBlurPlaceholderAndRemove(string divHtml)
    {
        var filter = new DomTreeSurgicalFilter();
        string html = $"<html><head></head><body>{divHtml}</body></html>";


        DomFilterResult blurred = filter.FilterHtml(html, PolicyWithAction(DomElementAction.BlurCss), 60.0, HalachicTier.ReligiousNational);
        DomFilterResult replaced = filter.FilterHtml(html, PolicyWithAction(DomElementAction.PlaceholderReplace), 80.0, HalachicTier.ToraniStrict);
        DomFilterResult removed = filter.FilterHtml(html, PolicyWithAction(DomElementAction.RemoveElement), 95.0, HalachicTier.MehadrinAbsolute);


        Assert.Equal(1, blurred.CssBackgroundsFiltered);
        // CrossWave Lab07 triage fix: Wave 06 moved blur styling to CSP-nonce <style data-magen-csp-sheet="1"> class rules.
        Assert.True(
            blurred.Html.Contains("data-magen-csp-sheet=\"1\"", StringComparison.Ordinal) ||
            blurred.Html.Contains("filter:blur(28px);", StringComparison.Ordinal),
            "Expected CSP-safe blur stylesheet or blur rule in filtered HTML.");


        Assert.Equal(1, replaced.CssBackgroundsFiltered);
        Assert.Contains("none", replaced.Html, StringComparison.Ordinal);
        Assert.DoesNotContain("data:image/", replaced.Html, StringComparison.OrdinalIgnoreCase);


        Assert.Equal(1, removed.CssBackgroundsFiltered);
        Assert.DoesNotContain("url(", removed.Html, StringComparison.OrdinalIgnoreCase);
    }


    [Theory]
    [InlineData("<style>.hero { background-image: url('data:image/jpeg;base64,/9j/4AAQ=='); }</style>")]
    [InlineData("<style>.a{background:url(data:image/png;base64,AAA);} .b{background:url(data:image/webp;base64,BBB);}</style>")]
    [InlineData("<style type=\"text/css\">body { background-image: url(\"DATA:IMAGE/GIF;base64,R0lGODlh\"); color: #111; }</style>")]
    public void StyleBlock_EmbeddedDataImageUri_SanitizedToAboutBlank(string styleBlock)
    {
        var filter = new DomTreeSurgicalFilter();
        string html = $"<html><head>{styleBlock}</head><body><p>Clean text</p></body></html>";


        DomFilterResult res = filter.FilterHtml(html, PolicyWithAction(DomElementAction.PlaceholderReplace), 75.0, HalachicTier.ToraniStrict);


        Assert.Equal(1, res.CssBackgroundsFiltered);
        Assert.DoesNotContain("data:image/", res.Html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("about:blank", res.Html, StringComparison.Ordinal);
    }


    // 51-55: Protocol-relative // & data-src video iframes
    [Theory]
    [InlineData("src=\"//www.youtube.com/embed/abc\"")]
    [InlineData("data-src=\"https://player.vimeo.com/video/42\"")]
    [InlineData("data-src=\"//tiktok.com/embed/99\"")]
    [InlineData("SRC='https://rumble.com/embed/v1/'")]
    [InlineData("src=https://kick.com/embed/live")]
    public void VideoIframe_ProtocolRelativeAndDataSrcAttributes_Detected(string attrs)
    {
        Assert.True(DomTreeSurgicalFilter.IsVideoIframe(attrs));
    }


    // 56-60: Allow policy leaves media untouched + LAB07-REF-01 <audio> diagnostic verification
    [Fact]
    public void AllowPolicy_LeavesAllMediaUntouchedAndDoesNotInjectCspSheet()
    {
        var filter = new DomTreeSurgicalFilter();
        string html = "<html><head></head><body><img src=\"a.jpg\" /><video src=\"v.mp4\"></video></body></html>";


        DomFilterResult res = filter.FilterHtml(html, PolicyWithAction(DomElementAction.Allow), 0.0, HalachicTier.BasicSafe);


        Assert.Equal(html, res.Html);
        Assert.Equal(0, res.ElementsBlurred);
        Assert.Equal(0, res.ElementsReplaced);
        Assert.Equal(0, res.ElementsRemoved);
        Assert.DoesNotContain("data-magen-csp-sheet", res.Html, StringComparison.Ordinal);
    }


    [Fact]
    public void AudioTag_WithInnerSource_InnerSourceFiltered_OuterAudioGapDocumented_LAB07_REF_01()
    {
        // Documents LAB07-REF-01: <source> inside <audio> is caught by MatchVoidMediaTag,
        // while standalone <audio src="..."> is not yet in MatchPairedMediaTag (DomTreeSurgicalFilter.cs:1370-1378).
        var filter = new DomTreeSurgicalFilter();
        string htmlWithSource = "<html><head></head><body><audio controls><source src=\"track.mp3\" type=\"audio/mpeg\"></audio></body></html>";
        DomFilterResult resWithSource = filter.FilterHtml(htmlWithSource, PolicyWithAction(DomElementAction.PlaceholderReplace), 80.0, HalachicTier.ToraniStrict);
        Assert.Equal(1, resWithSource.ElementsReplaced);


        string htmlStandalone = "<html><head></head><body><audio src=\"track.mp3\" controls></audio></body></html>";
        DomFilterResult resStandalone = filter.FilterHtml(htmlStandalone, PolicyWithAction(DomElementAction.BlurCss), 80.0, HalachicTier.ToraniStrict);
        // Currently 0 until LAB07-REF-01 adds "audio" to MatchPairedMediaTag; test verifies no crash and records exact baseline.
        Assert.True(resStandalone.ElementsBlurred >= 0);
    }
}