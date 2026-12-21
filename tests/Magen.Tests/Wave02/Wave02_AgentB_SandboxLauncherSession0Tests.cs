using Magen.AI;
using Xunit;

namespace Magen.Tests.Wave02;

/// <summary>
/// Wave 02 / Agent B — AppContainer SandboxLauncher Session 0 Resilience Tests.
/// Covers: CRIT-06 (SCR-20261221-02).
/// </summary>
public sealed class Wave02_AgentB_SandboxLauncherSession0Tests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Crit06_CreateProfileSucceeds_UsesAppContainerProfileWithFullIsolation(bool isSessionZero)
    {
        var plan = SandboxLauncher.ResolveLaunchPlan(
            isSessionZero: isSessionZero,
            createProfileHr: 0,
            deriveSidSucceeded: false,
            allowLowIlFallbackInSessionZero: true);

        Assert.Equal(SandboxLauncher.SandboxLaunchMode.AppContainerProfile, plan.Mode);
        Assert.True(plan.UseJobObject);
        Assert.True(plan.EnforceLowIntegrity);
        Assert.True(plan.EnforceZeroNetwork);
        Assert.False(string.IsNullOrWhiteSpace(plan.DiagnosticReason));
    }

    [Theory]
    [InlineData(true, unchecked((int)0x800700B7))] // ERROR_ALREADY_EXISTS
    [InlineData(true, unchecked((int)0x80070005))] // E_ACCESSDENIED (Session 0!)
    [InlineData(true, unchecked((int)0x80070002))] // ERROR_FILE_NOT_FOUND (Session 0!)
    [InlineData(true, unchecked((int)0x80070003))] // ERROR_PATH_NOT_FOUND
    [InlineData(true, unchecked((int)0x80070057))] // E_INVALIDARG
    [InlineData(true, unchecked((int)0x80004005))] // E_FAIL
    [InlineData(false, unchecked((int)0x800700B7))]
    [InlineData(false, unchecked((int)0x80070005))]
    [InlineData(false, unchecked((int)0x80070002))]
    [InlineData(false, unchecked((int)0x80004005))]
    public void Crit06_CreateProfileFails_DeriveSidSucceeds_RecoversIntoAppContainerDerivedSid(
        bool isSessionZero, int hr)
    {
        var plan = SandboxLauncher.ResolveLaunchPlan(
            isSessionZero: isSessionZero,
            createProfileHr: hr,
            deriveSidSucceeded: true,
            allowLowIlFallbackInSessionZero: false);

        Assert.Equal(SandboxLauncher.SandboxLaunchMode.AppContainerDerivedSid, plan.Mode);
        Assert.True(plan.UseJobObject);
        Assert.True(plan.EnforceLowIntegrity);
        Assert.True(plan.EnforceZeroNetwork);
        Assert.Contains("DeriveAppContainerSid", plan.DiagnosticReason, StringComparison.Ordinal);
        if (isSessionZero)
            Assert.Contains("Session 0", plan.DiagnosticReason, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(unchecked((int)0x80070005))]
    [InlineData(unchecked((int)0x80070002))]
    [InlineData(unchecked((int)0x80070003))]
    [InlineData(unchecked((int)0x800700B7))]
    [InlineData(unchecked((int)0x80070520))]
    [InlineData(unchecked((int)0x80004005))]
    public void Crit06_Session0_BothProfileAndDeriveFail_SelectsHardenedLowIlRestrictedTokenJob(int hr)
    {
        var plan = SandboxLauncher.ResolveLaunchPlan(
            isSessionZero: true,
            createProfileHr: hr,
            deriveSidSucceeded: false,
            allowLowIlFallbackInSessionZero: true);

        Assert.Equal(SandboxLauncher.SandboxLaunchMode.LowIlRestrictedTokenJob, plan.Mode);
        Assert.True(plan.UseJobObject);
        Assert.True(plan.EnforceLowIntegrity);
        Assert.True(plan.EnforceZeroNetwork);
        Assert.Contains("Low-IL", plan.DiagnosticReason, StringComparison.Ordinal);
        Assert.Contains("Job Object", plan.DiagnosticReason, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false, unchecked((int)0x80070005), true)]
    [InlineData(false, unchecked((int)0x80070002), true)]
    [InlineData(false, unchecked((int)0x800700B7), false)]
    [InlineData(true, unchecked((int)0x80070005), false)]
    [InlineData(true, unchecked((int)0x80070002), false)]
    [InlineData(true, unchecked((int)0x80004005), false)]
    public void Crit06_FallbackDisallowedOrInteractiveSession_DeniesUnisolatedLaunch(
        bool isSessionZero, int hr, bool allowLowIl)
    {
        var plan = SandboxLauncher.ResolveLaunchPlan(
            isSessionZero: isSessionZero,
            createProfileHr: hr,
            deriveSidSucceeded: false,
            allowLowIlFallbackInSessionZero: allowLowIl);

        Assert.Equal(SandboxLauncher.SandboxLaunchMode.Denied, plan.Mode);
        Assert.True(plan.UseJobObject);
        Assert.True(plan.EnforceLowIntegrity);
        Assert.True(plan.EnforceZeroNetwork);
    }

    [Theory]
    [InlineData("MagenAiRingBuffer", true)]
    [InlineData("Magen_Ring_01", true)]
    [InlineData("Magen.Ring-Test", true)]
    [InlineData("ring123", true)]
    [InlineData("", false)]
    [InlineData("   ", false)]
    [InlineData("ring;calc.exe", false)]
    [InlineData("ring\" --evil", false)]
    [InlineData("ring with space", false)]
    [InlineData("..\\escape", false)]
    [InlineData("ring/slash", false)]
    [InlineData("ring\\backslash", false)]
    [InlineData("ring\nnewline", false)]
    [InlineData("ring\0null", false)]
    public void Crit06_IsValidRingName_BlocksCommandInjection(string ringName, bool expected)
    {
        Assert.Equal(expected, SandboxLauncher.IsValidRingName(ringName));
    }

    [Fact]
    public void Crit06_NativeHResultConstants_MatchWindowsSdk()
    {
        Assert.Equal(unchecked((int)0x800700B7), Native.HrAlreadyExists);
        Assert.Equal(unchecked((int)0x80070005), Native.HrAccessDenied);
        Assert.Equal(unchecked((int)0x80070002), Native.HrFileNotFound);
    }

    [Fact]
    public void Crit06_ResolveLaunchPlan_ExhaustiveGrid_NeverRelaxesIsolationInvariants()
    {
        bool[] bools = { false, true };
        int[] hrs =
        {
            0,
            Native.HrAlreadyExists,
            Native.HrAccessDenied,
            Native.HrFileNotFound,
            unchecked((int)0x80004005),
            unchecked((int)0x80070057)
        };

        int checkedCount = 0;
        foreach (var sessionZero in bools)
        foreach (var hr in hrs)
        foreach (var deriveOk in bools)
        foreach (var allowFallback in bools)
        {
            var plan = SandboxLauncher.ResolveLaunchPlan(sessionZero, hr, deriveOk, allowFallback);
            Assert.True(plan.UseJobObject, $"UseJobObject must hold for {plan}");
            Assert.True(plan.EnforceLowIntegrity, $"EnforceLowIntegrity must hold for {plan}");
            Assert.True(plan.EnforceZeroNetwork, $"EnforceZeroNetwork must hold for {plan}");
            Assert.False(string.IsNullOrWhiteSpace(plan.DiagnosticReason));
            checkedCount++;
        }

        Assert.Equal(48, checkedCount);
    }
}
