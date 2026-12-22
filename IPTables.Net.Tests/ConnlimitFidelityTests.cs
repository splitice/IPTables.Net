using System;
using IPTables.Net.Iptables.Modules.Connlimit;

namespace IPTables.Net.Tests;

public class ConnlimitFidelityTests
{
    [Theory]
    [InlineData("! --connlimit-above 10", "--connlimit-upto 10")]
    [InlineData("! --connlimit-upto 10", "--connlimit-above 10")]
    [InlineData("--connlimit-above 4294967295", "--connlimit-above 4294967295")]
    [InlineData("--connlimit-upto 4294967295", "--connlimit-upto 4294967295")]
    [InlineData("--connlimit-above 0x10", "--connlimit-above 16")]
    public void ThresholdsPreserveNativeSemantics(string input, string expected) =>
        RuleParseAssert.RoundTrips("-A INPUT -m connlimit " + input, "-A INPUT -m connlimit " + expected);

    [Theory]
    [InlineData(4, 32)]
    [InlineData(6, 128)]
    public void OmittedMaskEqualsNativeDefault(int family, int mask)
    {
        var implicitMask = new ConnlimitModule(family) { Above = 10 };
        var explicitMask = new ConnlimitModule(family) { Above = 10, Mask = mask };
        Assert.Equal(implicitMask, explicitMask);
        Assert.Equal(implicitMask.GetHashCode(), explicitMask.GetHashCode());
        Assert.NotEqual(implicitMask, new ConnlimitModule(family) { Above = 10, Mask = mask - 1 });
    }

    [Fact]
    public void SwitchingThresholdModeClearsThePreviousMode()
    {
        var module = new ConnlimitModule(4) { Above = 10, Upto = 5 };
        Assert.Equal("--connlimit-upto 5", module.GetRuleString());
        module.Above = 0;
        Assert.Equal("--connlimit-above 0", module.GetRuleString());
        module.Above = -1;
        Assert.Equal("", module.GetRuleString());
    }

    [Theory]
    [InlineData("--connlimit-above -1")]
    [InlineData("--connlimit-upto 4294967296")]
    [InlineData("--connlimit-mask 4294967296")]
    [InlineData("--connlimit-mask -1")]
    public void RejectsInvalidNativeValues(string option) => RuleParseAssert.Rejects("-A INPUT -m connlimit " + option);
}
