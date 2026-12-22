using System.Net;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.DataTypes;
using IPTables.Net.Iptables.Modules.Dnat;
using IPTables.Net.Iptables.Modules.Sdnat;
using IPTables.Net.Iptables.Modules.Snat;

namespace IPTables.Net.Tests;

public class NatTargetPresenceTests
{
    [Theory]
    [InlineData("DNAT", "--to-destination", "0.0.0.0")]
    [InlineData("DNAT", "--to-destination", "0.0.0.0:0")]
    [InlineData("SNAT", "--to-source", "0.0.0.0")]
    [InlineData("SNAT", "--to-source", "0.0.0.0:0")]
    [InlineData("DNAT", "--to-destination", "0.0.0.0-0.0.0.1:80-90")]
    public void ExplicitZeroAddressEndpointsSurviveRuleRoundTrips(string target, string option, string endpoint)
    {
        var chain = target == "SNAT" ? "POSTROUTING" : "PREROUTING";
        RuleParseAssert.RoundTrips($"-A {chain} -t nat -p tcp -j {target} {option} {endpoint}");
    }

    [Fact]
    public void SdnatPreservesBothZeroAddressEndpoints()
    {
        RuleParseAssert.RoundTrips("-A PREROUTING -t nat -p tcp -j SDNAT --to-source 0.0.0.0 --to-destination 0.0.0.0:0");
    }

    [Fact]
    public void ProgrammaticAssignmentsDistinguishUnconfiguredAndZeroTargets()
    {
        var value = new IPPortOrRange(IPAddress.Any);
        var dnat = new DnatModule(4);
        var snat = new SnatModule(4);
        var sdnat = new SdnatModule(4);
        Assert.Equal(IPAddress.Any, dnat.ToDestination.LowerAddress);
        Assert.Equal(IPAddress.Any, snat.ToSource.LowerAddress);
        Assert.False(dnat.ToDestination.IsSpecified);
        Assert.False(snat.ToSource.IsSpecified);
        Assert.Equal("", dnat.GetRuleString());
        Assert.Equal("", snat.GetRuleString());
        Assert.Equal("", sdnat.GetRuleString());
        dnat.ToDestination = value;
        snat.ToSource = value;
        sdnat.ToSource = value;
        sdnat.ToDestination = value;
        Assert.Equal("--to-destination 0.0.0.0", dnat.GetRuleString());
        Assert.Equal("--to-source 0.0.0.0", snat.GetRuleString());
        Assert.Equal("--to-source 0.0.0.0 --to-destination 0.0.0.0", sdnat.GetRuleString());
        Assert.NotEqual(new DnatModule(4), dnat);
        Assert.NotEqual(new SnatModule(4), snat);
        Assert.NotEqual(new SdnatModule(4), sdnat);
        Assert.Equal(dnat, (DnatModule)dnat.Clone());
        Assert.Equal(snat, (SnatModule)snat.Clone());
        Assert.Equal(sdnat, (SdnatModule)sdnat.Clone());
    }

    [Fact]
    public void DefaultValueClearsEndpointsAndHasCanonicalUnconfiguredIdentity()
    {
        var dnat = new DnatModule(4) { ToDestination = new IPPortOrRange(IPAddress.Any) };
        var snat = new SnatModule(4) { ToSource = new IPPortOrRange(IPAddress.Any) };
        dnat.ToDestination = default;
        snat.ToSource = default;
        Assert.Equal("", dnat.GetRuleString());
        Assert.Equal("", snat.GetRuleString());
        Assert.Equal(new DnatModule(4), dnat);
        Assert.Equal(new SnatModule(4), snat);
        Assert.Equal(new DnatModule(4).GetHashCode(), dnat.GetHashCode());
        Assert.Equal(new SnatModule(4).GetHashCode(), snat.GetHashCode());
        Assert.False(dnat.ToDestination.IsSpecified);
        Assert.Equal("", default(IPPortOrRange).ToString());
    }
}
