using System.Collections.Generic;
using System.Net;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.DataTypes;

namespace IPTables.Net.Tests;

public class RuleValueAndNatEndpointTests
{
    private static IpTablesRule Parse(string text) => IpTablesRule.Parse(text, null, new IpTablesChainSet(4));

    [Fact]
    public void ValueComparerSupportsHashCollectionsAndIgnoresObservationalCounters()
    {
        var first = Parse("-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT");
        var equal = Parse("-A INPUT -p tcp -j ACCEPT -m tcp --dport 80");
        first.Counters = new PacketCounters(99, 7);
        var comparer = new IpTablesRule.ValueComparison();
        var rules = new HashSet<IpTablesRule>(comparer) { first, equal };
        Assert.Single(rules);
        Assert.Contains(equal, rules);
        Assert.Equal(comparer.GetHashCode(first), comparer.GetHashCode(equal));
        rules.Add(Parse("-A INPUT -p tcp -m tcp --dport 81 -j ACCEPT"));
        Assert.Equal(2, rules.Count);
    }

    [Fact]
    public void ValueAndDebugComparersRespectNullEquality()
    {
        var rule = Parse("-A INPUT -j ACCEPT");
        foreach (var comparer in new IpTablesRule.ValueComparison[] { new(), new IpTablesRule.DebugComparison() })
        {
            Assert.True(comparer.Equals(null, null));
            Assert.False(comparer.Equals(null, rule));
            Assert.False(comparer.Equals(rule, null));
            Assert.Equal(0, comparer.GetHashCode(null));
        }
    }

    [Fact]
    public void DebugComparisonCanExplainANullTargetDifference()
    {
        Assert.False(new IpTablesRule.DebugComparison().Equals(Parse("-A INPUT -p tcp"), Parse("-A INPUT -p tcp -j ACCEPT")));
    }

    [Fact]
    public void DebugComparisonCanExplainOrderOrChainDifferencesWithoutAModuleDifference()
    {
        var first = Parse("-A INPUT -m recent --set --name audit -m limit --limit 1/hour");
        var reordered = Parse("-A INPUT -m limit --limit 1/hour -m recent --set --name audit");
        var otherChain = Parse("-A OUTPUT -m recent --set --name audit -m limit --limit 1/hour");
        var comparer = new IpTablesRule.DebugComparison();
        Assert.False(comparer.Equals(first, reordered));
        Assert.False(comparer.Equals(first, otherChain));
    }

    [Fact]
    public void EmptyUnattachedModelsHaveConsistentValueIdentity()
    {
        var first = new IpTablesRule(null, null);
        var second = new IpTablesRule(null, null);
        var comparer = new IpTablesRule.DebugComparison();
        Assert.Single(new HashSet<IpTablesRule>(comparer) { first, second });
        Assert.False(comparer.Equals(first, Parse("-A INPUT")));
    }

    [Theory]
    [InlineData("192.0.2.1:0")]
    [InlineData("[2001:db8::1]:0")]
    [InlineData("192.0.2.1-192.0.2.2:0")]
    public void ExplicitZeroPortSurvivesEndpointParsing(string text)
    {
        Assert.Equal(text, IPPortOrRange.Parse(text).ToString());
    }

    [Theory]
    [InlineData("DNAT", "--to-destination")]
    [InlineData("SNAT", "--to-source")]
    public void NatRulesDistinguishAnOmittedPortFromAnExplicitZero(string target, string option)
    {
        var chain = target == "SNAT" ? "POSTROUTING" : "PREROUTING";
        var prefix = $"-A {chain} -t nat -p tcp -j {target} {option} ";
        var omitted = Parse(prefix + "192.0.2.1");
        var zero = Parse(prefix + "192.0.2.1:0");
        Assert.False(omitted.Compare(zero));
        Assert.EndsWith(":0", zero.GetActionCommand());
        Assert.True(zero.Compare(Parse(zero.GetActionCommand())));
    }

    [Theory]
    [InlineData("192.0.2.1")]
    [InlineData("2001:db8::1")]
    [InlineData("::ffff:192.0.2.1")]
    public void ConstructedNatRangesUseHyphensRegardlessOfGenericPortFormatting(string address)
    {
        var ip = IPAddress.Parse(address);
        var value = new IPPortOrRange(ip, new PortOrRange(80, 90));
        var expected = (address.Contains(':') ? "[" + address + "]" : address) + ":80-90";
        Assert.Equal(expected, value.ToString());
        Assert.Equal(value, IPPortOrRange.Parse(expected));
        Assert.Equal(value.GetHashCode(), IPPortOrRange.Parse(expected).GetHashCode());
    }

    [Fact]
    public void ExplicitZeroConstructionDoesNotChangeLegacyAnyPortOmission()
    {
        var address = IPAddress.Parse("192.0.2.1");
        var legacy = new IPPortOrRange(address, PortOrRange.Any);
        var zero = new IPPortOrRange(address, address, new PortOrRange(0), hasPort: true);
        Assert.False(legacy.HasPort);
        Assert.Equal("192.0.2.1", legacy.ToString());
        Assert.True(zero.HasPort);
        Assert.Equal("192.0.2.1:0", zero.ToString());
        Assert.Equal(zero, IPPortOrRange.Parse("192.0.2.1:0"));
    }

    [Theory]
    [InlineData("::ffff:192.0.2.1")]
    [InlineData("[::ffff:192.0.2.1]:0")]
    [InlineData("[::ffff:192.0.2.1]:80-90")]
    [InlineData("[::ffff:192.0.2.1]-[::ffff:192.0.2.2]:80-90")]
    public void MappedIpv6EndpointsSurviveTheirDottedAddressRepresentation(string text)
    {
        var endpoint = IPPortOrRange.Parse(text);
        Assert.Equal(text, endpoint.ToString());
        Assert.Equal(endpoint, IPPortOrRange.Parse(endpoint.ToString()));
    }
}
