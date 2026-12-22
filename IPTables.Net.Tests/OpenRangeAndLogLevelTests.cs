using IPTables.Net.Iptables;
using IPTables.Net.Iptables.Modules;

namespace IPTables.Net.Tests;

public class OpenRangeAndLogLevelTests
{
    [Theory]
    [InlineData("-p tcp -m tcp --dport")]
    [InlineData("-p udp -m udp --sport")]
    [InlineData("-m tcpmss --mss")]
    [InlineData("-m length --length")]
    public void NativeRangesRejectValuesAboveTheirSixteenBitLimit(string option)
    {
        foreach (var value in new[] { "65536", ":65536", "65536:" })
            RuleParseAssert.Rejects($"-A INPUT {option} {value}");
    }

    [Theory]
    [InlineData("tcp", "--sport 0:65535")]
    [InlineData("tcp", "--dport 0:65535")]
    [InlineData("tcp", "--tcp-flags NONE NONE")]
    [InlineData("udp", "--sport 0:65535")]
    [InlineData("udp", "--dport 0:65535")]
    public void UnrestrictedTransportMatchesEqualNativeOmittedDefaults(string protocol, string option)
    {
        var specified = IpTablesRule.Parse($"-A INPUT -p {protocol} -m {protocol} {option}", null, new IpTablesChainSet(4));
        var omitted = IpTablesRule.Parse($"-A INPUT -p {protocol} -m {protocol}", null, new IpTablesChainSet(4));
        Assert.True(specified.Compare(omitted));
        Assert.Equal(new IpTablesRule.ValueComparison().GetHashCode(omitted), new IpTablesRule.ValueComparison().GetHashCode(specified));
        Assert.False(IpTablesRule.Parse($"-A INPUT -p {protocol} -m {protocol} ! {option}", null, new IpTablesChainSet(4)).Compare(omitted));
        Assert.False(IpTablesRule.Parse($"-A INPUT -p {protocol} -m {protocol} --dport 0", null, new IpTablesChainSet(4)).Compare(omitted));
    }

    [Theory]
    [InlineData("-p tcp -m tcp --dport :010", "-p tcp -m tcp --dport 0:8")]
    [InlineData("-p tcp -m tcp --sport 010:", "-p tcp -m tcp --sport 8:65535")]
    [InlineData("-p tcp -m tcp --dport :", "-p tcp -m tcp --dport 0:65535")]
    [InlineData("-p udp -m udp --dport :010", "-p udp -m udp --dport 0:10")]
    [InlineData("-p udp -m udp --sport 010:", "-p udp -m udp --sport 10:65535")]
    [InlineData("-p udp -m udp --dport :", "-p udp -m udp --dport 0:65535")]
    [InlineData("-m tcpmss --mss :010", "-m tcpmss --mss 0:8")]
    [InlineData("-m tcpmss --mss 010:", "-m tcpmss --mss 8:65535")]
    [InlineData("-m tcpmss --mss :", "-m tcpmss --mss 0:65535")]
    [InlineData("-m length --length :010", "-m length --length 0:8")]
    [InlineData("-m length --length 010:", "-m length --length 8:65535")]
    [InlineData("-m length --length :", "-m length --length 0:65535")]
    public void OpenBoundsUseTheNativeSixteenBitLimits(string input, string expected) =>
        RuleParseAssert.RoundTrips("-A INPUT " + input, "-A INPUT " + expected);

    [Theory]
    [InlineData("emerg", 0)]
    [InlineData("panic", 0)]
    [InlineData("alert", 1)]
    [InlineData("crit", 2)]
    [InlineData("error", 3)]
    [InlineData("warning", 4)]
    [InlineData("notice", 5)]
    [InlineData("info", 6)]
    [InlineData("debug", 7)]
    [InlineData("0X7", 7)]
    [InlineData("07", 7)]
    public void LogLevelsAcceptNativeNamesAndNumericForms(string input, int expected) =>
        RuleParseAssert.RoundTrips("-A INPUT -j LOG --log-level " + input, "-A INPUT -j LOG --log-level " + expected);

    [Theory]
    [InlineData("-p tcp -m multiport --dports :80")]
    [InlineData("-p tcp -m multiport --dports 80:")]
    [InlineData("-j LOG --log-level 8")]
    [InlineData("-j LOG --log-level -1")]
    [InlineData("-j LOG --log-level warn")]
    [InlineData("-j LOG --log-level INFO")]
    public void InvalidNativeSyntaxRemainsRejected(string input) => RuleParseAssert.Rejects("-A INPUT " + input);
}
