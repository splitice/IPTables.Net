using IPTables.Net.Exceptions;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.DataTypes;
using IPTables.Net.Iptables.Modules.Core;
using IPTables.Net.Iptables.Modules.HashLimit;
using IPTables.Net.Iptables.Modules.IpSet;
using IPTables.Net.Iptables.Modules.StringMatch;

namespace IPTables.Net.Tests;

public class ModuleOptionBoundaryTests
{
    [Theory]
    [InlineData("-A INPUT -m recent --rcheck --mask 255.255.255.0", 6)]
    [InlineData("-A INPUT -m recent --rcheck --mask ffff:ffff::", 4)]
    [InlineData("-A INPUT -m string --algo unknown --string deny", 4)]
    [InlineData("-A INPUT -m statistic --mode invalid", 4)]
    [InlineData("-A INPUT -m limit --limit 10/sec/sec", 4)]
    [InlineData("-A INPUT -m limit --limit 10/week", 4)]
    [InlineData("-A INPUT -m hashlimit --hashlimit-above 5/s/s", 4)]
    [InlineData("-A INPUT -m hashlimit --hashlimit-upto 3/week", 4)]
    [InlineData("-A INPUT -j TPROXY --on-port 65536", 4)]
    [InlineData("-A INPUT -j CONNMARK --set-mark 0x10/", 4)]
    [InlineData("-A INPUT -m set --match-set blocked", 4)]
    [InlineData("-A INPUT -j SET --add-set blocked", 4)]
    public void InvalidModuleOptionsReportTheOffendingRuleWithoutAddingAChain(string text, int version)
    {
        var chains = new IpTablesChainSet(version);

        var error = Assert.Throws<IpTablesParserException>(() => IpTablesRule.Parse(text, null, chains));

        Assert.Contains(text, error.Message);
        Assert.Empty(chains);
    }

    [Theory]
    [InlineData("-A PREROUTING -t mangle -j TPROXY --on-port 65535 --tproxy-mark 0x80",
        "-A PREROUTING -t mangle -j TPROXY --on-port 65535 --on-ip :: --tproxy-mark 0x80")]
    [InlineData("-A INPUT -m recent --rcheck --mask ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "-A INPUT -m recent --rcheck")]
    [InlineData("-A INPUT -m recent --rcheck --mask ffff:ffff:ffff:ffff::", "-A INPUT -m recent --rcheck --mask ffff:ffff:ffff:ffff::")]
    [InlineData("-A INPUT -j RTS --rts-dst ::", "-A INPUT -j RTS")]
    [InlineData("-A INPUT -j RTS --rts-dst 2001:db8::5", "-A INPUT -j RTS --rts-dst 2001:db8::5")]
    public void IPv6ModulesUseFamilySpecificDefaults(string input, string expected)
    {
        RuleParseAssert.RoundTrips(input, expected, version: 6);
    }

    [Theory]
    [InlineData("64b", "128b", 1)]
    [InlineData("1kb", "2kb", 1024)]
    [InlineData("1mb", "2mb", 1048576)]
    [InlineData("1gb", "2gb", 1073741824)]
    public void HashLimitPreservesByteScalesAndIPv6Masks(string rate, string burst, int multiplier)
    {
        var text = $"-A INPUT -m hashlimit --hashlimit-name web --hashlimit-above {rate}/second " +
            $"--hashlimit-burst {burst} --hashlimit-mode srcip --hashlimit-srcmask 128 --hashlimit-dstmask 128 " +
            "--hashlimit-htable-size 65000 --hashlimit-htable-max 200000 --hashlimit-htable-expire 10000 " +
            "--hashlimit-htable-gcinterval 1000";
        var input = $"-A INPUT -m hashlimit --hashlimit-name web --hashlimit-above {rate}/s " +
            $"--hashlimit-burst {burst} --hashlimit-mode srcip";

        var rule = RuleParseAssert.RoundTrips(input, text, version: 6);
        var limit = rule.GetModule<HashLimitModule>("hashlimit");
        Assert.Equal((uint)multiplier, limit.GetMultiplyScale());
        Assert.Equal(HashLimitMode.Bytes | HashLimitMode.Above, limit.LimitMode);
    }

    [Fact]
    public void OmittingTheRateUnitUsesTheDefaultHour()
    {
        RuleParseAssert.RoundTrips("-A INPUT -m limit --limit 7", "-A INPUT -m limit --limit 7/hour --limit-burst 5");
        var rule = IpTablesRule.Parse("-A INPUT -m hashlimit --hashlimit-name dns --hashlimit 7 --hashlimit-mode srcip",
            null, new IpTablesChainSet(4));
        Assert.Equal(LimitUnit.Hour, rule.GetModule<HashLimitModule>("hashlimit").Unit);
        Assert.Contains("--hashlimit-upto 7/hour ", rule.GetActionCommand());
    }

    [Theory]
    [InlineData(false, "--algo bm --hex-string '|000aff|'")]
    [InlineData(true, "--algo bm ! --hex-string '|000aff|'")]
    public void HexBytePatternsKeepLeadingZerosAndNegation(bool invert, string expected)
    {
        var match = new StringModule(4);
        match.SetHexString(new byte[] { 0, 10, 255 }, invert);

        Assert.Equal(expected, match.GetRuleString());
        var text = "-A INPUT -m string " + expected;
        Assert.Equal(match, RuleParseAssert.RoundTrips(text).GetModule<StringModule>("string"));
    }

    [Fact]
    public void ProgrammaticCounterThresholdsDefaultToEqualityAndKeepExplicitComparisons()
    {
        var match = new SetMatchModule(4)
        {
            MatchSet = new ValueOrNot<string>("clients"),
            MatchSetFlags = "src",
            PacketsValue = 0,
            BytesValue = 1024
        };
        Assert.Equal("--match-set clients src --packets-eq 0 --bytes-eq 1024", match.GetRuleString());

        match.PacketsMatch = SetMatchModule.MatchMode.Gt;
        match.BytesMatch = SetMatchModule.MatchMode.Lt;
        match.PacketsValue = 1;
        match.BytesValue = 2048;
        Assert.Equal("--match-set clients src --packets-gt 1 --bytes-lt 2048", match.GetRuleString());
    }

    [Fact]
    public void ChangingControlFlowKeepsOnlyTheActiveTarget()
    {
        var core = new CoreModule(4) { Jump = "first" };
        Assert.Null(core.Goto);
        core.Goto = "second";
        Assert.Null(core.Jump);
        Assert.Equal("-g second", core.GetRuleString());
        core.Jump = "third";
        Assert.Null(core.Goto);
        Assert.Equal("-j third", core.GetRuleString());
    }

    [Theory]
    [InlineData("-A FORWARD -p tcp -i eth0 -o eth1 -c 7 512 -j ACCEPT -m tcp --sport 1024:65535 --dport 443 --tcp-flags SYN,ACK SYN --tcp-option 2")]
    [InlineData("-A INPUT -j DROP -m conntrack ! --ctstate ESTABLISHED,RELATED")]
    [InlineData("-A INPUT -j ACCEPT -m socket")]
    [InlineData("-A INPUT -m ctnetflow")]
    public void CombinedAndImplicitOptionsRenderWithoutLosingMatches(string text)
    {
        RuleParseAssert.RoundTrips(text);
    }
}
