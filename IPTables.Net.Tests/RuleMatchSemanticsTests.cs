using IPTables.Net.Iptables;

namespace IPTables.Net.Tests;

public class RuleMatchSemanticsTests
{
    [Fact]
    public void TcpFlagsWithNoRequiredBitsRemainAnExplicitMatch()
    {
        RuleParseAssert.RoundTrips(
            "-A INPUT -p tcp -m tcp --tcp-flags ALL NONE -j DROP",
            "-A INPUT -p tcp -j DROP -m tcp --tcp-flags ACK,FIN,PSH,RST,SYN,URG NONE");
    }

    [Theory]
    [InlineData("-A INPUT ! -s 0.0.0.0/0 -j ACCEPT")]
    [InlineData("-A OUTPUT ! -d 0.0.0.0/0 -j ACCEPT")]
    [InlineData("-A INPUT -j ACCEPT -m state ! --state ESTABLISHED,RELATED")]
    public void NegationSurvivesRenderingAndChangesRuleIdentity(string command)
    {
        var inverted = RuleParseAssert.RoundTrips(command);
        var positive = IpTablesRule.Parse(command.Replace("! ", ""), null, new IpTablesChainSet(4));

        Assert.False(inverted.Compare(positive));
        Assert.False(positive.Compare(inverted));
    }

    [Theory]
    [InlineData("-p tcp -m tcp --dport 443", "-p tcp -m tcp ! --dport 443")]
    [InlineData("-p udp -m udp --sport 53", "-p udp -m udp --dport 53")]
    [InlineData("-p tcp -m multiport --dports 22,80:90", "-p tcp -m multiport --dports 22,80:91")]
    [InlineData("-m state --state ESTABLISHED", "-m state --state ESTABLISHED,NEW")]
    [InlineData("-m set --match-set trusted src", "-m set --match-set trusted dst")]
    [InlineData("-m mark --mark 0x1/0x1", "-m mark --mark 0x1/0xFF")]
    [InlineData("-s 192.0.2.0/24", "-s 192.0.2.0/24 -m state --state NEW")]
    public void DifferentMatchesMustNotCompareEqualDuringSync(string first, string second)
    {
        var chains = new IpTablesChainSet(4);
        var original = IpTablesRule.Parse($"-A INPUT {first} -j ACCEPT", null, chains);
        var changed = IpTablesRule.Parse($"-A INPUT {second} -j ACCEPT", null, chains);

        Assert.False(original.Compare(changed));
        Assert.False(changed.Compare(original));
    }

    [Theory]
    [InlineData("-p tcp -m multiport --dports 443,80", "-p tcp -m multiport --dports 80,443")]
    [InlineData("-m state --state RELATED,ESTABLISHED", "-m state --state ESTABLISHED,RELATED")]
    public void ReorderingSetMembersDoesNotRequireRuleReplacement(string first, string second)
    {
        var chains = new IpTablesChainSet(4);
        var original = IpTablesRule.Parse($"-A INPUT {first} -j ACCEPT", null, chains);
        var reordered = IpTablesRule.Parse($"-A INPUT {second} -j ACCEPT", null, chains);

        Assert.True(original.Compare(reordered));
        Assert.True(reordered.Compare(original));
    }

    [Theory]
    [InlineData("MARK")]
    [InlineData("CONNMARK")]
    public void XorPreservesBitsOutsideTheClearMask(string target)
    {
        var prefix = $"-A PREROUTING -t mangle -j {target} ";
        RuleParseAssert.RoundTrips(prefix + "--xor-mark 0x80000001", prefix + "--set-xmark 0x80000001/0x0");
        RuleParseAssert.RoundTrips(prefix + "--set-xmark 0x81/0xF");
    }

    [Theory]
    [InlineData("--restore-mark", "--restore-mark --ctmask 0xFFFFFFFF --nfmask 0xFFFFFFFF")]
    [InlineData("--save-mark", "--save-mark --ctmask 0xFFFFFFFF --nfmask 0xFFFFFFFF")]
    [InlineData("--restore-mark --ctmask 0", "--restore-mark --ctmask 0x0 --nfmask 0xFFFFFFFF")]
    [InlineData("--save-mark --nfmask 0xFF", "--save-mark --ctmask 0xFFFFFFFF --nfmask 0xFF")]
    public void OmittedConnmarkMasksTransferAllBitsAndExplicitMasksAreRespected(string input, string expected)
    {
        const string prefix = "-A PREROUTING -t mangle -j CONNMARK ";
        RuleParseAssert.RoundTrips(prefix + input, prefix + expected);
    }
}
