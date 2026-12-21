using System.Linq;
using IPTables.Net.Exceptions;
using IPTables.Net.IpSet;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.DataTypes;
using IPTables.Net.Iptables.Helpers;

namespace IPTables.Net.Tests;

public class RuleConstructionTests
{
    [Fact]
    public void ParsingResolvesChainByTableAndHonorsCreationMode()
    {
        const string input = "-A audit -t mangle -s 2001:db8::/64 -j RETURN";
        var chains = new IpTablesChainSet(6);
        var filter = chains.AddChain("audit", "filter", null);

        Assert.Throws<IpTablesParserException>(() => IpTablesRule.Parse(input, null, chains,
            createChain: IpTablesRule.ChainCreateMode.DontCreateErrorInstead));
        var detached = IpTablesRule.Parse(input, null, chains,
            createChain: IpTablesRule.ChainCreateMode.ReturnNewChain);
        Assert.Same(filter, Assert.Single(chains));
        Assert.Equal(6, detached.IpVersion);
        Assert.Equal(input, detached.GetActionCommand());

        var added = IpTablesRule.Parse(input, null, chains);
        var existing = IpTablesRule.Parse(input, null, chains,
            createChain: IpTablesRule.ChainCreateMode.DontCreateErrorInstead);
        Assert.Same(chains.GetChain("audit", "mangle"), added.Chain);
        Assert.Same(added.Chain, existing.Chain);
        Assert.NotSame(detached.Chain, added.Chain);
        Assert.Empty(added.Chain.Rules);
        Assert.Empty(filter.Rules);
    }

    [Theory]
    [InlineData("-D INPUT -p tcp -m tcp --dport 443 -j DROP")]
    [InlineData("-I INPUT 1 -j DROP")]
    [InlineData("-R INPUT 2 -j DROP")]
    public void RuleParserRejectsNonAppendActionsBeforeCreatingChains(string input)
    {
        var chains = new IpTablesChainSet(4);
        var error = Assert.Throws<IpTablesParserException>(() => IpTablesRule.Parse(input, null, chains));

        Assert.Contains(input, error.Message);
        Assert.Empty(chains);
    }

    [Fact]
    public void AppendingMatchesToClonePreservesTemplateAndUsesRequestedChain()
    {
        var chains = new IpTablesChainSet(6);
        var chain = chains.AddChain("FORWARD", "mangle", null);
        const string template = "-A INPUT -p tcp -s 2001:db8::/64";
        var original = IpTablesRule.Parse(template, null, chains);
        var clone = original.ShallowClone();

        clone.AppendToRule("-A FORWARD -t mangle -m tcp ! --dport 443 -j DROP", chains: chains);

        Assert.Same(chain, clone.Chain);
        Assert.Equal("-A FORWARD -t mangle -p tcp -s 2001:db8::/64 -j DROP -m tcp ! --dport 443",
            clone.GetActionCommand());
        Assert.Equal(template, original.GetActionCommand());
        Assert.Same(chains.GetChain("INPUT", "filter"), original.Chain);
    }

    [Fact]
    public void PositionalCommandsUseTheSpecificOccurrenceOfDuplicateRules()
    {
        var rules = new IpTablesRuleSet(4, null);
        const string input = "-A INPUT -t mangle -j RETURN";
        rules.AddRule(input);
        var second = rules.AddRule(input);
        var detached = second.ShallowClone();

        Assert.Equal("-I INPUT 2 -t mangle -j RETURN", second.GetActionCommand("-I"));
        Assert.Equal("-R INPUT 2 -j RETURN", second.GetActionCommand("-R", incTable: false));
        Assert.Equal("-I INPUT -t mangle -j RETURN", detached.GetActionCommand("-I"));
        Assert.Throws<IpTablesNetException>(() => detached.GetActionCommand("-R"));
    }

    [Fact]
    public void JumpAndGotoToTheSameChainAreDistinct()
    {
        var chain = new IpTablesChain("mangle", "INPUT", 6, null);
        var jump = ControlFlowRuleHelper.CreateJump(chain, "audit");
        var goTo = ControlFlowRuleHelper.CreateGoto(chain, "audit");

        Assert.Equal("-A INPUT -t mangle -j audit", jump.GetActionCommand());
        Assert.Equal("-A INPUT -t mangle -g audit", goTo.GetActionCommand());
        Assert.False(jump.Compare(goTo));
        Assert.False(goTo.Compare(jump));
    }

    [Theory]
    [InlineData("tcp")]
    [InlineData("udp")]
    public void PortExtractionKeepsSourceAndDestinationRangesSeparate(string protocol)
    {
        var text = $"-A INPUT -p {protocol} -j ACCEPT -m {protocol} --sport 1024:65535 --dport 443";
        var rule = IpTablesRule.Parse(text, null, new IpTablesChainSet(4));

        Assert.Equal(new PortOrRange(1024, 65535), RulePortHelper.ExtractPort(rule, source: true));
        Assert.Equal(new PortOrRange(443), RulePortHelper.ExtractPort(rule, source: false));
        Assert.Equal(text, rule.GetActionCommand());
    }

    [Fact]
    public void InvertingADenseDestinationPortSetExcludesBothBoundaryPorts()
    {
        var system = new IpTablesSystem(new ScriptedSystem(), new RecordingAdapter());
        var sets = new IpSetSets(system);
        var rule = IpTablesRule.Parse("-A INPUT -p tcp -j ACCEPT", system, new IpTablesChainSet(4));

        PortRangeHelpers.DestinationPortIpSetter(rule, new() { new PortOrRange(1, 65534) }, "excluded", sets);

        var set = Assert.Single(sets.Sets);
        Assert.Equal("-A INPUT -p tcp -j ACCEPT -m set ! --match-set excluded dst", rule.GetActionCommand());
        Assert.Equal(new[] { 0, 65535 }, set.Entries.Select(entry => entry.Port).Order());
        Assert.Equal(new PortOrRange(0, 65535), set.BitmapRange);

        var other = IpTablesRule.Parse("-A OUTPUT -p udp -j DROP", system, new IpTablesChainSet(4));
        PortRangeHelpers.DestinationPortIpSetter(other, new() { new PortOrRange(1, 65534) }, "excluded", sets);
        Assert.Equal("-A OUTPUT -p udp -j DROP -m set ! --match-set excluded dst", other.GetActionCommand());
        Assert.Same(set, Assert.Single(sets.Sets));
    }

    [Fact]
    public void OutOfRangePortCannotWrapAroundOrRegisterAPartialSet()
    {
        var sets = new IpSetSets(null);
        var rule = IpTablesRule.Parse("-A INPUT -p tcp -j ACCEPT", null, new IpTablesChainSet(4));

        Assert.Throws<System.ArgumentOutOfRangeException>(() => PortRangeHelpers.DestinationPortIpSetter(
            rule, new() { new PortOrRange(65535, 65536) }, "invalid", sets));
        Assert.Empty(sets.Sets);
        Assert.Equal("-A INPUT -p tcp -j ACCEPT", rule.GetActionCommand());
    }
}
