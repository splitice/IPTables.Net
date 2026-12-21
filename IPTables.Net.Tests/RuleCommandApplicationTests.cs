using System.Linq;
using IPTables.Net.Exceptions;
using IPTables.Net.Iptables;

namespace IPTables.Net.Tests;

public class RuleCommandApplicationTests
{
    [Fact]
    public void ReapplyingAParsedCommandCreatesIndependentRulesOnTheDestinationSystem()
    {
        var system = new IpTablesSystem(null, new RecordingAdapter());
        var rules = new IpTablesRuleSet(4, system);
        var chain = rules.AddChain("INPUT", "filter");
        var command = IpTablesCommand.Parse("-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT", null, rules.Chains);
        command.Rule.Counters = new PacketCounters(900, 7);

        rules.ApplyCommand(command);
        rules.ApplyCommand(command);
        var first = chain.Rules[0];
        var second = chain.Rules[1];
        Assert.Same(system, first.System);
        Assert.Equal(command.Rule.Counters, first.Counters);
        Assert.Equal(2, chain.GetRulePosition(second));
        Assert.True(first.RemoveModule("tcp"));
        Assert.True(second.HasModule("tcp"));
        Assert.True(command.Rule.HasModule("tcp"));
    }

    [Fact]
    public void ParsedCommandsUseTheSpecifiedTableAndOneBasedPositions()
    {
        var rules = new IpTablesRuleSet(6, null);
        var untouched = rules.AddRule("-A INPUT -j RETURN");
        var chain = rules.AddChain("INPUT", "mangle");

        void Apply(string command) =>
            rules.ApplyCommand(IpTablesCommand.Parse("-t mangle " + command, null, rules.Chains, 6));

        Apply("-A INPUT -j DROP");
        Apply("-I INPUT -j ACCEPT");
        Apply("-I INPUT 2 -s 2001:db8::1 -j RETURN");

        Assert.Equal(new[]
        {
            "-A INPUT -t mangle -j ACCEPT",
            "-A INPUT -t mangle -s 2001:db8::1 -j RETURN",
            "-A INPUT -t mangle -j DROP"
        }, chain.Rules.Select(r => r.GetActionCommand()));
        Assert.All(chain.Rules, rule => Assert.Same(chain, rule.Chain));

        Apply("-R INPUT 2 -s 2001:db8::2 -j ACCEPT");
        Apply("-D INPUT 1");

        Assert.Same(chain, chain.Rules[0].Chain);
        Assert.Equal("-R INPUT 1 -t mangle -s 2001:db8::2 -j ACCEPT", chain.Rules[0].GetActionCommand("-R"));
        Assert.Equal("-R INPUT 2 -t mangle -j DROP", chain.Rules[1].GetActionCommand("-R"));
        Assert.Equal(2, chain.Rules.Count);
        Assert.Same(untouched, Assert.Single(untouched.Chain.Rules));
    }

    [Fact]
    public void DeleteBySpecificationRemovesOnlyTheFirstEquivalentRule()
    {
        var rules = new IpTablesRuleSet(4, null);
        const string text = "-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT";
        var first = rules.AddRule(text);
        var middle = rules.AddRule("-A INPUT -j DROP");
        var duplicate = rules.AddRule(text);
        var command = IpTablesCommand.Parse(
            "-D INPUT --protocol tcp -m tcp --destination-port 443 -j ACCEPT", null, rules.Chains);

        rules.ApplyCommand(command);

        Assert.Equal(new[] { middle, duplicate }, first.Chain.Rules);
    }

    [Fact]
    public void MissingDeleteSpecificationLeavesChainUnchanged()
    {
        var rules = new IpTablesRuleSet(4, null);
        var existing = rules.AddRule("-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT");
        var command = IpTablesCommand.Parse("-D INPUT -p tcp -m tcp --dport 80 -j ACCEPT", null, rules.Chains);

        Assert.Throws<IpTablesNetException>(() => rules.ApplyCommand(command));

        Assert.Same(existing, Assert.Single(existing.Chain.Rules));
    }
}
