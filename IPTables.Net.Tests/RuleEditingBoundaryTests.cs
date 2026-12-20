using System;
using System.Linq;
using IPTables.Net.Exceptions;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.Adapter;

namespace IPTables.Net.Tests;

public class RuleEditingBoundaryTests
{
    [Fact]
    public void DetachedEditsFailBeforeCallingTheAdapter()
    {
        var adapter = new RecordingAdapter();
        var system = new IpTablesSystem(null, adapter);
        var detached = new IpTablesRule(system, null);
        var replacement = IpTablesRule.Parse("-A web -j DROP", system, new IpTablesChainSet(4));

        Assert.Throws<IpTablesNetException>(() => detached.AddRule(adapter));
        Assert.Throws<IpTablesNetException>(() => detached.DeleteRule(adapter));
        Assert.Throws<IpTablesNetException>(() => detached.ReplaceRule(adapter, replacement));
        Assert.Throws<IpTablesNetException>(() => replacement.ReplaceRule(adapter, replacement.ShallowClone()));
        Assert.Empty(adapter.Log);
        Assert.Empty(replacement.Chain.Rules);
    }

    [Fact]
    public void DeletingBySpecificationOmitsCountersAndOnlyUpdatesTheChainOnSuccess()
    {
        var os = new ScriptedSystem();
        var system = new IpTablesSystem(os, new IPTablesBinaryAdapter());
        var rule = IpTablesRule.Parse("-A web -t mangle -j RETURN", system, new IpTablesChainSet(6));
        rule.Counters = new PacketCounters(420, 7);
        rule.AddRule();

        os.Respond = (_, _) => new("", "not found", 1);
        Assert.Throws<IpTablesNetException>(() => rule.DeleteRule(usingPosition: false));
        Assert.Same(rule, Assert.Single(rule.Chain.Rules));
        os.Respond = (_, _) => new();
        rule.DeleteRule(usingPosition: false);

        Assert.Empty(rule.Chain.Rules);
        Assert.Equal(new[] { "-A web -t mangle -c 7 420 -j RETURN", "-D web -t mangle -j RETURN",
            "-D web -t mangle -j RETURN" }, os.Calls.Select(call => call.Arguments));
        Assert.All(os.Calls, call =>
        {
            Assert.Equal("ip6tables", call.Binary);
            Assert.True(call.Process.IsDisposed);
        });
    }

    [Fact]
    public void AppendingAnUnknownChainRequiresExplicitCreation()
    {
        var chains = new IpTablesChainSet(6);
        var rule = IpTablesRule.Parse("-A INPUT -p tcp", null, chains);
        var original = rule.Chain;
        const string change = "-A other -t mangle";
        var error = Assert.Throws<IpTablesParserException>(() => rule.AppendToRule(change, chains: chains));
        Assert.Contains(change, error.Message);
        Assert.Same(original, rule.Chain);

        rule.AppendToRule(change, chains: chains, createChain: true);
        Assert.Equal("-A other -t mangle -p tcp", rule.GetActionCommand());
        Assert.Equal(6, rule.IpVersion);
        Assert.Same(original, Assert.Single(chains));
        Assert.False(rule.Compare(IpTablesRule.Parse("-A INPUT -p tcp", null, chains)));
    }

    [Fact]
    public void DebugComparisonAgreesOnMissingAndChangedModules()
    {
        var chains = new IpTablesChainSet(4);
        var plain = IpTablesRule.Parse("-A INPUT -j DROP", null, chains);
        var first = IpTablesRule.Parse("-A INPUT -j DROP -m comment --comment first", null, chains);
        var second = IpTablesRule.Parse("-A INPUT -j DROP -m comment --comment second", null, chains);
        var comparer = new IpTablesRule.DebugComparison();

        Assert.True(comparer.Equals(first, first.ShallowClone()));
        Assert.False(comparer.Equals(plain, first));
        Assert.False(comparer.Equals(first, plain));
        Assert.False(comparer.Equals(first, second));
    }

    [Fact]
    public void MissingSpecificationAndUnknownActionLeaveChainUnchanged()
    {
        var rules = new IpTablesRuleSet(4, null);
        var rule = rules.AddRule("-A INPUT -j RETURN");
        var missing = new IpTablesCommand("INPUT", "filter", IpTablesCommandType.Add);
        var unknown = new IpTablesCommand("INPUT", "filter", rule: rule);

        Assert.Throws<IpTablesNetException>(() => rules.ApplyCommand(missing));
        Assert.Throws<IpTablesNetException>(() => rules.ApplyCommand(unknown));
        Assert.Throws<Exception>(() => unknown.ToString());
        Assert.Same(rule, Assert.Single(rule.Chain.Rules));
    }

    [Theory]
    [InlineData("-D web 3", "-D web 3")]
    [InlineData("-R web 3 -j DROP", "-R web 3 ")]
    [InlineData("-I web 3 -j RETURN", "-I web 3 ")]
    public void CommandDisplayConvertsZeroBasedOffsetsBackToRuleNumbers(string command, string prefix)
    {
        var parsed = IpTablesCommand.Parse(command, null, new IpTablesChainSet(4));
        Assert.Equal(2, parsed.Offset);
        Assert.StartsWith(prefix, parsed.ToString());
    }

    [Fact]
    public void AppendDisplayIncludesMatchAndTarget()
    {
        var command = IpTablesCommand.Parse("-A web -p tcp -j DROP", null, new IpTablesChainSet(4));
        Assert.EndsWith("-p tcp -j DROP", command.ToString());
    }

    [Theory]
    [InlineData(-1, -1, false)]
    [InlineData(0, 0, true)]
    [InlineData(0, -1, true)]
    [InlineData(-1, 0, true)]
    public void CountingIsDisabledOnlyWhenBothValuesAreUnset(long bytes, long packets, bool counting)
    {
        Assert.Equal(counting, new PacketCounters(bytes, packets).IsCounting());
    }
}
