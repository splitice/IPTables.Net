using System;
using System.Collections.Generic;
using System.Linq;
using IPTables.Net.Exceptions;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.Modules.Core;
using IPTables.Net.Iptables.RuleGenerator;
using IPTables.Net.Iptables.TableSync;

namespace IPTables.Net.Tests;

public class ChainContextOwnershipTests
{
    private static (IpTablesRule Rule, RecordingAdapter Adapter) Source()
    {
        var adapter = new RecordingAdapter();
        var system = new IpTablesSystem(null, adapter);
        var source = new IpTablesRuleSet(4, system);
        var rule = source.AddRule("-A INPUT -p tcp -j ACCEPT");
        rule.Counters = new PacketCounters(900, 7);
        return (rule, adapter);
    }

    [Theory]
    [InlineData("add")]
    [InlineData("insert")]
    [InlineData("replace")]
    public void DirectChainEditsOwnForeignRulesAndSubsequentDeletionUsesTheDestination(string operation)
    {
        var (source, sourceAdapter) = Source();
        var adapter = new RecordingAdapter();
        var system = new IpTablesSystem(null, adapter);
        var chain = new IpTablesChain("mangle", "OUTPUT", 4, system);
        if (operation == "add") chain.AddRule(source);
        else if (operation == "insert") chain.InsertRule(0, source);
        else
        {
            chain.AddRule(new IpTablesRule(system, chain));
            chain.ReplaceRule(0, source);
        }
        var stored = Assert.Single(chain.Rules);
        Assert.NotSame(source, stored);
        Assert.Same(chain, stored.Chain);
        Assert.Same(system, stored.System);
        Assert.Equal(source.Counters, stored.Counters);
        stored.GetModule<CoreModule>("core").Jump = "DROP";
        Assert.Equal("ACCEPT", source.GetModule<CoreModule>("core").Target);
        stored.DeleteRule();
        Assert.Empty(chain.Rules);
        Assert.Single(source.Chain.Rules);
        Assert.Empty(sourceAdapter.Log);
        Assert.Contains("remove mangle/OUTPUT/1", adapter.Log);
    }

    [Fact]
    public void ListConstructorCopiesAndRebindsWithoutAliasingTheCallerList()
    {
        var (source, _) = Source();
        var system = new IpTablesSystem(null, new RecordingAdapter());
        var input = new List<IpTablesRule> { source };
        var chain = new IpTablesChain("mangle", "OUTPUT", 4, system, input);
        input.Clear();
        var stored = Assert.Single(chain.Rules);
        Assert.NotSame(source, stored);
        Assert.Same(chain, stored.Chain);
        Assert.Same(system, stored.System);
        Assert.Same(source, Assert.Single(source.Chain.Rules));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SyncAppendsAndReplacementsKeepTheDestinationHost(bool replace)
    {
        var (source, sourceAdapter) = Source();
        var adapter = new RecordingAdapter();
        var system = new IpTablesSystem(null, adapter);
        var rules = new IpTablesRuleSet(4, system);
        var chain = rules.AddChain("OUTPUT", "mangle");
        if (replace) rules.AddRule("-A OUTPUT -t mangle -j DROP");
        using var client = system.GetTableAdapter(4);
        chain.Sync(client, new[] { source }, new DefaultRuleSync());
        var stored = Assert.Single(chain.Rules);
        Assert.Same(chain, stored.Chain);
        Assert.Same(system, stored.System);
        stored.DeleteRule();
        Assert.Empty(chain.Rules);
        Assert.Empty(sourceAdapter.Log);
        Assert.Single(source.Chain.Rules);
        Assert.Contains("remove mangle/OUTPUT/1", adapter.Log);
    }

    [Theory]
    [InlineData("add")]
    [InlineData("insert")]
    [InlineData("replace")]
    [InlineData("constructor")]
    public void DifferentAddressFamiliesAreRejectedBeforeChangingChainContents(string operation)
    {
        var source = IpTablesRule.Parse("-A INPUT -s 2001:db8::1 -j ACCEPT", null, new IpTablesChainSet(6));
        var chain = new IpTablesChain("filter", "INPUT", 4, null);
        var original = new IpTablesRule(null, chain);
        chain.AddRule(original);
        Assert.Throws<ArgumentException>(() =>
        {
            if (operation == "add") chain.AddRule(source);
            else if (operation == "insert") chain.InsertRule(0, source);
            else if (operation == "replace") chain.ReplaceRule(0, source);
            else _ = new IpTablesChain("filter", "INPUT", 4, null, new() { source });
        });
        Assert.Same(original, Assert.Single(chain.Rules));
    }

    [Fact]
    public void SyncValidatesTheEntireFamilyBeforeEmittingAnyRuleEdits()
    {
        var adapter = new RecordingAdapter();
        var system = new IpTablesSystem(null, adapter);
        var current = new IpTablesRuleSet(4, system);
        var original = current.AddRule("-A INPUT -j DROP");
        var valid = IpTablesRule.Parse("-A INPUT -j ACCEPT", null, new IpTablesChainSet(4));
        var wrongFamily = IpTablesRule.Parse("-A INPUT -s 2001:db8::1 -j ACCEPT", null, new IpTablesChainSet(6));
        using var client = system.GetTableAdapter(4);
        Assert.Throws<ArgumentException>(() => original.Chain.Sync(client, new[] { valid, wrongFamily }, new DefaultRuleSync()));
        Assert.Same(original, Assert.Single(original.Chain.Rules));
        Assert.DoesNotContain(adapter.Log, line => line.StartsWith("add ") || line.StartsWith("replace ") || line.StartsWith("remove "));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ChainSetsCannotAcceptForeignFamiliesEvenWhenTheNameAlreadyExists(bool existing)
    {
        var set = new IpTablesChainSet(4);
        if (existing) set.AddChain("INPUT", "filter", null);
        var foreign = new IpTablesChain("filter", "INPUT", 6, null);
        Assert.Throws<ArgumentException>(() => set.AddChain(foreign));
        Assert.Throws<ArgumentException>(() => set.GetChainOrAdd(foreign));
        Assert.Equal(existing ? 1 : 0, set.Chains.Count());
        Assert.All(set.Chains, chain => Assert.Equal(4, chain.IpVersion));
    }

    [Fact]
    public void OutputtingToTwoDestinationsDoesNotRetargetTemplatesOrEarlierOutput()
    {
        var (source, _) = Source();
        var originalChain = source.Chain;
        var generator = new RuleOutputter("OUTPUT", "mangle");
        generator.AddRule(source);
        var first = new IpTablesRuleSet(4, new IpTablesSystem(null, new RecordingAdapter()));
        var second = new IpTablesRuleSet(4, new IpTablesSystem(null, new RecordingAdapter()));
        var firstChain = first.AddChain("OUTPUT", "mangle");
        var secondChain = second.AddChain("OUTPUT", "mangle");
        generator.Output(first.System, first);
        generator.Output(second.System, second);
        Assert.Same(originalChain, source.Chain);
        Assert.Same(firstChain, Assert.Single(first.Rules).Chain);
        Assert.Same(secondChain, Assert.Single(second.Rules).Chain);
        Assert.NotSame(Assert.Single(first.Rules), Assert.Single(second.Rules));
    }

    [Fact]
    public void UnchangedForeignTemplatesDoNotReplaceRulesOrResetTheirCounters()
    {
        var adapter = new RecordingAdapter();
        var system = new IpTablesSystem(null, adapter);
        var current = new IpTablesRuleSet(4, system);
        var original = current.AddRule("-A INPUT -j ACCEPT");
        original.Counters = new PacketCounters(900, 13);
        var template = IpTablesRule.Parse("-A INPUT -j ACCEPT", null, new IpTablesChainSet(4));
        using var client = system.GetTableAdapter(4);
        for (var i = 0; i < 2; i++) original.Chain.Sync(client, new[] { template }, new DefaultRuleSync());
        Assert.Same(original, Assert.Single(original.Chain.Rules));
        Assert.Equal(new PacketCounters(900, 13), original.Counters);
        Assert.Null(template.System);
        Assert.DoesNotContain(adapter.Log, line => line.StartsWith("replace ") || line.StartsWith("add ") || line.StartsWith("remove "));
    }

    [Fact]
    public void ExplicitParserFamilyCannotMislabelRulesInAnotherChainSet()
    {
        var chains = new IpTablesChainSet(4);
        Assert.Throws<ArgumentException>(() => IpTablesRule.Parse("-A INPUT -s 2001:db8::1", null, chains, version: 6));
        Assert.Throws<ArgumentException>(() => IpTablesCommand.Parse("-A INPUT -s 2001:db8::1", null, chains, version: 6));
        Assert.Empty(chains);
    }

    [Fact]
    public void CommandParserInfersFamilyFromTheProvidedChainSet()
    {
        var chains = new IpTablesChainSet(6);
        var command = IpTablesCommand.Parse("-A INPUT -s 2001:db8::1 -j ACCEPT", null, chains);
        Assert.Equal(6, command.Rule.IpVersion);
        Assert.Empty(chains);
        Assert.Equal(4, IpTablesCommand.Parse("-A INPUT -j ACCEPT", null, null).Rule.IpVersion);
    }

    [Fact]
    public void AppendingCannotMoveRulesToAnotherFamilyOrModifyThemBeforeRejection()
    {
        var rule = IpTablesRule.Parse("-A INPUT -s 192.0.2.1 -j ACCEPT", null, new IpTablesChainSet(4));
        var before = rule.GetActionCommand();
        var destination = new IpTablesChainSet(6);
        Assert.Throws<ArgumentException>(() => rule.AppendToRule("-A OUTPUT -m hashlimit --hashlimit-name audit --hashlimit-upto 10/s", chains: destination, createChain: true));
        Assert.Throws<ArgumentException>(() => rule.AppendToRule("-m hashlimit --hashlimit-name audit --hashlimit-upto 10/s", version: 6));
        Assert.Equal(before, rule.GetActionCommand());
        Assert.Empty(destination);
    }

    [Fact]
    public void ParsedRulesUseTheResolvedChainOwnerForLaterEdits()
    {
        var sourceAdapter = new RecordingAdapter();
        var destinationAdapter = new RecordingAdapter();
        var sourceSystem = new IpTablesSystem(null, sourceAdapter);
        var destinationSystem = new IpTablesSystem(null, destinationAdapter);
        var chains = new IpTablesChainSet(4);
        var chain = chains.AddChain("INPUT", "filter", destinationSystem);
        var rule = IpTablesRule.Parse("-A INPUT -j ACCEPT", sourceSystem, chains);
        Assert.Same(chain, rule.Chain);
        Assert.Same(destinationSystem, rule.System);
        rule.AddRule();
        Assert.Empty(sourceAdapter.Log);
        Assert.Contains("add -A INPUT -j ACCEPT", destinationAdapter.Log);
    }

    [Fact]
    public void AppendingCannotRetargetAnExistingRuleToAnotherHost()
    {
        var (source, sourceAdapter) = Source();
        var originalChain = source.Chain;
        var destination = new IpTablesChainSet(4);
        var otherAdapter = new RecordingAdapter();
        destination.AddChain("OUTPUT", "filter", new IpTablesSystem(null, otherAdapter));
        Assert.Throws<IpTablesParserException>(() => source.AppendToRule("-A OUTPUT", chains: destination));
        Assert.Same(originalChain, source.Chain);
        Assert.Same(originalChain.System, source.System);
        Assert.Empty(sourceAdapter.Log);
        Assert.Empty(otherAdapter.Log);
    }

    [Fact]
    public void AppendingOnlyOptionsDoesNotImplicitlyRebindToTheProvidedChainSet()
    {
        var (source, _) = Source();
        var originalChain = source.Chain;
        var otherChains = new IpTablesChainSet(4);
        otherChains.AddChain("INPUT", "filter", new IpTablesSystem(null, new RecordingAdapter()));
        source.AppendToRule("-m comment --comment audit", chains: otherChains);
        Assert.Same(originalChain, source.Chain);
        Assert.Contains("--comment audit", source.GetActionCommand());
    }

    [Fact]
    public void AppendingAnExplicitTableKeepsTheOriginalNameAndOwner()
    {
        var (source, _) = Source();
        var chains = new IpTablesChainSet(4);
        var target = chains.AddChain("INPUT", "mangle", source.System);
        source.AppendToRule("-t mangle", chains: chains);
        Assert.Same(target, source.Chain);
        Assert.Same(target.System, source.System);
    }
}
