using System;
using System.Collections.Generic;
using System.Linq;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.DataTypes;
using IPTables.Net.Iptables.Modules.Comment;
using IPTables.Net.Iptables.Modules.Core;
using IPTables.Net.Iptables.Modules.Ct;
using IPTables.Net.Iptables.Modules.Multiport;
using IPTables.Net.Iptables.Modules.State;
using IPTables.Net.Iptables.Modules.Tcp;

namespace IPTables.Net.Tests;

public class RuleOwnershipTests
{
    [Fact]
    public void ModuleReferencesStayAttachedWhileOtherModulesAreReadAddedAndRemoved()
    {
        var rule = IpTablesRule.Parse("-A INPUT -j DROP", null, new IpTablesChainSet(4));
        var core = rule.GetModule<CoreModule>("core");
        var comment = rule.GetModuleOrLoad<CommentModule>("comment");
        Assert.Null(rule.GetModule<TcpModule>("tcp"));
        rule.GetModuleOrLoad<TcpModule>("tcp");
        Assert.True(rule.RemoveModule("tcp"));
        rule.AppendToRule("-p tcp");
        core.Jump = "ACCEPT";
        comment.CommentText = "retained";

        Assert.Same(core, rule.GetModule<CoreModule>("core"));
        Assert.Same(comment, rule.GetModuleOrLoad<CommentModule>("comment"));
        Assert.Equal("-A INPUT -p tcp -j ACCEPT -m comment --comment retained", rule.GetActionCommand());
    }

    [Fact]
    public void ClonesIsolateModuleRemovalAndReferencesObtainedBeforeCopying()
    {
        var source = IpTablesRule.Parse("-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT", null, new IpTablesChainSet(4));
        var originalCore = source.GetModule<CoreModule>("core");
        var clone = source.ShallowClone();

        Assert.True(clone.RemoveModule("tcp"));
        clone.GetModule<CoreModule>("core").Jump = "DROP";
        originalCore.Jump = "RETURN";

        Assert.Equal("-A INPUT -p tcp -j RETURN -m tcp --dport 443", source.GetActionCommand());
        Assert.Equal("-A INPUT -p tcp -j DROP", clone.GetActionCommand());
    }

    [Fact]
    public void ApplyingACommandOwnsItsCtEventLists()
    {
        var rules = new IpTablesRuleSet(4, null);
        var chain = rules.AddChain("PREROUTING", "raw");
        var command = IpTablesCommand.Parse("-t raw -A PREROUTING -j CT --ctevents new --expevents related", null, rules.Chains);
        rules.ApplyCommand(command);
        rules.ApplyCommand(command);

        var edited = chain.Rules[0].GetModule<CtTargetModule>("CT");
        edited.CtEvents.Add("destroy");
        edited.ExpEvents.Clear();

        Assert.Equal(new[] { "new" }, command.Rule.GetModule<CtTargetModule>("CT").CtEvents);
        var other = chain.Rules[1].GetModule<CtTargetModule>("CT");
        Assert.Equal(new[] { "new" }, other.CtEvents);
        Assert.Equal(new[] { "related" }, other.ExpEvents);
    }

    [Fact]
    public void ClonedMultiportsAndTcpFlagsHaveIndependentCollections()
    {
        var source = IpTablesRule.Parse("-A INPUT -p tcp -m tcp --tcp-flags SYN,ACK SYN -m multiport ! --dports 80,443", null, new IpTablesChainSet(4));
        var clone = source.ShallowClone();
        var ports = clone.GetModule<MultiportModule>("multiport").DestinationPorts;
        Assert.True(ports.Not);
        Assert.IsAssignableFrom<ICollection<PortOrRange>>(ports.Value).Clear();
        clone.GetModule<TcpModule>("tcp").TcpFlags.Value.MustHave.Add(TcpFlag.ACK);

        Assert.Equal(new[] { new PortOrRange(80), new PortOrRange(443) },
            source.GetModule<MultiportModule>("multiport").DestinationPorts.Value);
        Assert.Equal(new[] { TcpFlag.SYN }, source.GetModule<TcpModule>("tcp").TcpFlags.Value.MustHave);
    }

    [Fact]
    public void AppendingToAClonedPolyfillDoesNotEditItsTemplate()
    {
        var source = IpTablesRule.Parse("-A INPUT -m vendor-match --first value", null, new IpTablesChainSet(4));
        var clone = source.ShallowClone();
        clone.AppendToRule("-m vendor-match --second other");

        Assert.Equal("-A INPUT -m vendor-match --first value", source.GetActionCommand());
        Assert.Equal("-A INPUT -m vendor-match --first value --second other", clone.GetActionCommand());
    }

    [Fact]
    public void ClonedConnectionStatesAndSeparatelyParsedSynFlagsAreIndependent()
    {
        var chains = new IpTablesChainSet(4);
        var source = IpTablesRule.Parse("-A INPUT -m state --state NEW,ESTABLISHED", null, chains);
        var clone = source.ShallowClone();
        var states = clone.GetModule<StateModule>("state").State;
        Assert.IsAssignableFrom<ICollection<ConnectionState>>(states.States).Clear();
        Assert.Equal("-A INPUT -m state --state NEW,ESTABLISHED", source.GetActionCommand());

        var first = IpTablesRule.Parse("-A INPUT -p tcp -m tcp --syn", null, chains);
        var second = IpTablesRule.Parse("-A INPUT -p tcp -m tcp --syn", null, chains);
        first.GetModule<TcpModule>("tcp").TcpFlags.Value.MustHave.Add(TcpFlag.ACK);
        Assert.Equal(new[] { TcpFlag.SYN }, second.GetModule<TcpModule>("tcp").TcpFlags.Value.MustHave);
    }

    [Theory]
    [InlineData("CT", "-j CT --ctevents new,destroy --expevents related")]
    [InlineData("multiport", "-p tcp -m multiport ! --dports 80,443 --sports 1024:2048")]
    [InlineData("tcp", "-p tcp -m tcp ! --tcp-flags SYN,ACK SYN")]
    [InlineData("state", "-m state ! --state NEW,ESTABLISHED")]
    [InlineData("vendor-match", "-m vendor-match --first value --second other")]
    public void PopulatedModuleClonesRetainEqualityAndHashCodes(string name, string specification)
    {
        var source = IpTablesRule.Parse("-A INPUT " + specification, null, new IpTablesChainSet(4));
        var clone = source.ShallowClone();
        var originalModule = source.ModuleDataInternal[name];
        var clonedModule = clone.ModuleDataInternal[name];

        Assert.NotSame(originalModule, clonedModule);
        Assert.Equal(originalModule, clonedModule);
        Assert.Equal(originalModule.GetHashCode(), clonedModule.GetHashCode());
        Assert.Equal(source.GetActionCommand(), clone.GetActionCommand());
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void AddingForeignRulesUsesDestinationOwnershipAndPositions(bool throughChainSet, bool chainExists)
    {
        var sourceAdapter = new RecordingAdapter();
        var sourceSystem = new IpTablesSystem(null, sourceAdapter);
        var source = new IpTablesRuleSet(4, sourceSystem);
        source.AddRule("-A INPUT -j RETURN");
        var original = source.AddRule("-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT");
        original.Counters = new PacketCounters(900, 7);

        var destinationAdapter = new RecordingAdapter();
        var destinationSystem = new IpTablesSystem(null, destinationAdapter);
        var destination = new IpTablesRuleSet(4, destinationSystem);
        // A chain set has no default system; its existing chain determines ownership.
        if (chainExists) destination.AddChain("INPUT", "filter");
        if (throughChainSet) destination.Chains.AddRule(original);
        else destination.AddRule(original);

        var chain = destination.Chains.GetChain("INPUT", "filter");
        var stored = Assert.Single(chain.Rules);
        Assert.NotSame(original, stored);
        Assert.Same(chain, stored.Chain);
        Assert.Equal(1, chain.GetRulePosition(stored));
        Assert.Equal(original.Counters, stored.Counters);
        Assert.Same(throughChainSet && !chainExists ? sourceSystem : destinationSystem, stored.System);

        stored.DeleteRule();
        Assert.Empty(chain.Rules);
        Assert.Equal(2, original.Chain.Rules.Count);
        Assert.Contains(original, original.Chain.Rules);
        var adapter = throughChainSet && !chainExists ? sourceAdapter : destinationAdapter;
        Assert.Contains("remove filter/INPUT/1", adapter.Log);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AddingWrongFamilyFailsBeforeCreatingAnyChains(bool throughChainSet)
    {
        var rule = IpTablesRule.Parse("-A INPUT -s 2001:db8::1 -j ACCEPT", null, new IpTablesChainSet(6));
        var destination = new IpTablesRuleSet(4, null);

        Assert.Throws<ArgumentException>(() =>
        {
            if (throughChainSet) destination.Chains.AddRule(rule);
            else destination.AddRule(rule);
        });
        Assert.Empty(destination.Chains);
    }
}
