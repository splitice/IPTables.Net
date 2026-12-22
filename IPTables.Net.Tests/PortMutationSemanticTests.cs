using System;
using System.Collections.Generic;
using System.Linq;
using IPTables.Net.Exceptions;
using IPTables.Net.IpSet;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.DataTypes;
using IPTables.Net.Iptables.Helpers;
using IPTables.Net.Iptables.Modules.Core;
using IPTables.Net.Iptables.Modules.Multiport;
using IPTables.Net.Iptables.Modules.Tcp;
using IPTables.Net.Iptables.RuleGenerator;

namespace IPTables.Net.Tests;

public class PortMutationSemanticTests
{
    private static IpTablesRule Parse(string text) => IpTablesRule.Parse(text, null, new IpTablesChainSet(4));

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ReplacementClearsCompetingSelectedPortsAndKeepsOtherConditions(bool source)
    {
        var rule = Parse("-A INPUT -p tcp -m tcp --sport 123 --dport 80 --syn -j ACCEPT");
        var ports = new List<PortOrRange> { new(443), new(8080) };
        if (source) PortRangeHelpers.SourcePortSetter(rule, ports);
        else PortRangeHelpers.DestinationPortSetter(rule, ports);
        var tcp = rule.GetModule<TcpModule>("tcp");
        Assert.True((source ? tcp.SourcePort : tcp.DestinationPort).Null);
        Assert.Equal(new PortOrRange(source ? 80u : 123u), (source ? tcp.DestinationPort : tcp.SourcePort).Value);
        Assert.False(tcp.TcpFlags.Null);
        ports.Clear();
        var multiport = rule.GetModule<MultiportModule>("multiport");
        Assert.Equal(2, (source ? multiport.SourcePorts : multiport.DestinationPorts).Value.Count());
        if (source) PortRangeHelpers.SourcePortSetter(rule, new() { new(53) });
        else PortRangeHelpers.DestinationPortSetter(rule, new() { new(53) });
        Assert.Equal(new PortOrRange(53), RulePortHelper.ExtractPort(rule, source));
        Assert.True((source ? tcp.SourcePort : tcp.DestinationPort).Null);
    }

    [Theory]
    [InlineData("-A INPUT -p icmp -j ACCEPT", 1)]
    [InlineData("-A INPUT -p tcp -m tcp --dport 80", 0)]
    [InlineData("-A INPUT -p tcp -m tcp --dport 80", 16)]
    [InlineData("-A INPUT -p tcp -m multiport --ports 80", 1)]
    public void InvalidReplacementIsRejectedBeforeMutation(string input, int count)
    {
        var rule = Parse(input);
        var before = rule.GetActionCommand();
        Assert.ThrowsAny<ArgumentException>(() => PortRangeHelpers.DestinationPortSetter(rule,
            Enumerable.Range(1, count).Select(i => new PortOrRange((uint)i)).ToList()));
        Assert.Equal(before, rule.GetActionCommand());
    }

    [Fact]
    public void ConflictingPortSetReuseLeavesBothRuleAndRegisteredSetIntact()
    {
        var sets = new IpSetSets(null);
        var first = Parse("-A INPUT -p tcp -m tcp --dport 7 -j ACCEPT");
        PortRangeHelpers.DestinationPortIpSetter(first, new() { new(80) }, "ports", sets);
        Assert.False(first.HasModule("tcp"));
        var second = Parse("-A INPUT -p tcp -m tcp --dport 9 -j DROP");
        var before = second.GetActionCommand();
        Assert.Throws<ArgumentException>(() => PortRangeHelpers.DestinationPortIpSetter(second, new() { new(443) }, "ports", sets));
        Assert.Equal(before, second.GetActionCommand());
        Assert.Equal(80, Assert.Single(Assert.Single(sets.Sets).Entries).Port);
    }

    [Fact]
    public void PortSetCannotReplaceAnExistingAddressAcl()
    {
        var sets = new IpSetSets(null);
        var rule = Parse("-A INPUT -p tcp -m set --match-set allowed src -j ACCEPT");
        var before = rule.GetActionCommand();
        Assert.Throws<ArgumentException>(() => PortRangeHelpers.DestinationPortIpSetter(rule, new() { new(443) }, "ports", sets));
        Assert.Empty(sets.Sets);
        Assert.Equal(before, rule.GetActionCommand());
    }

    [Theory]
    [InlineData(2)]
    [InlineData(16)]
    public void DefaultAggregationPreservesCommonMatchesAndDoesNotMutateInputs(int count)
    {
        var system = new IpTablesSystem(new ScriptedSystem(), new RecordingAdapter());
        var output = new IpTablesRuleSet(4, system);
        var inputs = Enumerable.Range(1, count).Select(i => Parse($"-A INPUT -p tcp -s 192.0.2.1 -i eth0 -m tcp --sport 123 --dport {i * 10} --syn -m conntrack --ctstate NEW -j LOG --log-prefix audit")).ToList();
        var before = inputs.Select(r => r.GetActionCommand()).ToList();
        var callbacks = 0;
        var gen = new MultiportAggregator<string>("INPUT", "filter", _ => "a",
            r => RulePortHelper.ExtractPort(r, false), PortRangeHelpers.DestinationPortSetter,
            (_, _) => callbacks++, "test");
        inputs.ForEach(gen.AddRule);
        gen.Output(system, output);
        Assert.Equal(before, inputs.Select(r => r.GetActionCommand()));
        Assert.Equal(1, callbacks);
        Assert.All(output.Rules, rule =>
        {
            Assert.Equal("192.0.2.1", rule.GetModule<CoreModule>("core").Source.Value.ToString());
            Assert.Equal("eth0", rule.GetModule<CoreModule>("core").InInterface.Value);
            if (rule.GetModule<CoreModule>("core").Target == "LOG")
            {
                var tcp = rule.GetModule<TcpModule>("tcp");
                Assert.Equal(new PortOrRange(123), tcp.SourcePort.Value);
                Assert.False(tcp.TcpFlags.Null);
                Assert.True(rule.HasModule("conntrack"));
                Assert.True(rule.HasModule("LOG"));
            }
            else
            {
                Assert.False(rule.HasModule("LOG"));
                Assert.False(rule.HasModule("multiport"));
                Assert.False(rule.HasModule("tcp"));
                Assert.False(rule.HasModule("conntrack"));
            }
        });
        var leaves = output.Rules.Where(r => r.GetModule<CoreModule>("core").Target == "LOG");
        Assert.Equal(Enumerable.Range(1, count).Select(i => (uint)(i * 10)),
            leaves.SelectMany(r => r.HasModule("multiport")
                ? r.GetModule<MultiportModule>("multiport").DestinationPorts.Value
                : new[] { r.GetModule<TcpModule>("tcp").DestinationPort.Value }).Select(p => p.LowerPort));
    }

    [Theory]
    [InlineData("-A INPUT -p tcp -s 192.0.2.2 -m tcp --dport 81 -j ACCEPT")]
    [InlineData("-A INPUT -p tcp -s 192.0.2.1 -m tcp ! --dport 81 -j ACCEPT")]
    [InlineData("-A INPUT -p tcp -s 192.0.2.1 -m multiport --dports 81,443 -j ACCEPT")]
    [InlineData("-A INPUT -p tcp -s 192.0.2.1 -m tcp --dport 81 -j DROP")]
    public void InvalidLaterGroupDoesNotLeavePartialOutput(string invalid)
    {
        var system = new IpTablesSystem(new ScriptedSystem(), new RecordingAdapter());
        var output = new IpTablesRuleSet(4, system);
        var callbacks = 0;
        var gen = new MultiportAggregator<string>("INPUT", "filter", null,
            r => RulePortHelper.ExtractPort(r, false), (r, p) => { callbacks++; PortRangeHelpers.DestinationPortSetter(r, p); }, null, "test");
        gen.AddRule(Parse("-A INPUT -p tcp -s 192.0.2.1 -m tcp --dport 80 -j ACCEPT"), "valid");
        gen.AddRule(Parse("-A INPUT -p tcp -s 192.0.2.1 -m tcp --dport 80 -j ACCEPT"), "bad");
        gen.AddRule(Parse(invalid), "bad");
        Assert.Throws<IpTablesNetException>(() => gen.Output(system, output));
        Assert.Empty(output.Chains);
        Assert.Equal(0, callbacks);
    }

    [Fact]
    public void InlineAggregationInvokesJumpSetterOnce()
    {
        var output = new IpTablesRuleSet(4, null);
        var calls = 0;
        var gen = new MultiportAggregator<string>("INPUT", "filter", _ => "one",
            r => RulePortHelper.ExtractPort(r, false), PortRangeHelpers.DestinationPortSetter, (_, _) => calls++, "test");
        gen.AddRule(Parse("-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT"));
        gen.AddRule(Parse("-A INPUT -p tcp -m tcp --dport 81 -j ACCEPT"));
        gen.Output(null, output);
        Assert.Single(output.Rules);
        Assert.Equal(1, calls);
    }

    [Fact]
    public void AggregationRejectsIndependentProbabilisticState()
    {
        var output = new IpTablesRuleSet(4, null);
        var gen = new MultiportAggregator<string>("INPUT", "filter", _ => "one",
            r => RulePortHelper.ExtractPort(r, false), PortRangeHelpers.DestinationPortSetter, null, "test");
        foreach (var port in new[] { 80, 443 })
            gen.AddRule(Parse($"-A INPUT -p tcp -m tcp --dport {port} -m statistic --mode random --probability 0.5 -j ACCEPT"));
        Assert.Throws<IpTablesNetException>(() => gen.Output(null, output));
        Assert.Empty(output.Chains);
    }

    [Fact]
    public void PortReplacementAndSingleInputAggregationPreserveStatefulMatchOrder()
    {
        var input = Parse("-A INPUT -p tcp -m tcp --dport 80 -m recent --set --name seen -j ACCEPT");
        PortRangeHelpers.DestinationPortSetter(input, new() { new(80), new(443) });
        var text = input.GetActionCommand();
        Assert.True(text.IndexOf("--dports", StringComparison.Ordinal) < text.IndexOf("-m recent", StringComparison.Ordinal));
        var output = new IpTablesRuleSet(4, null);
        var gen = new MultiportAggregator<string>("INPUT", "filter", _ => "one",
            r => RulePortHelper.ExtractPort(r, false), PortRangeHelpers.DestinationPortSetter, null, "test");
        gen.AddRule(Parse("-A INPUT -p tcp -m tcp --dport 80 -m recent --set --name seen -j ACCEPT"));
        gen.Output(null, output);
        text = Assert.Single(output.Rules).GetActionCommand();
        Assert.True(text.IndexOf("--dport", StringComparison.Ordinal) < text.IndexOf("-m recent", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public void OppositePortModuleDoesNotMoveASelectedMatchAcrossStatefulChecks(int count)
    {
        var rule = Parse("-A INPUT -p tcp -m tcp --sport 123 -m recent --set --name seen -m multiport --dports 80");
        PortRangeHelpers.DestinationPortSetter(rule, Enumerable.Range(1, count).Select(i => new PortOrRange((uint)(i * 100))).ToList());
        var text = rule.GetActionCommand();
        Assert.True(text.IndexOf("--sport", StringComparison.Ordinal) < text.IndexOf("-m recent", StringComparison.Ordinal));
        Assert.True(text.IndexOf("--dports", StringComparison.Ordinal) > text.IndexOf("-m recent", StringComparison.Ordinal));
    }

    [Fact]
    public void TwoDirectionalMultiportListsAreRejectedBeforeMutation()
    {
        var rule = Parse("-A INPUT -p tcp -m multiport --sports 80,443 -j ACCEPT");
        var before = rule.GetActionCommand();
        Assert.Throws<ArgumentException>(() => PortRangeHelpers.DestinationPortSetter(rule, new() { new(8080), new(8443) }));
        Assert.Equal(before, rule.GetActionCommand());
    }

    [Fact]
    public void UnrelatedEmptyModulesDoNotShiftPortReplacementPastAccounting()
    {
        var rule = Parse("-A INPUT -p tcp -m tcp -m recent --set --name seen -m multiport --dports 80 -m nfacct --nfacct-name count");
        PortRangeHelpers.DestinationPortSetter(rule, new() { new(443), new(8080) });
        var text = rule.GetActionCommand();
        Assert.True(text.IndexOf("--dports", StringComparison.Ordinal) > text.IndexOf("-m recent", StringComparison.Ordinal));
        Assert.True(text.IndexOf("--dports", StringComparison.Ordinal) < text.IndexOf("-m nfacct", StringComparison.Ordinal));
    }

    [Fact]
    public void ExplicitTemplateTargetIsRetainedWhenInputsDoNotSpecifyOne()
    {
        var output = new IpTablesRuleSet(4, null);
        var gen = new MultiportAggregator<string>("INPUT", "filter", _ => "one",
            r => RulePortHelper.ExtractPort(r, false), PortRangeHelpers.DestinationPortSetter, null, "test",
            "-A INPUT -p tcp -j ACCEPT");
        gen.AddRule(Parse("-A INPUT -p tcp -m tcp --dport 80"));
        gen.Output(null, output);
        Assert.Equal("ACCEPT", Assert.Single(output.Rules).GetModule<CoreModule>("core").Target);
    }

    [Fact]
    public void TemplateChainIsNotRegisteredInDestination()
    {
        var output = new IpTablesRuleSet(4, null);
        var gen = new MultiportAggregator<string>("FORWARD", "filter", _ => "one",
            r => RulePortHelper.ExtractPort(r, false), PortRangeHelpers.DestinationPortSetter, null, "test",
            "-A INPUT -p tcp -j ACCEPT");
        gen.AddRule(Parse("-A INPUT -p tcp -m tcp --dport 80"));
        gen.Output(null, output);
        Assert.Equal("FORWARD", Assert.Single(output.Chains).Name);
    }

    [Fact]
    public void OverlappingNonterminatingActionsAreRejectedWithoutOutput()
    {
        var output = new IpTablesRuleSet(4, null);
        var gen = new MultiportAggregator<string>("INPUT", "filter", _ => "one",
            r => RulePortHelper.ExtractPort(r, false), PortRangeHelpers.DestinationPortSetter, null, "test");
        foreach (var port in new[] { "80:90", "85:95" })
            gen.AddRule(Parse($"-A INPUT -p tcp -m tcp --dport {port} -j MARK --xor-mark 1"));
        Assert.Throws<IpTablesNetException>(() => gen.Output(null, output));
        Assert.Empty(output.Chains);
    }
}
