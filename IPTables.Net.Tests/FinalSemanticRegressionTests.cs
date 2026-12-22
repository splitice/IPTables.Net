using System.Collections.Generic;
using System.Linq;
using IPTables.Net.Exceptions;
using IPTables.Net.IpSet;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.DataTypes;
using IPTables.Net.Iptables.Helpers;
using IPTables.Net.Iptables.Modules.Core;
using IPTables.Net.Iptables.Modules.HashLimit;
using IPTables.Net.Iptables.Modules.Limit;
using IPTables.Net.Iptables.RuleGenerator;

namespace IPTables.Net.Tests;

public class FinalSemanticRegressionTests
{
    private static IpTablesRule Parse(string text) => IpTablesRule.Parse(text, null, new IpTablesChainSet(4));

    [Theory]
    [InlineData("minute", 10, 100)]
    [InlineData("hour", 10, 100)]
    [InlineData("day", 1, 10)]
    public void DistinctSlowPacketRatesDoNotCompareEqual(string unit, int first, int second)
    {
        foreach (var module in new[] { "limit", "hashlimit" })
        {
            var options = module == "limit" ? "--limit" : "--hashlimit-name audit --hashlimit-upto";
            var left = Parse($"-A INPUT -m {module} {options} {first}/{unit}");
            var right = Parse($"-A INPUT -m {module} {options} {second}/{unit}");
            Assert.False(left.Compare(right));
        }
    }

    [Theory]
    [InlineData(LimitUnit.Second)]
    [InlineData(LimitUnit.Minute)]
    [InlineData(LimitUnit.Hour)]
    [InlineData(LimitUnit.Day)]
    public void RateReductionIsOverflowSafeAndHashConsistent(LimitUnit unit)
    {
        var left = new HashLimitModule(4) { Unit = unit, LimitRate = 1 };
        var same = new HashLimitModule(4) { Unit = unit, LimitRate = 1 };
        var different = new HashLimitModule(4) { Unit = unit, LimitRate = 2 };
        Assert.Equal(left, same);
        Assert.Contains(same, new HashSet<HashLimitModule> { left });
        Assert.NotEqual(left, different);
        Assert.False(LimitModule.CompareRate(1, 2, unit));
    }

    [Fact]
    public void StatefulMatchOrderAffectsEqualityButTargetPlacementDoesNot()
    {
        var first = Parse("-A INPUT -m recent --set --name audit -m limit --limit 1/hour --limit-burst 1 -j ACCEPT");
        var reversed = Parse("-A INPUT -m limit --limit 1/hour --limit-burst 1 -m recent --set --name audit -j ACCEPT");
        var targetFirst = Parse("-A INPUT -j ACCEPT -m recent --set --name audit -m limit --limit 1/hour --limit-burst 1");
        Assert.False(first.Compare(reversed));
        Assert.False(reversed.Compare(first));
        Assert.True(first.Compare(targetFirst));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ConstructorEntriesBelongToTheNewSetWithoutChangingTheOriginal(bool bitmapOverload)
    {
        var old = IpSetSet.Parse("old hash:ip timeout 60", null);
        var original = new IpSetEntry(old, IpCidr.Parse("192.0.2.1")) { Timeout = 0 };
        var entries = new HashSet<IpSetEntry> { original };
        var copy = bitmapOverload
            ? new IpSetSet(old.Type, "new", 60, "inet", null, IpSetSyncMode.SetAndEntries, new PortOrRange(1, 65535), entries: entries)
            : new IpSetSet(old.Type, "new", 60, "inet", null, IpSetSyncMode.SetAndEntries, entries: entries);
        var copied = Assert.Single(copy.Entries);
        Assert.Same(copy, copied.Set);
        Assert.NotSame(original, copied);
        Assert.Equal("add new 192.0.2.1 timeout 0", Assert.Single(copy.GetEntryCommands()));
        Assert.Equal("add old 192.0.2.1 timeout 0", original.GetFullCommand());
    }

    [Fact]
    public void BucketNamesWithTheSameOldLengthPrefixKeepDistinctIdentity()
    {
        const string prefix = "audit-long-name-";
        var first = Parse($"-A INPUT -m hashlimit --hashlimit-name {prefix}first --hashlimit-upto 10/s");
        var second = Parse($"-A INPUT -m hashlimit --hashlimit-name {prefix}second --hashlimit-upto 10/s");
        Assert.False(first.Compare(second));
        Assert.Contains(prefix + "first", first.GetActionCommand());
        Assert.True(first.Compare(Parse(first.GetActionCommand())));
    }

    [Fact]
    public void ExplicitMatchTemplateKeepsTheCompleteInputTarget()
    {
        var output = new IpTablesRuleSet(4, null);
        var generator = new MultiportAggregator<string>("OUTPUT", "nat", _ => "group",
            r => RulePortHelper.ExtractPort(r, false), PortRangeHelpers.DestinationPortSetter, null, "audit",
            "-A OUTPUT -t nat -o lo -j LOG --log-prefix obsolete");
        generator.AddRule(Parse("-A OUTPUT -t nat -p tcp -m tcp --dport 80 -j DNAT --to-destination 127.0.0.1"));
        generator.Output(null, output);
        var rule = Assert.Single(output.Rules);
        Assert.Contains("--to-destination 127.0.0.1", rule.GetActionCommand());
        Assert.False(rule.HasModule("LOG"));
        Assert.Equal("lo", rule.GetModule<CoreModule>("core").OutInterface.Value);
        Assert.True(rule.Compare(Parse(rule.GetActionCommand())));
    }

    [Theory]
    [InlineData("-g TARGET", false, 2)]
    [InlineData("-j RETURN", false, 16)]
    [InlineData("-g TARGET", true, 16)]
    [InlineData("-j RETURN", true, 2)]
    public void ReturnSensitiveActionsStayInTheirOriginalChain(string action, bool inheritedFromTemplate, int count)
    {
        var output = new IpTablesRuleSet(4, null);
        var callbacks = 0;
        var generator = new MultiportAggregator<string>("OUTPUT", "filter", _ => "group",
            r => RulePortHelper.ExtractPort(r, false), PortRangeHelpers.DestinationPortSetter, (_, _) => callbacks++, "audit",
            inheritedFromTemplate ? "-A OUTPUT " + action : null);
        for (var i = 1; i <= count; i++)
            generator.AddRule(Parse($"-A OUTPUT -p tcp -m tcp --dport {i * 10} " + (inheritedFromTemplate ? "" : action)));
        generator.Output(null, output);
        Assert.Equal("OUTPUT", Assert.Single(output.Chains).Name);
        Assert.Equal(count == 16 ? 2 : 1, output.Rules.Count());
        Assert.Equal(output.Rules.Count(), callbacks);
        Assert.All(output.Rules, rule => Assert.Equal(action.StartsWith("-g") ? "TARGET" : "RETURN", rule.GetModule<CoreModule>("core").Target));
        Assert.Throws<IpTablesNetException>(() => generator.Output(null, output));
    }
}
