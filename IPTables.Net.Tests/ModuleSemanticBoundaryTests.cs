using System.Collections.Generic;
using IPTables.Net.Exceptions;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.DataTypes;
using IPTables.Net.Iptables.Modules.Connmark;
using IPTables.Net.Iptables.Modules.HashLimit;
using IPTables.Net.Iptables.Modules.Limit;
using IPTables.Net.Iptables.Modules.Log;

namespace IPTables.Net.Tests;

public class ModuleSemanticBoundaryTests
{
    private static IpTablesRule Rate(string options) => IpTablesRule.Parse(
        "-A INPUT -m hashlimit --hashlimit-name boundary " + options, null, new IpTablesChainSet(4));

    [Theory]
    [InlineData("--hashlimit-upto", "--hashlimit-upto")]
    [InlineData("--hashlimit-above", "--hashlimit-above")]
    [InlineData("! --hashlimit-upto", "--hashlimit-above")]
    [InlineData("! --hashlimit-above", "--hashlimit-upto")]
    public void ByteRatesKeepTheirPolarityAndInversion(string input, string expected)
    {
        var rule = Rate(input + " 5kb/s --hashlimit-burst 10kb");
        var text = rule.GetActionCommand();
        Assert.Contains(expected + " 5kb/second", text);
        Assert.True(rule.Compare(IpTablesRule.Parse(text, null, new IpTablesChainSet(4))));
    }

    [Theory]
    [InlineData("5kb", "1mb", "1025kb")]
    [InlineData("100b", "200b", "288b")]
    [InlineData("1mb", "2mb", "2mb")]
    public void BurstUnitsAndOptionOrderHaveTheSameKernelMeaning(string rate, string burst, string expectedBurst)
    {
        var first = Rate($"--hashlimit-above {rate}/s --hashlimit-burst {burst}");
        var second = Rate($"--hashlimit-burst {burst} --hashlimit-above {rate}/s");
        Assert.True(first.Compare(second));
        Assert.Contains("--hashlimit-burst " + expectedBurst + " ", first.GetActionCommand());
        var saved = IpTablesRule.Parse("-A INPUT -m hashlimit " + first.GetModule<HashLimitModule>("hashlimit").GetRuleString(),
            null, new IpTablesChainSet(4));
        Assert.True(first.Compare(saved));
    }

    [Fact]
    public void EquivalentByteScalesShareEqualityAndHashing()
    {
        var first = Rate("--hashlimit-above 5kb/s --hashlimit-burst 10kb").GetModule<HashLimitModule>("hashlimit");
        var second = Rate("--hashlimit-above 5120b/s --hashlimit-burst 10240b").GetModule<HashLimitModule>("hashlimit");
        Assert.Equal(first, second);
        Assert.Contains(second, new HashSet<HashLimitModule> { first });
    }

    [Theory]
    [InlineData("5kb")]
    [InlineData("1b")]
    public void ByteRateWithoutExplicitBurstDoesNotInventAnAllowance(string rate)
    {
        var rule = Rate("--hashlimit-above " + rate + "/s");
        Assert.DoesNotContain("--hashlimit-burst", rule.GetActionCommand());
        Assert.True(rule.Compare(IpTablesRule.Parse(rule.GetActionCommand(), null, new IpTablesChainSet(4))));
    }

    [Fact]
    public void PacketRatesUseTheSameReducedValueForEqualityAndHashing()
    {
        var first = new LimitModule(4) { LimitRate = 3333, Unit = LimitUnit.Second };
        var second = new LimitModule(4) { LimitRate = 3000, Unit = LimitUnit.Second };
        Assert.Equal(first, second);
        Assert.Contains(second, new HashSet<LimitModule> { first });
        var hashFirst = Rate("--hashlimit-above 9999/s").GetModule<HashLimitModule>("hashlimit");
        var hashSecond = Rate("--hashlimit-above 10000/s").GetModule<HashLimitModule>("hashlimit");
        Assert.Equal(hashFirst, hashSecond);
        Assert.Contains(hashSecond, new HashSet<HashLimitModule> { hashFirst });
    }

    [Theory]
    [InlineData("hello world|20|foo", "hello world|20|foo")]
    [InlineData("hello |20 21| world", "hello |2021| world")]
    [InlineData(@"foo\| bar", @"foo\\| bar")]
    [InlineData(@"foo\| bar |20 21| tail", @"foo\\| bar |2021| tail")]
    public void HexPatternsPreserveLiteralSpacesOutsideHexBlocks(string input, string expected)
    {
        RuleParseAssert.RoundTrips("-A INPUT -m string --algo bm --hex-string '" + input + "'",
            "-A INPUT -m string --algo bm --hex-string '" + expected + "'");
    }

    [Fact]
    public void ExplicitZeroEndpointAndSwitchingToPlainNotationArePreserved()
    {
        RuleParseAssert.RoundTrips("-A INPUT -m string --algo bm --to 0 --string A");
        var rule = IpTablesRule.Parse("-A INPUT -m string --algo bm --hex-string '|41|'", null, new IpTablesChainSet(4));
        rule.AppendToRule("-m string --string '|42|'");
        Assert.Equal("-A INPUT -m string --algo bm --string '|42|'", rule.GetActionCommand());
    }

    [Fact]
    public void ImplicitLogSeverityMatchesExplicitWarning()
    {
        var chains = new IpTablesChainSet(4);
        var implicitRule = IpTablesRule.Parse("-A INPUT -j LOG", null, chains);
        var warning = IpTablesRule.Parse("-A INPUT -j LOG --log-level 4", null, chains);
        Assert.True(implicitRule.Compare(warning));
        Assert.Equal(4, implicitRule.GetModule<LogModule>("LOG").LogLevel);
    }

    [Theory]
    [InlineData("--packets-eq")]
    [InlineData("--packets-lt")]
    [InlineData("--packets-gt")]
    [InlineData("! --packets-eq")]
    [InlineData("--bytes-eq")]
    [InlineData("--bytes-lt")]
    [InlineData("--bytes-gt")]
    [InlineData("! --bytes-eq")]
    public void SetCounterThresholdsRetainFullUnsigned64BitValues(string option)
    {
        RuleParseAssert.RoundTrips("-A INPUT -m set --match-set clients src " + option + " 18446744073709551615");
    }

    [Theory]
    [InlineData("--restore-mark")]
    [InlineData("--save-mark")]
    public void ProgrammaticMarkSettersSwitchAwayFromCopyModes(string previousMode)
    {
        var chains = new IpTablesChainSet(4);
        var rule = IpTablesRule.Parse("-A INPUT -j CONNMARK " + previousMode + " --ctmask 15 --nfmask 240", null, chains);
        var module = rule.GetModule<ConnmarkTargetModule>("CONNMARK");
        module.SetXMark(1);
        Assert.Equal("-A INPUT -j CONNMARK --set-xmark 0x1", rule.GetActionCommand());
        Assert.True(rule.Compare(IpTablesRule.Parse(rule.GetActionCommand(), null, chains)));
        module.SetMark(15, 240);
        Assert.Equal("-A INPUT -j CONNMARK --set-xmark 0xF/0xFF", rule.GetActionCommand());
    }

    [Fact]
    public void ScopedIpv6AddressesRetainDistinctSortedIdentity()
    {
        var first = IpCidr.Parse("fe80::1%1");
        var second = IpCidr.Parse("fe80::1%2");
        Assert.NotEqual(first, second);
        Assert.True(first.CompareTo(second) < 0);
        Assert.Equal(2, new SortedSet<IpCidr> { first, second }.Count);
    }
}
