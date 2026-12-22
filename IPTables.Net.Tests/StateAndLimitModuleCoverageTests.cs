using System;
using System.Collections.Generic;
using IPTables.Net.Exceptions;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.DataTypes;
using IPTables.Net.Iptables.Modules;
using IPTables.Net.Iptables.Modules.HashLimit;
using IPTables.Net.Iptables.Modules.Limit;
using IPTables.Net.Iptables.Modules.Mark;
using IPTables.Net.Iptables.Modules.Recent;
using IPTables.Net.Iptables.Modules.Statistic;

namespace IPTables.Net.Tests;

public class StateAndLimitModuleCoverageTests
{
    public static IEnumerable<TheoryDataRow<string, string>> OptionCases()
    {
        // Isolated options also exercise rendering without a preceding option.
        foreach (var option in new[] { "--name clients", "--mask 255.255.0.0", "--rdest", "--seconds 0", "--hitcount 0", "--reap", "--rttl" })
            yield return new("-A INPUT -m recent " + option, "-A INPUT -m recent " + option);
        yield return new("-A INPUT -m recent --name DEFAULT --rsource", "-A INPUT -m recent");
        foreach (var option in new[] { "--connlimit-mask 0", "--connlimit-daddr", "--connlimit-upto 0", "--connlimit-above 0" })
            yield return new("-A INPUT -m connlimit " + option, "-A INPUT -m connlimit " + option);
        yield return new("-A INPUT -m connlimit --connlimit-above 2 --connlimit-upto 1 --connlimit-mask 24 --connlimit-daddr",
            "-A INPUT -m connlimit --connlimit-upto 1 --connlimit-above 2 --connlimit-mask 24 --connlimit-daddr");
        yield return new("-A INPUT -m state ! --state ESTABLISHED,RELATED", "-A INPUT -m state ! --state ESTABLISHED,RELATED");
        foreach (var module in new[] { "mark", "connmark" })
            foreach (var invert in new[] { "", "! " })
                yield return new($"-A INPUT -m {module} {invert}--mark 0/0", $"-A INPUT -m {module} {invert}--mark 0x0/0x0");
        foreach (var target in new[] { "MARK", "CONNMARK" })
        {
            foreach (var pair in new[] {
                ("--and-mark 15", "--set-xmark 0x0/0xFFFFFFF0"),
                ("--or-mark 15", "--set-xmark 0xF/0xF"),
                ("--xor-mark 15", "--set-xmark 0xF/0x0"),
                ("--set-mark 15/240", "--set-xmark 0xF/0xFF"),
                ("--set-xmark 15/240", "--set-xmark 0xF/0xF0") })
                yield return new($"-A INPUT -j {target} {pair.Item1}", $"-A INPUT -j {target} {pair.Item2}");
        }
        foreach (var mode in new[] { "--save-mark", "--restore-mark" })
            yield return new("-A INPUT -j CONNMARK " + mode, "-A INPUT -j CONNMARK " + mode + " --ctmask 0xFFFFFFFF --nfmask 0xFFFFFFFF");
        yield return new("-A INPUT -j CONNMARK --save-mark --set-xmark 0x1", "-A INPUT -j CONNMARK --set-xmark 0x1");
        yield return new("-A INPUT -j CT --ctevents 'new, destroy' --expevents 'new, related'",
            "-A INPUT -j CT --ctevents new,destroy --expevents new,related");
        yield return new("-A INPUT -m statistic --mode nth --every 1", "-A INPUT -m statistic --mode nth --every 1 --packet 0");
        foreach (var probability in new[] { "0", "1" })
            yield return new("-A INPUT -m statistic --mode random --probability " + probability,
                "-A INPUT -m statistic --mode random --probability " + probability);
        yield return new("-A INPUT -m devgroup --src-group 0x0/0x0 --dst-group 0x0/0x0",
            "-A INPUT -m devgroup --src-group 0x0/0x0 --dst-group 0x0/0x0");
    }

    [Theory]
    [MemberData(nameof(OptionCases))]
    public void OptionsPreserveCanonicalTextAndModel(string input, string expected) => RuleParseAssert.RoundTrips(input, expected);

    public static IEnumerable<TheoryDataRow<string, string>> RateUnitAliases()
    {
        foreach (var group in new[] { new[] { "second", "sec", "s" }, new[] { "minute", "min", "m" }, new[] { "hour", "h" }, new[] { "day", "d" } })
            foreach (var alias in group)
                yield return new(alias, group[0]);
    }

    [Theory]
    [MemberData(nameof(RateUnitAliases))]
    public void RateUnitsNormalizeForBothLimitModules(string alias, string canonical)
    {
        RuleParseAssert.RoundTrips("-A INPUT -m limit --limit 2/" + alias,
            "-A INPUT -m limit --limit 2/" + canonical + " --limit-burst 5");
        RuleParseAssert.RoundTrips("-A INPUT -m hashlimit --hashlimit-name rates --hashlimit 2/" + alias + " --hashlimit-mode srcip",
            "-A INPUT -m hashlimit --hashlimit-name rates --hashlimit-upto 2/" + canonical +
            " --hashlimit-burst 5 --hashlimit-mode srcip --hashlimit-srcmask 32 --hashlimit-dstmask 32" +
            " --hashlimit-htable-size 65000 --hashlimit-htable-max 200000 --hashlimit-htable-expire 10000 --hashlimit-htable-gcinterval 1000");
    }

    [Theory]
    [InlineData("CT", true, "")]
    [InlineData("state", false, "")]
    [InlineData("connlimit", false, "")]
    [InlineData("CONNMARK", true, "")]
    [InlineData("connmark", false, "")]
    [InlineData("MARK", true, "")]
    [InlineData("mark", false, "--mark 0x0")]
    [InlineData("recent", false, "")]
    [InlineData("length", false, "")]
    [InlineData("devgroup", false, "")]
    [InlineData("limit", false, "--limit 3/hour --limit-burst 5")]
    [InlineData("statistic", false, "--mode random --probability 0")]
    public void DefaultModulesHaveExplicitRendering(string name, bool target, string expected)
    {
        var module = ModuleRegistry.Instance.GetModule(name, 4, target).Activator(4);
        Assert.Equal(expected, module.GetRuleString());
    }

    [Theory]
    [InlineData("limit", "--limit 2/week")]
    [InlineData("limit", "--limit 2/s/s")]
    [InlineData("hashlimit", "--hashlimit 2/week")]
    [InlineData("hashlimit", "--hashlimit 2/s/s")]
    [InlineData("statistic", "--mode unknown")]
    [InlineData("length", "--length invalid")]
    [InlineData("devgroup", "--src-group invalid")]
    [InlineData("devgroup", "--dst-group invalid")]
    [InlineData("connlimit", "--connlimit-mask invalid")]
    [InlineData("recent", "--mask invalid")]
    [InlineData("recent", "--seconds invalid")]
    [InlineData("recent", "--hitcount invalid")]
    public void InvalidValuesReportParserErrors(string module, string option)
    {
        RuleParseAssert.Rejects($"-A INPUT -m {module} {option}");
    }

    public static IEnumerable<TheoryDataRow<string>> MissingValues()
    {
        foreach (var pair in new[] {
            ("-j CT", new[] { "--helper", "--ctevents", "--expevents" }),
            ("-m state", new[] { "--state" }),
            ("-m connlimit", new[] { "--connlimit-upto", "--connlimit-above", "--connlimit-mask" }),
            ("-m connmark", new[] { "--mark" }),
            ("-m mark", new[] { "--mark" }),
            ("-m limit", new[] { "--limit", "--limit-burst" }),
            ("-m hashlimit", new[] { "--hashlimit", "--hashlimit-upto", "--hashlimit-above", "--hashlimit-burst", "--hashlimit-name", "--hashlimit-mode", "--hashlimit-srcmask", "--hashlimit-dstmask", "--hashlimit-htable-size", "--hashlimit-htable-max", "--hashlimit-htable-expire", "--hashlimit-htable-gcinterval" }),
            ("-m recent", new[] { "--name", "--seconds", "--hitcount", "--mask" }),
            ("-m statistic", new[] { "--mode", "--probability", "--every", "--packet" }),
            ("-m length", new[] { "--length" }),
            ("-m devgroup", new[] { "--src-group", "--dst-group" }),
            ("-j MARK", new[] { "--set-mark", "--set-xmark", "--and-mark", "--or-mark", "--xor-mark" }),
            ("-j CONNMARK", new[] { "--set-mark", "--set-xmark", "--and-mark", "--or-mark", "--xor-mark", "--ctmask", "--nfmask" }) })
            foreach (var option in pair.Item2)
                yield return new($"-A INPUT {pair.Item1} {option}");
    }

    [Theory]
    [MemberData(nameof(MissingValues))]
    public void ValueOptionsRejectMissingArguments(string input) => RuleParseAssert.Rejects(input);

    [Fact]
    public void ProgrammaticInvalidModesAndUnitsFailDuringGeneration()
    {
        Assert.Throws<IpTablesNetException>(() => new LimitModule(4) { Unit = (LimitUnit)999 }.GetRuleString());
        Assert.Throws<IpTablesNetException>(() => new HashLimitModule(4) { Name = "rates", Unit = (LimitUnit)999 }.GetRuleString());
        Assert.Throws<ArgumentException>(() => new StatisticModule(4) { Mode = (StatisticModule.Modes)999 }.GetRuleString());
        Assert.Equal(0u, LimitModule.LimitScaleFactor((LimitUnit)999));
        Assert.Equal(0u, HashLimitModule.LimitScaleFactor((LimitUnit)999));
    }

    [Theory]
    [InlineData(LimitUnit.Second, 1u)]
    [InlineData(LimitUnit.Minute, 60u)]
    [InlineData(LimitUnit.Hour, 3600u)]
    [InlineData(LimitUnit.Day, 86400u)]
    public void RateScaleFactorsMatchSecondsPerUnit(LimitUnit unit, uint seconds)
    {
        Assert.Equal(seconds, LimitModule.LimitScaleFactor(unit));
        Assert.Equal(seconds, HashLimitModule.LimitScaleFactor(unit));
    }

    [Fact]
    public void ClearingTheDefaultMarkRemovesTheMatchOption()
    {
        var module = new MarkMatchModule(4) { Mark = default };
        Assert.Equal("", module.GetRuleString());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("DEFAULT")]
    public void RecentDefaultNamesAreOmitted(string name) => Assert.Equal("", new RecentModule(4) { Name = name }.GetRuleString());

    [Theory]
    [InlineData(4, 32)]
    [InlineData(6, 128)]
    public void HashLimitNameTruncationAndFamilyDefaultsAreExplicit(int version, int mask)
    {
        var input = "-A INPUT -m hashlimit --hashlimit-name abcdefghijklmnop --hashlimit 7 --hashlimit-mode srcip";
        var expected = $"-A INPUT -m hashlimit --hashlimit-name abcdefghijklmno --hashlimit-upto 7/hour --hashlimit-burst 5 --hashlimit-mode srcip --hashlimit-srcmask {mask} --hashlimit-dstmask {mask} --hashlimit-htable-size 65000 --hashlimit-htable-max 200000 --hashlimit-htable-expire 10000 --hashlimit-htable-gcinterval 1000";
        var module = RuleParseAssert.RoundTrips(input, expected, version).GetModule<HashLimitModule>("hashlimit");
        Assert.Equal("abcdefghijklmno", module.Name);
        Assert.Equal(mask, module.SrcMask);
        Assert.Equal(mask, module.DstMask);
    }
}
