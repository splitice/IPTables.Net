using System;
using System.Collections.Generic;
using IPTables.Net.Iptables.DataTypes;
using IPTables.Net.Iptables.Modules;
using IPTables.Net.Iptables.Modules.IpSet;
using IPTables.Net.Iptables.Modules.Nfacct;

namespace IPTables.Net.Tests;

public class ExtensionModuleCoverageTests
{
    [Theory]
    [InlineData("bpf", false, "")]
    [InlineData("comment", false, "")]
    [InlineData("helper", false, "")]
    [InlineData("nfacct", false, "")]
    [InlineData("u32", false, "")]
    [InlineData("socket", false, "")]
    [InlineData("set", false, "")]
    [InlineData("SET", true, "")]
    [InlineData("LOG", true, "--log-level 4")]
    [InlineData("NFLOG", true, "")]
    [InlineData("NFQUEUE", true, "")]
    [InlineData("string", false, "--algo bm ")]
    [InlineData("vendor-extension", false, "")]
    public void DefaultModulesRenderOnlyTheirDefaults(string name, bool target, string expected)
    {
        var module = ModuleRegistry.Instance.GetModule(name, 4, target).Activator(4);
        Assert.Equal(expected, module.GetRuleString());
    }

    public static IEnumerable<TheoryDataRow<string, string>> NormalizedRules()
    {
        yield return new("-A INPUT -j LOG", "-A INPUT -j LOG --log-level 4");
        yield return new("-A INPUT -j NFLOG --nflog-group 0 --nflog-threshold 1", "-A INPUT -j NFLOG");
        yield return new("-A INPUT -j NFLOG --nflog-range 0", "-A INPUT -j NFLOG --nflog-range 0");
        yield return new("-A INPUT -j NFQUEUE --queue-num 0", "-A INPUT -j NFQUEUE");
        yield return new("-A INPUT -j NFQUEUE --queue-num 0 --queue-bypass", "-A INPUT -j NFQUEUE --queue-bypass");
        yield return new("-A INPUT -m set --match-set clients src ! --return-nomatch --update-counters --update-subcounters", "-A INPUT -m set --match-set clients src");
        yield return new("-A INPUT -j SET --add-set clients src --timeout 0", "-A INPUT -j SET --add-set clients src --timeout 0");
        yield return new("-A INPUT -j SET --add-set clients src --timeout -1", "-A INPUT -j SET --add-set clients src");
        yield return new("-A INPUT -m string --from 0 --to 0 --string text", "-A INPUT -m string --algo bm --to 0 --string text");
        yield return new("-A INPUT -m string --algo kmp ! --hex-string '|00 ff|'", "-A INPUT -m string --algo kmp ! --hex-string '|00ff|'");
        yield return new("-A INPUT -m unknown ! --vendor 'two words' value --flag", "-A INPUT -m unknown ! --vendor 'two words' value --flag");
        yield return new("-A INPUT -m unknown --flag --vendor value", "-A INPUT -m unknown --flag --vendor value");
    }

    [Theory]
    [MemberData(nameof(NormalizedRules))]
    public void ExplicitDefaultsAndExtensionValuesRoundTrip(string input, string expected)
    {
        RuleParseAssert.RoundTrips(input, expected);
    }

    public static IEnumerable<TheoryDataRow<string>> MissingValues()
    {
        foreach (var (prefix, options) in new[]
        {
            ("-m bpf", new[] { "--bytecode" }),
            ("-m comment", new[] { "--comment" }),
            ("-m helper", new[] { "--helper" }),
            ("-m nfacct", new[] { "--nfacct-name" }),
            ("-m u32", new[] { "--u32" }),
            ("-m string", new[] { "--algo", "--from", "--to", "--string", "--hex-string" }),
            ("-j LOG", new[] { "--log-prefix", "--log-level" }),
            ("-j NFLOG", new[] { "--nflog-prefix", "--nflog-group", "--nflog-range", "--nflog-threshold" }),
            ("-j NFQUEUE", new[] { "--queue-num" }),
            ("-m set", new[] { "--match-set", "--packets-eq", "--packets-lt", "--packets-gt", "--bytes-eq", "--bytes-lt", "--bytes-gt" }),
            ("-j SET", new[] { "--add-set", "--del-set", "--map-set", "--timeout" })
        })
            foreach (var option in options)
                yield return new("-A INPUT " + prefix + " " + option);
    }

    [Theory]
    [MemberData(nameof(MissingValues))]
    [InlineData("-A INPUT -m set --match-set clients")]
    [InlineData("-A INPUT -j SET --del-set clients")]
    [InlineData("-A INPUT -j SET --map-set clients")]
    [InlineData("-A INPUT -m string --from bad")]
    [InlineData("-A INPUT -m string --to bad")]
    [InlineData("-A INPUT -m u32 --u32 bad")]
    [InlineData("-A INPUT -j LOG --log-level bad")]
    [InlineData("-A INPUT -j NFLOG --nflog-group bad")]
    [InlineData("-A INPUT -j NFLOG --nflog-range bad")]
    [InlineData("-A INPUT -j NFLOG --nflog-threshold bad")]
    [InlineData("-A INPUT -j NFQUEUE --queue-num bad")]
    [InlineData("-A INPUT -j SET --timeout bad")]
    [InlineData("-A INPUT -m set --packets-eq bad")]
    [InlineData("-A INPUT -m set --packets-lt bad")]
    [InlineData("-A INPUT -m set --packets-gt bad")]
    [InlineData("-A INPUT -m set --bytes-eq bad")]
    [InlineData("-A INPUT -m set --bytes-lt bad")]
    [InlineData("-A INPUT -m set --bytes-gt bad")]
    public void MissingAndMalformedValuesIncludeRuleContext(string input)
    {
        RuleParseAssert.Rejects(input);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void InvalidProgrammaticCounterComparisonFails(bool packets)
    {
        var module = new SetMatchModule(4) { MatchSet = new ValueOrNot<string>("clients"), MatchSetFlags = "src" };
        if (packets) module.PacketsMatch = (SetMatchModule.MatchMode)99;
        else module.BytesMatch = (SetMatchModule.MatchMode)99;
        Assert.Throws<Exception>(() => module.GetRuleString());
    }

    [Fact]
    public void EmptyAccountingNameDoesNotEmitAnOption()
    {
        Assert.Equal("", new NfacctModule(4) { Name = "" }.GetRuleString());
    }
}
