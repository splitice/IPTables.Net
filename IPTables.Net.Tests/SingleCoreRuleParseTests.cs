using System.Collections.Generic;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.DataTypes;
using IPTables.Net.Iptables.Modules.Core;

namespace IPTables.Net.Tests;

public class SingleCoreRuleParseTests
{
    public static IEnumerable<TheoryDataRow<string, string, int>> Options()
    {
        foreach (var version in new[] { 4, 6 })
        {
            var address = version == 4 ? "192.0.2.1/24" : "2001:db8::1/64";
            foreach (var (longOption, shortOption, value) in new[]
            {
                ("--protocol", "-p", "tcp"),
                ("--source", "-s", address),
                ("--destination", "-d", address),
                ("--in-interface", "-i", "eth0+"),
                ("--out-interface", "-o", "eth1"),
                ("--fragment", "-f", ""),
                ("--set-counters", "-c", "12 34")
            })
            foreach (var option in new[] { longOption, shortOption })
            foreach (var invert in new[] { "", "! " })
            {
                var suffix = value.Length == 0 ? "" : " " + value;
                yield return new($"-A INPUT {invert}{option}{suffix}", $"-A INPUT {invert}{shortOption}{suffix}", version);
            }
            foreach (var (option, expected) in new[]
            {
                ("--jump", "-j"), ("-j", "-j"), ("--goto", "-g"), ("-g", "-g")
            })
                yield return new($"-A INPUT {option} NEXT", $"-A INPUT {expected} NEXT", version);
        }
    }

    [Theory]
    [MemberData(nameof(Options))]
    public void OptionsNormalizeAliasesAndPreserveNegation(string input, string expected, int version)
    {
        var core = RuleParseAssert.RoundTrips(input, expected, version).GetModule<CoreModule>("core");
        var parts = expected.Substring("-A INPUT ".Length).Split(' ');
        var inverted = parts[0] == "!";
        var index = inverted ? 1 : 0;
        var value = parts.Length > index + 1 ? parts[index + 1] : null;
        switch (parts[index])
        {
            case "-p":
                Assert.Equal(new ValueOrNot<string>("tcp", inverted), core.Protocol);
                break;
            case "-s":
                Assert.Equal(new ValueOrNot<IpCidr>(IpCidr.Parse(value), inverted), core.Source);
                break;
            case "-d":
                Assert.Equal(new ValueOrNot<IpCidr>(IpCidr.Parse(value), inverted), core.Destination);
                break;
            case "-i":
                Assert.Equal(new ValueOrNot<string>("eth0+", inverted), core.InInterface);
                break;
            case "-o":
                Assert.Equal(new ValueOrNot<string>("eth1", inverted), core.OutInterface);
                break;
            case "-f":
                Assert.Equal(new ValueOrNot<bool>(true, inverted), core.Fragmented);
                break;
            case "-c":
                Assert.False(core.SetCounters.Null);
                Assert.Equal(inverted, core.SetCounters.Not);
                Assert.Equal(12u, core.SetCounters.Value.Packets);
                Assert.Equal(34u, core.SetCounters.Value.Bytes);
                break;
            case "-j":
                Assert.Equal("NEXT", core.Jump);
                Assert.Null(core.Goto);
                break;
            case "-g":
                Assert.Equal("NEXT", core.Goto);
                Assert.Null(core.Jump);
                break;
        }
    }

    public static IEnumerable<TheoryDataRow<string, int>> InvalidOptions()
    {
        foreach (var version in new[] { 4, 6 })
        {
            foreach (var option in new[]
            {
                "--protocol", "-p", "--source", "-s", "--destination", "-d",
                "--jump", "-j", "--goto", "-g", "--in-interface", "-i",
                "--out-interface", "-o", "--set-counters", "-c"
            })
                yield return new("-A INPUT " + option, version);

            foreach (var option in new[] { "--set-counters", "-c" })
                foreach (var value in new[] { "1", "bad 1", "1 bad", "-1 0", "0 -1", "18446744073709551616 0", "0 18446744073709551616" })
                    yield return new($"-A INPUT {option} {value}", version);

            foreach (var option in new[] { "--source", "-s", "--destination", "-d" })
                foreach (var address in new[]
                {
                    "bad", version == 4 ? "192.0.2.1/33" : "2001:db8::1/129",
                    version == 4 ? "2001:db8::1" : "192.0.2.1"
                })
                    yield return new($"-A INPUT {option} {address}", version);
        }
    }

    [Theory]
    [MemberData(nameof(InvalidOptions))]
    public void MissingAndMalformedCoreValuesAreRejected(string input, int version)
    {
        RuleParseAssert.Rejects(input, version);
    }

    [Theory]
    [InlineData("-A INPUT -d 1.2.3.4/16 -j DROP")]
    [InlineData("-A INPUT -i eth0 -j DROP")]
    [InlineData("-A INPUT -s 1.2.3.4 -j DROP")]
    [InlineData("-A INPUT -p udp -j DROP")]
    [InlineData("-A INPUT ! -f -j test")]
    [InlineData("-A INPUT -p tcp ! -s 192.0.2.0/24 -d 198.51.100.1 -i eth0 -o eth1 ! -f ! -c 0 4294967295 -g NEXT")]
    public void CombinedOptionsRoundTrip(string rule)
    {
        RuleParseAssert.RoundTrips(rule);
    }

    [Theory]
    [InlineData("-A INPUT -s   1.2.3.4   -j DROP")]
    [InlineData("-A INPUT -s 1.2.3.4 -j DROP ")]
    [InlineData(" -A INPUT -s 1.2.3.4 -j DROP")]
    [InlineData("  -A INPUT -s 1.2.3.4 -j DROP")]
    public void WhitespaceNormalizes(string rule)
    {
        RuleParseAssert.RoundTrips(rule, "-A INPUT -s 1.2.3.4 -j DROP");
    }

    [Fact]
    public void EmptyCoreAndNullTargetAssignmentsPreserveControlFlow()
    {
        var core = new CoreModule(4);
        Assert.Equal("", core.GetRuleString());
        core.Jump = "ACCEPT";
        core.Goto = null;
        Assert.Equal("-j ACCEPT", core.GetRuleString());
        core.Goto = "NEXT";
        core.Jump = null;
        Assert.Equal("-g NEXT", core.GetRuleString());
    }
}
