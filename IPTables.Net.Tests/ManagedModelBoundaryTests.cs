using System;
using System.Collections.Generic;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.DataTypes;
using IPTables.Net.Iptables.Helpers;
using IPTables.Net.Iptables.Modules.Core;
using IPTables.Net.Iptables.Modules.Polyfill;
using IPTables.Net.Iptables.U32;
using IPTables.Net.Supporting;

namespace IPTables.Net.Tests;

public class ManagedModelBoundaryTests
{
    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("&")]
    [InlineData("&&")]
    [InlineData("0")]
    [InlineData("0=")]
    [InlineData("0=1&&")]
    [InlineData("0=1&")]
    [InlineData("0=1&&0")]
    [InlineData("0=1,2,")]
    [InlineData("0=1:bad")]
    [InlineData("0=1 2=3")]
    public void IncompleteU32ExpressionsFailDuringParsing(string expression)
    {
        Assert.Throws<FormatException>(() => U32Expression.Parse(expression));
    }

    [Theory]
    [InlineData("0=1")]
    [InlineData("6&0xff=6&&0>>22&0x3c@12&0xffff=80,443")]
    [InlineData("0\t=\t1\n&& 4 = 2:3")]
    public void IndependentU32ExpressionsWorkAsHashedValues(string expression)
    {
        var first = U32Expression.Parse(expression);
        var second = U32Expression.Parse(first.ToString());
        Assert.True(first.Equals(second));
        Assert.False(first.Equals(null));
        Assert.Equal(first.GetHashCode(), second.GetHashCode());
        Assert.Contains(second, new HashSet<U32Expression> { first });
    }

    [Theory]
    [InlineData("a", "a b")]
    [InlineData("a b", "b a")]
    [InlineData("a", "a a")]
    public void UnknownExtensionArgumentsCompareAsCompleteOrderedSequences(string left, string right)
    {
        var chains = new IpTablesChainSet(4);
        var first = IpTablesRule.Parse("-A INPUT -m vendor --value " + left, null, chains);
        var second = IpTablesRule.Parse("-A INPUT -m vendor --value " + right, null, chains);
        Assert.False(first.Compare(second));
        Assert.False(second.Compare(first));
        var identical = IpTablesRule.Parse(first.GetActionCommand(), null, chains);
        var module = first.GetModule<PolyfillModule>("vendor");
        Assert.Contains(identical.GetModule<PolyfillModule>("vendor"), new HashSet<PolyfillModule> { module });
    }

    [Fact]
    public void EmptyUnknownArgumentsAndFollowingNegationSurviveRoundTrip()
    {
        const string command = "-A INPUT -m vendor --value '' ! --other x";
        RuleParseAssert.RoundTrips(command);
        var positive = IpTablesRule.Parse(command.Replace("! ", ""), null, new IpTablesChainSet(4));
        var negative = IpTablesRule.Parse(command, null, new IpTablesChainSet(4));
        Assert.False(positive.Compare(negative));
    }

    [Theory]
    [InlineData("-A INPUT -m vendor --value '!'")]
    [InlineData("-A INPUT -m vendor --value '!' --other x")]
    [InlineData("-A INPUT -m vendor --value '!' ! --other x")]
    public void LiteralBangValuesStayDistinctFromFollowingOptionNegation(string command)
    {
        RuleParseAssert.RoundTrips(command);
    }

    [Theory]
    [InlineData("one\ttwo")]
    [InlineData("one\ntwo")]
    [InlineData("one\rtwo")]
    [InlineData("one\vtwo")]
    [InlineData("one\ftwo")]
    [InlineData("one\u00a0two")]
    [InlineData("")]
    public void EscapedArgumentsPreserveAllWhitespaceAndEmptyValues(string value)
    {
        var escaped = ShellHelper.EscapeArguments(value);
        Assert.Equal(value, Assert.Single(ArgumentHelper.SplitArguments(escaped)));
        var command = "-A INPUT -m comment --comment " + escaped;
        RuleParseAssert.RoundTrips(command);
    }

    [Fact]
    public void EmptyStringValuesAreDistinctFromValuelessFlags()
    {
        Assert.Equal("--value ''", new ValueOrNot<string>("").ToOption("--value"));
        Assert.Equal("--flag", new ValueOrNot<bool>(true).ToOption("--flag", ""));
    }

    [Theory]
    [InlineData("4294967296", "5000000000")]
    [InlineData("18446744073709551615", "18446744073709551615")]
    public void ExplicitCountersRetainUnsigned64BitValues(string packets, string bytes)
    {
        var text = $"-A INPUT -c {packets} {bytes} -j ACCEPT";
        var rule = IpTablesRule.Parse(text, null, new IpTablesChainSet(4));
        var counters = rule.GetModule<CoreModule>("core").SetCounters.Value;
        Assert.Equal(ulong.Parse(packets), counters.Packets);
        Assert.Equal(ulong.Parse(bytes), counters.Bytes);
        Assert.Equal(text, rule.GetActionCommand());
    }

    [Theory]
    [InlineData("-A web -t mangle -p tcp -j DROP")]
    [InlineData("-A web")]
    [InlineData("-D web -t mangle -p tcp -j DROP")]
    [InlineData("-D web 2 -t raw")]
    [InlineData("-D web 2")]
    public void AddAndDeleteCommandsRetainTheirActionTableAndSelector(string text)
    {
        var command = IpTablesCommand.Parse(text, null, new IpTablesChainSet(4));
        Assert.Equal(text, command.ToString());
        var parsed = IpTablesCommand.Parse(command.ToString(), null, new IpTablesChainSet(4));
        Assert.Equal(command.Type, parsed.Type);
        Assert.Equal(command.ChainName, parsed.ChainName);
        Assert.Equal(command.Table, parsed.Table);
        Assert.Equal(command.Offset, parsed.Offset);
        Assert.Equal(command.Rule.GetCommand(false), parsed.Rule.GetCommand(false));
    }

    [Theory]
    [InlineData("tcp", "--dports 80,443", false, 80u, 80u)]
    [InlineData("udp", "--sports 1000:2000,8080", true, 1000u, 2000u)]
    [InlineData("tcp", "--ports 53,80", true, 53u, 53u)]
    [InlineData("udp", "--ports 53,80", false, 53u, 53u)]
    [InlineData("tcp", "--dports 80,443", true, 0u, 0u)]
    public void PortExtractionSupportsMultiportWithAnOtherwiseEmptyProtocolModule(string protocol, string ports,
        bool source, uint lower, uint upper)
    {
        var rule = IpTablesRule.Parse($"-A INPUT -p {protocol} -m {protocol} -m multiport {ports}", null, new IpTablesChainSet(4));
        Assert.Equal(new PortOrRange(lower, upper), RulePortHelper.ExtractPort(rule, source));
    }
}
