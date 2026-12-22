using System;
using System.Globalization;
using IPTables.Net.Exceptions;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.DataTypes;
using IPTables.Net.Iptables.Modules.Statistic;
using IPTables.Net.Iptables.Modules.U32;
using IPTables.Net.Supporting;

namespace IPTables.Net.Tests;

public class RuleSerializationRegressionTests
{
    [Theory]
    [InlineData("--set")]
    [InlineData("--rcheck")]
    [InlineData("--update")]
    [InlineData("--remove")]
    public void RecentInversionSurvivesSerializationComparisonAndCloning(string operation)
    {
        var source = new IpTablesRuleSet(4, null);
        var text = $"-A INPUT -m recent ! {operation} --name allowed -j DROP";
        var inverted = source.AddRule(text);
        var positive = IpTablesRule.Parse(text.Replace("! ", ""), null, source.Chains);

        Assert.Equal(text, inverted.GetActionCommand());
        Assert.False(inverted.Compare(positive));
        Assert.Equal(text, Assert.Single(source.DeepClone().Rules).GetActionCommand());
    }

    [Fact]
    public void U32InversionSurvivesSerializationComparisonAndCloning()
    {
        var source = new IpTablesRuleSet(4, null);
        const string text = "-A INPUT -m u32 ! --u32 0=1 -j DROP";
        var inverted = source.AddRule(text);
        var positive = IpTablesRule.Parse(text.Replace("! ", ""), null, source.Chains);

        Assert.Equal(text, inverted.GetActionCommand());
        Assert.False(inverted.Compare(positive));
        Assert.Equal(text, Assert.Single(source.DeepClone().Rules).GetActionCommand());
    }

    [Fact]
    public void DefaultU32ModulesCompareWithoutDereferencingMissingExpressions()
    {
        var empty = new U32Module(4);
        var other = new U32Module(4);
        Assert.True(empty.Equals(other));
        Assert.Equal(empty.GetHashCode(), other.GetHashCode());
        var rules = new IpTablesRuleSet(4, null);
        var first = rules.AddRule("-A INPUT -m u32");
        var second = rules.AddRule("-A INPUT -m u32 --u32 0=1");
        Assert.False(first.Compare(second));
        Assert.False(second.Compare(first));
    }

    [Theory]
    [InlineData("de-DE")]
    [InlineData("fr-FR")]
    [InlineData("en-US")]
    public void ProbabilityUsesInvariantSyntaxForParsingAndProgrammaticValues(string culture)
    {
        var previous = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(culture);
            const string text = "-A INPUT -m statistic --mode random ! --probability 0.25 -j DROP";
            var rule = IpTablesRule.Parse(text, null, new IpTablesChainSet(4));
            Assert.Equal(text, rule.GetActionCommand());
            var module = rule.GetModule<StatisticModule>("statistic");
            module.Probability = new ValueOrNot<float>(0.5f);
            Assert.Equal("--mode random --probability 0.5", module.GetRuleString());
        }
        finally { CultureInfo.CurrentCulture = previous; }
    }

    [Theory]
    [InlineData("NaN")]
    [InlineData("Infinity")]
    [InlineData("-0.01")]
    [InlineData("1.01")]
    [InlineData("0,25")]
    public void InvalidProbabilitiesCannotBecomeKernelRules(string value)
    {
        Assert.Throws<IpTablesParserException>(() => IpTablesRule.Parse(
            "-A INPUT -m statistic --mode random --probability " + value, null, new IpTablesChainSet(4)));
    }

    [Theory]
    [InlineData(float.NaN)]
    [InlineData(float.PositiveInfinity)]
    [InlineData(-0.01f)]
    [InlineData(1.01f)]
    public void ProgrammaticProbabilitiesAreValidatedBeforeChangingTheModule(float value)
    {
        var module = new StatisticModule(4) { Probability = new ValueOrNot<float>(0.25f) };
        Assert.Throws<ArgumentOutOfRangeException>(() => module.Probability = new ValueOrNot<float>(value));
        Assert.Equal(0.25f, module.Probability.Value);
    }

    [Theory]
    [InlineData("$HOME")]
    [InlineData("$(printf TOKEN)")]
    [InlineData("`printf TOKEN`")]
    [InlineData("*.c")]
    [InlineData("owner's path\\name")]
    public void SerializedCommentsRetainLiteralArgumentValues(string value)
    {
        var rule = IpTablesRule.Parse("-A INPUT -m comment --comment " + ShellHelper.EscapeArguments(value),
            null, new IpTablesChainSet(4));
        var arguments = ArgumentHelper.SplitArguments(rule.GetActionCommand());
        var index = Array.IndexOf(arguments, "--comment");
        Assert.Equal(value, arguments[index + 1]);
        Assert.Equal(index + 2, arguments.Length);
    }

    [Theory]
    [InlineData("-R INPUT 1 -p tcp -j DROP")]
    [InlineData("-I INPUT 2 -p tcp -j ACCEPT -m tcp --dport 443")]
    [InlineData("-I INPUT -j RETURN")]
    [InlineData("-R INPUT 2 -t mangle -j DROP")]
    [InlineData("-I INPUT 1 -t raw -j CT --notrack")]
    [InlineData("-I INPUT")]
    [InlineData("-R INPUT 1 -f")]
    public void InsertAndReplaceCommandTextPreservesEveryArgument(string text)
    {
        var command = IpTablesCommand.Parse(text, null, new IpTablesChainSet(4));
        Assert.Equal(text, command.ToString());
        var reparsed = IpTablesCommand.Parse(command.ToString(), null, new IpTablesChainSet(4));
        Assert.Equal(command.Type, reparsed.Type);
        Assert.Equal(command.Offset, reparsed.Offset);
        Assert.Equal(command.Table, reparsed.Table);
        Assert.Equal(command.Rule.GetCommand(false), reparsed.Rule.GetCommand(false));
    }
}
