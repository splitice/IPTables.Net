using System;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.DataTypes;
using IPTables.Net.Iptables.Modules.Statistic;

namespace IPTables.Net.Tests;

public class StatisticPrecisionTests
{
    [Theory]
    [InlineData("0.0000000001", 0u)]
    [InlineData("0.0000000003", 1u)]
    [InlineData("0.00000000023283064365386962890625", 1u)]
    [InlineData("0.03999999911", 85899344u)]
    [InlineData("0.03999999957", 85899345u)]
    [InlineData("0.04", 85899346u)]
    [InlineData("0.3", 644245094u)]
    [InlineData("0.9999999999", 2147483648u)]
    [InlineData("1", 2147483648u)]
    [InlineData("0", 0u)]
    public void ParsedProbabilityUsesNativeNearestFixedPointBucket(string probability, uint expected)
    {
        var module = Parse("--mode random --probability " + probability);
        Assert.Equal(expected, module.Every.Value);
        Assert.Equal(expected, Parse(module.GetRuleString()).Every.Value);
    }

    [Fact]
    public void NeighboringBucketsRemainDifferentEvenWhenTheirFloatViewsCoincide()
    {
        var first = Parse("--mode random --probability 0.03999999911");
        var second = Parse("--mode random --probability 0.03999999957");
        Assert.Equal(first.Probability.Value, second.Probability.Value);
        Assert.NotEqual(first, second);
        Assert.NotEqual(first.GetRuleString(), second.GetRuleString());
    }

    [Fact]
    public void EveryRepresentativeFixedPointBucketSurvivesRendering()
    {
        var random = new Random(1729);
        for (var i = 0; i < 4096; i++)
        {
            var threshold = i < 3 ? (uint)i : (uint)random.NextInt64(0, 2147483649L);
            var module = new StatisticModule(4) { Every = new ValueOrNot<uint>(threshold, i % 2 == 0) };
            var reparsed = Parse(module.GetRuleString());
            Assert.Equal(module.Every, reparsed.Every);
            Assert.Equal(module, reparsed);
            Assert.Equal(module.GetHashCode(), reparsed.GetHashCode());
        }
    }

    [Fact]
    public void ClearingProbabilityPreservesAbsence()
    {
        var module = new StatisticModule(4);
        Assert.True(module.Probability.Null);
        module.Probability = new ValueOrNot<float>(0.5f, true);
        module.Probability = default;
        Assert.True(module.Every.Null);
        Assert.True(module.Probability.Null);
        Assert.Equal("--mode random", module.GetRuleString());
    }

    [Fact]
    public void FloatSetterAlsoRoundsToNearestBucket()
    {
        var module = new StatisticModule(4) { Probability = new ValueOrNot<float>(0.0000000001f, true) };
        Assert.Equal(new ValueOrNot<uint>(0, true), module.Every);
    }

    private static StatisticModule Parse(string options) =>
        IpTablesRule.Parse("-A INPUT -m statistic " + options, null, new IpTablesChainSet(4))
            .GetModule<StatisticModule>("statistic");
}
