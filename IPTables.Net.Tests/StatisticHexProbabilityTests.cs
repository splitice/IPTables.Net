using System;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.Modules.Statistic;

namespace IPTables.Net.Tests;

public class StatisticHexProbabilityTests
{
    [Theory]
    [InlineData("0x1p-1", 1073741824u)]
    [InlineData("0X.8P+0", 1073741824u)]
    [InlineData("0x.8", 1073741824u)]
    [InlineData("+0x1", 2147483648u)]
    [InlineData("0x0.000000008p0", 0u)]
    [InlineData("0x0.00000001p0", 1u)]
    [InlineData("0x1.fffffffffffffp-33", 0u)]
    [InlineData("0x1.0000000000001p-32", 1u)]
    [InlineData("0x1.fffffffffffff8p-33", 1u)]
    [InlineData("0x1.fffffffffffff7p-33", 0u)]
    [InlineData("0x1.00000000000008p0", 2147483648u)]
    [InlineData("-0x0p0", 0u)]
    [InlineData("0x1p-100000", 0u)]
    [InlineData("0x1p-999999999999999999999999", 0u)]
    [InlineData("0x1p-1074", 0u)]
    [InlineData("-0x1p-1075", 0u)]
    public void NativeHexProbabilitiesPreserveBuckets(string probability, uint threshold)
    {
        var module = Parse(probability);
        Assert.Equal(threshold, module.Every.Value);
        var rendered = module.GetRuleString();
        var reparsed = IpTablesRule.Parse("-A INPUT -m statistic " + rendered, null, new IpTablesChainSet(4)).GetModule<StatisticModule>("statistic");
        Assert.Equal(module, reparsed);
        Assert.Equal(module.GetHashCode(), reparsed.GetHashCode());
    }

    [Fact]
    public void LongSignificandsAreScaledBeforeConvertingToDouble()
    {
        var probability = "0x1" + new string('0', 300) + "p-1201";
        Assert.Equal(1073741824u, Parse(probability).Every.Value);
    }

    [Fact]
    public void ExactHexadecimalBucketsPreserveRepresentativeThresholds()
    {
        var random = new Random(1427);
        for (var i = 0; i < 4096; i++)
        {
            var threshold = (uint)random.NextInt64(0, 2147483649L);
            Assert.Equal(threshold, Parse($"0x{threshold:X}p-31").Every.Value);
        }
    }

    [Theory]
    [InlineData("0x")]
    [InlineData("0x.p0")]
    [InlineData("0x1p")]
    [InlineData("0x2p0")]
    [InlineData("0x1p100000")]
    [InlineData("-0x1p-1")]
    [InlineData("-0x1.00001p-1075")]
    [InlineData("0x1.00000000000009p0")]
    public void InvalidOrOutOfRangeHexProbabilitiesRemainRejected(string probability) =>
        RuleParseAssert.Rejects("-A INPUT -m statistic --mode random --probability " + probability);

    private static StatisticModule Parse(string probability) =>
        IpTablesRule.Parse("-A INPUT -m statistic --mode random --probability " + probability, null, new IpTablesChainSet(4))
            .GetModule<StatisticModule>("statistic");
}
