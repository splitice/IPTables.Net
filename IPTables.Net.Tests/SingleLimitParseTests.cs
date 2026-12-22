using System;
using IPTables.Net.Iptables;

namespace IPTables.Net.Tests
{
    public class SingleLimitRuleParseTests
    {

        [Theory]
        [InlineData(500, 3000, false)]
        [InlineData(3333, 3000, true)]
        [InlineData(1500, 1666, true)]
        public void RateComparisonUsesKernelResolution(int first, int second, bool equivalent)
        {
            var left = IpTablesRule.Parse($"-A ABC -m limit --limit {first}/s", null, new IpTablesChainSet(4));
            var right = IpTablesRule.Parse($"-A ABC -m limit --limit {second}/s", null, new IpTablesChainSet(4));
            Assert.Equal(equivalent, left.Compare(right));
        }

        [Theory]
        [InlineData("-A ABC -m limit --limit 10/s", "-A ABC -m limit --limit 10/second --limit-burst 5")]
        [InlineData("-A ABC -m limit --limit 10/sec --limit-burst 7", "-A ABC -m limit --limit 10/second --limit-burst 7")]
        [InlineData("-A ABC -m limit --limit 10/minute --limit-burst 7", "-A ABC -m limit --limit 10/minute --limit-burst 7")]
        [InlineData("-A ABC -m limit --limit 10/h --limit-burst 7", "-A ABC -m limit --limit 10/hour --limit-burst 7")]
        [InlineData("-A ABC -m limit --limit 10/day --limit-burst 7", "-A ABC -m limit --limit 10/day --limit-burst 7")]
        public void TestLimitOptionRoundTrip(string input, string expected)
        {
            RuleParseAssert.RoundTrips(input, expected);
        }
    }
}
