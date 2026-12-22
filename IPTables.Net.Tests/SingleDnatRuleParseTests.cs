namespace IPTables.Net.Tests
{
    public class SingleDnatRuleParseTests
    {
        [Theory]
        [InlineData("-A PREROUTING -t nat -j DNAT --to-destination 2.2.2.2:1000-2000")]
        [InlineData("-A PREROUTING -t nat -j DNAT --random")]
        [InlineData("-A PREROUTING -t nat -j DNAT --persistent")]
        [InlineData("-A PREROUTING -t nat -j DNAT --to-destination 2.2.2.2 --random --persistent")]
        public void TestDnatOptionRoundTrip(string rule)
        {
            RuleParseAssert.RoundTrips(rule);
        }

        [Theory]
        [InlineData("-A PREROUTING -t nat -d 1.1.1.1/24 -j DNAT --to-destination 2.2.2.2")]
        [InlineData("-A POSTROUTING -t nat -d 1.1.1.1/24 -j DNAT --to-destination 2.2.2.1-2.2.2.250")]
        public void ExistingRulesRoundTrip(string rule)
        {
            RuleParseAssert.RoundTrips(rule);
        }
    }
}
