namespace IPTables.Net.Tests
{
    public class SingleSnatRuleParseTests
    {
        [Theory]
        [InlineData("-A POSTROUTING -t nat -j SNAT --to-source 2.2.2.2:1000-2000")]
        [InlineData("-A POSTROUTING -t nat -j SNAT --random")]
        [InlineData("-A POSTROUTING -t nat -j SNAT --persistent")]
        [InlineData("-A POSTROUTING -t nat -j SNAT --to-source 2.2.2.2 --random --persistent")]
        public void TestSnatOptionRoundTrip(string rule)
        {
            RuleParseAssert.RoundTrips(rule);
        }

        [Theory]
        [InlineData("-A POSTROUTING -t nat -s 1.1.1.1/24 -j SNAT --to-source 2.2.2.2")]
        [InlineData("-A POSTROUTING -t nat -s 1.1.1.1/24 -j SNAT --to-source 2.2.2.1-2.2.2.250")]
        public void ExistingRulesRoundTrip(string rule)
        {
            RuleParseAssert.RoundTrips(rule);
        }
    }
}
