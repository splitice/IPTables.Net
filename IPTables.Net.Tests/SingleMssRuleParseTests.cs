namespace IPTables.Net.Tests
{
    public class SingleMssRuleParseTests
    {
        [Theory]
        [InlineData("-A INPUT -m tcpmss ! --mss 536:1460 -j ACCEPT")]
        [InlineData("-A INPUT -j TCPMSS --clamp-mss-to-pmtu")]
        [InlineData("-A INPUT -j TCPMSS --set-mss 1200")]
        public void TestMssOptionRoundTrip(string rule)
        {
            RuleParseAssert.RoundTrips(rule);
        }

        [Theory]
        [InlineData("-A INPUT -m tcpmss --mss 10:100 -j ACCEPT")]
        [InlineData("-A INPUT -m tcpmss --mss 10:100 -j TCPMSS --set-mss 1000")]
        public void ExistingRulesRoundTrip(string rule)
        {
            RuleParseAssert.RoundTrips(rule);
        }
    }
}
