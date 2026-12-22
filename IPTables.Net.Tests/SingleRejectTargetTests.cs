namespace IPTables.Net.Tests
{
    public class SingleRejectTargetTests
    {
        [Fact]
        public void TestRejectRoundTrip()
        {
            RuleParseAssert.RoundTrips("-A ufw-user-limit -j REJECT --reject-with icmp-port-unreachable");
        }

        [Theory]
        [InlineData("-A ufw-user-limit -j REJECT --reject-with icmp-port-unreachable")]
        public void ExistingRulesRoundTrip(string rule)
        {
            RuleParseAssert.RoundTrips(rule);
        }
    }
}
