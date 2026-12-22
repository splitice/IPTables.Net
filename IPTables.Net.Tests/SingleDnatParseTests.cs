namespace IPTables.Net.Tests
{
    public class SingleDnatParseTests
    {
        [Theory]
        [InlineData("-A A+B -p tcp -j DNAT --to-destination 1.2.3.4")]
        public void ExistingRulesRoundTrip(string rule)
        {
            RuleParseAssert.RoundTrips(rule);
        }
    }
}