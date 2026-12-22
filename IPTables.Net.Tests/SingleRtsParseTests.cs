namespace IPTables.Net.Tests
{
    public class SingleRtsParseTests
    {
        [Fact]
        public void TestRtsDestinationRoundTrip()
        {
            RuleParseAssert.RoundTrips("-A INPUT -j RTS --rts-dst 1.1.1.1");
        }

        [Theory]
        [InlineData("-A INPUT -p tcp ! -f -j RTS")]
        [InlineData("-A INPUT -p tcp ! -f -j RTS --rts-dst 1.1.1.1")]
        public void ExistingRulesRoundTrip(string rule)
        {
            RuleParseAssert.RoundTrips(rule);
        }
    }
}
