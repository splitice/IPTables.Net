namespace IPTables.Net.Tests;

public class SingleHelperRuleParseTests
{
    [Theory]
    [InlineData("-A INPUT -m helper ! --helper cba -j ACCEPT")]
    [InlineData("-A INPUT -m helper ! --helper abc -j ACCEPT")]
    [InlineData("-A INPUT -m helper --helper ftp -j ACCEPT")]
    public void HelperMatchesRoundTrip(string rule)
    {
        RuleParseAssert.RoundTrips(rule);
    }
}
