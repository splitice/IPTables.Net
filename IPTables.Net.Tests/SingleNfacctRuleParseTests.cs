namespace IPTables.Net.Tests;

public class SingleNfacctRuleParseTests
{
    [Theory]
    [InlineData("-A INPUT -j ACCEPT -m nfacct --nfacct-name test", "-A INPUT -j ACCEPT -m nfacct --nfacct-name test")]
    [InlineData("-A INPUT -j ACCEPT -m nfacct --nfacct-name \"test\"", "-A INPUT -j ACCEPT -m nfacct --nfacct-name test")]
    [InlineData("-A INPUT -j ACCEPT -m nfacct --nfacct-name  \"test\"", "-A INPUT -j ACCEPT -m nfacct --nfacct-name test")]
    [InlineData("-A INPUT -j ACCEPT -m nfacct --nfacct-name 'test name'", "-A INPUT -j ACCEPT -m nfacct --nfacct-name 'test name'")]
    public void AccountingNamesRoundTrip(string input, string expected)
    {
        RuleParseAssert.RoundTrips(input, expected);
    }
}
