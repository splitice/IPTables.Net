using IPTables.Net.Iptables;

namespace IPTables.Net.Tests;

public class SpecializedModuleCoverageTests
{
    [Theory]
    [InlineData("-A INPUT -m netflow", "-A INPUT -m netflow")]
    [InlineData("-A INPUT -m ctnetflow", "-A INPUT -m ctnetflow")]
    [InlineData("-A INPUT -m netflow --fw_status 0", "-A INPUT -m netflow")]
    [InlineData("-A INPUT -m ctnetflow --fw_status 0", "-A INPUT -m ctnetflow")]
    [InlineData("-A INPUT -m netflow --fw_status -2147483648", "-A INPUT -m netflow --fw_status -2147483648")]
    [InlineData("-A INPUT -m ctnetflow --fw_status 2147483647", "-A INPUT -m ctnetflow --fw_status 2147483647")]
    [InlineData("-A INPUT -m ts3init_get_cookie --check-time 0", "-A INPUT -m ts3init_get_cookie --check-time 0")]
    [InlineData("-A INPUT -m ts3init_get_cookie --min-client 0", "-A INPUT -m ts3init_get_cookie")]
    [InlineData("-A INPUT -m ts3init_get_cookie --check-time 4294967295 --min-client 18446744073709551615", "-A INPUT -m ts3init_get_cookie --min-client 18446744073709551615 --check-time 4294967295")]
    [InlineData("-A INPUT -m ts3init_get_cookie --min-client 1", "-A INPUT -m ts3init_get_cookie --min-client 1")]
    [InlineData("-A INPUT -m ts3init_get_puzzle --random-seed abc", "-A INPUT -m ts3init_get_puzzle --random-seed abc")]
    [InlineData("-A INPUT -m ts3init_get_puzzle --random-seed abc --min-client 0 --check-cookie", "-A INPUT -m ts3init_get_puzzle --random-seed abc --check-cookie")]
    [InlineData("-A INPUT -m ts3init_get_puzzle --random-seed abc --min-client 18446744073709551615", "-A INPUT -m ts3init_get_puzzle --random-seed abc --min-client 18446744073709551615")]
    public void DefaultAndBoundaryOptionsHaveCanonicalOutput(string input, string expected) =>
        RuleParseAssert.RoundTrips(input, expected);

    [Theory]
    [InlineData("-A INPUT -m netflow --fw_status invalid")]
    [InlineData("-A INPUT -m ctnetflow --fw_status 2147483648")]
    [InlineData("-A INPUT -m ts3init_get_cookie --check-time -1")]
    [InlineData("-A INPUT -m ts3init_get_cookie --min-client 18446744073709551616")]
    [InlineData("-A INPUT -m ts3init_get_puzzle --random-seed abc --min-client invalid")]
    public void InvalidNumericOptionsReportTheRule(string text)
    {
        RuleParseAssert.Rejects(text);
    }

    [Theory]
    [InlineData("DYNJMP")]
    [InlineData("SYNJMP")]
    [InlineData("NETFLOW")]
    [InlineData("TS3INIT_GET_COOKIE")]
    [InlineData("TS3INIT_RESET")]
    public void OptionlessTargetsDoNotConsumeFollowingCoreOptions(string target)
    {
        RuleParseAssert.RoundTrips($"-A INPUT -j {target} -p udp", $"-A INPUT -p udp -j {target}");
    }
}
