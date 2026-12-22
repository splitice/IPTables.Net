using IPTables.Net.Iptables;
using IPTables.Net.Iptables.Modules.Comment;

namespace IPTables.Net.Tests;

public class SingleCommentRuleParseTests
{
    [Theory]
    [InlineData("-A INPUT -p tcp ! -f -j DROP -m tcp --sport 53 -m comment --comment 'this is a test rule'")]
    [InlineData("-A INPUT -p tcp ! -f -j DROP -m comment --comment '' -m tcp --dport 53")]
    [InlineData("-A INPUT -m comment --comment 'this is a test rule'")]
    public void CommentsRoundTrip(string rule)
    {
        RuleParseAssert.RoundTrips(rule);
    }

    [Fact]
    public void TestAddCommentAfter()
    {
        var rule = IpTablesRule.Parse("-A INPUT -p tcp ! -f -j DROP -m tcp --sport 53", null, new IpTablesChainSet(4));
        rule.SetComment("this is a test rule");
        Assert.Equal("-A INPUT -p tcp ! -f -j DROP -m tcp --sport 53 -m comment --comment 'this is a test rule'", rule.GetActionCommand());
    }
}
