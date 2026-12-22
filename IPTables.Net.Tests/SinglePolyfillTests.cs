using IPTables.Net.Iptables;

namespace IPTables.Net.Tests;

public class SinglePolyfillTests
{
    [Theory]
    [InlineData("-A INPUT -m unknown --unknown")]
    [InlineData("-A INPUT -m unknown --unknown -m unknown2")]
    [InlineData("-A INPUT -m unknown --unknown -p tcp -d 1.1.1.1 -m tcp --dport 80")]
    [InlineData("-A INPUT -m unknown --unknown --unknown-2 1111 -p tcp -d 1.1.1.1 -m tcp --dport 80")]
    [InlineData("-A INPUT -m unknown --unknown --unknown-2 1111 -m unknown2 --unknown2 -p tcp -d 1.1.1.1 -m tcp --dport 80")]
    public void UnknownExtensionsRoundTrip(string rule)
    {
        RuleParseAssert.RoundTrips(rule);
    }

    [Theory]
    [InlineData("1111")]
    [InlineData("'this has spaces & a symbol'")]
    public void OpaqueExtensionOrderIsPreservedInEquality(string argument)
    {
        var first = "-A INPUT -m unknown --unknown --unknown-2 " + argument + " -m unknown2 --unknown2 -p tcp -d 1.1.1.1 -m tcp --dport 80";
        var second = "-A INPUT -m unknown2 --unknown2 -m unknown --unknown --unknown-2 " + argument + " -p tcp -d 1.1.1.1 -m tcp --dport 80";
        var left = IpTablesRule.Parse(first, null, new IpTablesChainSet(4));
        var right = IpTablesRule.Parse(second, null, new IpTablesChainSet(4));
        Assert.False(left.Compare(right));
        Assert.False(right.Compare(left));
    }
}
