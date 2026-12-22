namespace IPTables.Net.Tests;

public class SingleConnmarkRuleParseTests
{
    [Theory]
    [InlineData("-A INPUT -p tcp -j CONNMARK --set-xmark 0xFF", "-A INPUT -p tcp -j CONNMARK --set-xmark 0xFF")]
    [InlineData("-A INPUT -p tcp -m connmark --mark 0xFF", "-A INPUT -p tcp -m connmark --mark 0xFF")]
    [InlineData("-A INPUT -p tcp -m connmark --mark 255", "-A INPUT -p tcp -m connmark --mark 0xFF")]
    [InlineData("-A INPUT -p tcp -m connmark --mark 255/0xFF", "-A INPUT -p tcp -m connmark --mark 0xFF/0xFF")]
    [InlineData("-A INPUT -p tcp -j CONNMARK --and-mark 0x0", "-A INPUT -p tcp -j CONNMARK --set-xmark 0x0")]
    [InlineData("-A INPUT -j CONNMARK --set-xmark 0x200/0x1ffff00", "-A INPUT -j CONNMARK --set-xmark 0x200/0x1FFFF00")]
    [InlineData("-A INPUT -j CONNMARK --set-xmark 512/0x1ffff00", "-A INPUT -j CONNMARK --set-xmark 0x200/0x1FFFF00")]
    [InlineData("-A INPUT -p tcp -j CONNMARK --or-mark 0", "-A INPUT -p tcp -j CONNMARK --set-xmark 0x0/0x0")]
    [InlineData("-A INPUT -p tcp -j CONNMARK --xor-mark 0", "-A INPUT -p tcp -j CONNMARK --set-xmark 0x0/0x0")]
    [InlineData("-A RETURN_AFWCON -j CONNMARK --set-xmark 0x1/0x1", "-A RETURN_AFWCON -j CONNMARK --set-xmark 0x1/0x1")]
    [InlineData("-A PREROUTING -j CONNMARK --restore-mark --ctmask 0x11 --nfmask 0x3FFFF00", "-A PREROUTING -j CONNMARK --restore-mark --ctmask 0x11 --nfmask 0x3FFFF00")]
    [InlineData("-A INPUT -m connmark ! --mark 0xFF", "-A INPUT -m connmark ! --mark 0xFF")]
    [InlineData("-A INPUT -j CONNMARK --set-mark 0xFF", "-A INPUT -j CONNMARK --set-xmark 0xFF")]
    [InlineData("-A INPUT -j CONNMARK --save-mark --ctmask 0x11 --nfmask 0x3FFFF00", "-A INPUT -j CONNMARK --save-mark --ctmask 0x11 --nfmask 0x3FFFF00")]
    public void ConnmarkOptionsRoundTrip(string input, string expected) => RuleParseAssert.RoundTrips(input, expected);
}
