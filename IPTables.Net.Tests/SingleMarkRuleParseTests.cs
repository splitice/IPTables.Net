namespace IPTables.Net.Tests;

public class SingleMarkRuleParseTests
{
    [Theory]
    [InlineData("-A INPUT -p tcp -j ACCEPT -m mark --mark 13041408/0xFFFF00", "-A INPUT -p tcp -j ACCEPT -m mark --mark 0xC6FF00/0xFFFF00")]
    [InlineData("-A INPUT -p tcp -j ACCEPT -m mark --mark 0xc6ff00/0xFFFF00", "-A INPUT -p tcp -j ACCEPT -m mark --mark 0xC6FF00/0xFFFF00")]
    [InlineData("-A INPUT -p tcp -j MARK --set-xmark 0xFF", "-A INPUT -p tcp -j MARK --set-xmark 0xFF")]
    [InlineData("-A INPUT -p tcp -j MARK --and-mark 0x0", "-A INPUT -p tcp -j MARK --set-xmark 0x0")]
    [InlineData("-A INPUT -p tcp -j MARK --or-mark 0", "-A INPUT -p tcp -j MARK --set-xmark 0x0/0x0")]
    [InlineData("-A INPUT -p tcp -j MARK --xor-mark 0", "-A INPUT -p tcp -j MARK --set-xmark 0x0/0x0")]
    [InlineData("-A INPUT -m mark ! --mark 0xFF", "-A INPUT -m mark ! --mark 0xFF")]
    [InlineData("-A INPUT -j MARK --set-mark 0xFF", "-A INPUT -j MARK --set-xmark 0xFF")]
    [InlineData("-A INPUT -j MARK --set-mark 0xF/0xF0", "-A INPUT -j MARK --set-xmark 0xF/0xFF")]
    public void MarkOptionsRoundTrip(string input, string expected) => RuleParseAssert.RoundTrips(input, expected);
}
