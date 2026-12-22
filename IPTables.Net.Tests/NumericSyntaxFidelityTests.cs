using System;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.DataTypes;

namespace IPTables.Net.Tests;

public class NumericSyntaxFidelityTests
{
    [Theory]
    [InlineData("010", 8u)]
    [InlineData("0X10", 16u)]
    [InlineData("037777777777", uint.MaxValue)]
    [InlineData("0xFFFFFFFF", uint.MaxValue)]
    public void UnsignedNativeIntegersUseBaseZero(string text, uint expected) => Assert.Equal(expected, FlexibleUInt32.Parse(text));

    [Theory]
    [InlineData("010", 8)]
    [InlineData("0X10", 16)]
    [InlineData("4294967295", -1)]
    [InlineData("037777777777", -1)]
    [InlineData("0xFFFFFFFF", -1)]
    public void SignedMaskStorageRetainsAllUnsignedBits(string text, int expected) => Assert.Equal(expected, FlexibleInt32.Parse(text));

    [Theory]
    [InlineData("08")]
    [InlineData("0x")]
    [InlineData("4294967296")]
    [InlineData("040000000000")]
    [InlineData("-1")]
    public void InvalidUnsignedIntegersDoNotSilentlyChangeValue(string text) => Assert.ThrowsAny<Exception>(() => FlexibleUInt32.Parse(text));

    [Theory]
    [InlineData("-p tcp -m tcp --dport 010", "-p tcp -m tcp --dport 8")]
    [InlineData("-p tcp -m tcp --dport 0X10", "-p tcp -m tcp --dport 16")]
    [InlineData("-p udp -m udp --dport 010", "-p udp -m udp --dport 10")]
    [InlineData("-p tcp -m multiport --dports 010,020:030", "-p tcp -m multiport --dports 8,16:24")]
    [InlineData("-m tcpmss --mss 010:020", "-m tcpmss --mss 8:16")]
    [InlineData("-m length --length 010:020", "-m length --length 8:16")]
    [InlineData("-m mark --mark 010/0X10", "-m mark --mark 8/16")]
    [InlineData("-m connmark --mark 010/0X10", "-m connmark --mark 8/16")]
    [InlineData("-m mark ! --mark 8/16", "-m mark ! --mark 8/16")]
    [InlineData("-m devgroup --src-group 255/15", "-m devgroup --src-group 255/15")]
    [InlineData("-m u32 --u32 '0X0&0XFF>>0X1@0X4=0X1:0X2,0X3&&0X4=010'", "-m u32 --u32 '0&255>>1@4=1:2,3&&4=8'")]
    [InlineData("-m u32 --u32 '+0X0&+0XFF>>+0X1@+0X4=+0X1:+0X2,+0X3&&+0X4=+010'", "-m u32 --u32 '0&255>>1@4=1:2,3&&4=8'")]
    [InlineData("-j MARK --set-xmark 010/0X10", "-j MARK --set-xmark 8/16")]
    [InlineData("-j CONNMARK --save-mark --ctmask 4294967295 --nfmask 010", "-j CONNMARK --save-mark --ctmask 0xffffffff --nfmask 8")]
    [InlineData("-p tcp -j TPROXY --on-port 010 --tproxy-mark 010/0X10", "-p tcp -j TPROXY --on-port 10 --tproxy-mark 8/16")]
    [InlineData("-j NFQUEUE --queue-num 010", "-j NFQUEUE --queue-num 8")]
    [InlineData("-j NFLOG --nflog-group 010 --nflog-range 020 --nflog-threshold 030", "-j NFLOG --nflog-group 8 --nflog-range 16 --nflog-threshold 24")]
    [InlineData("-j NFLOG --nflog-range 4294967295", "-j NFLOG --nflog-range 4294967295")]
    [InlineData("-m string --algo bm --from 010 --to 020 --string numeric", "-m string --algo bm --from 8 --to 16 --string numeric")]
    [InlineData("-m recent --rcheck --seconds 010 --hitcount 010", "-m recent --rcheck --seconds 8 --hitcount 8")]
    [InlineData("-m recent --rcheck --seconds 4294967295", "-m recent --rcheck --seconds 4294967295")]
    [InlineData("-j TTL --ttl-inc 010", "-j TTL --ttl-inc 8")]
    [InlineData("-p tcp -j TCPMSS --set-mss 010", "-p tcp -j TCPMSS --set-mss 8")]
    [InlineData("-p tcp -m tcp --tcp-option 010", "-p tcp -m tcp --tcp-option 8")]
    [InlineData("-m statistic --mode nth --every 010 --packet 01", "-m statistic --mode nth --every 8 --packet 1")]
    [InlineData("-m limit --limit 010/s --limit-burst 010", "-m limit --limit 10/s --limit-burst 8")]
    [InlineData("-m connlimit --connlimit-above 010 --connlimit-mask 010", "-m connlimit --connlimit-above 8 --connlimit-mask 8")]
    [InlineData("-m hashlimit --hashlimit-name numbers --hashlimit 010/s --hashlimit-burst 010 --hashlimit-mode srcip --hashlimit-srcmask 010 --hashlimit-htable-size 010 --hashlimit-htable-max 010 --hashlimit-htable-expire 010 --hashlimit-htable-gcinterval 010", "-m hashlimit --hashlimit-name numbers --hashlimit 10/s --hashlimit-burst 8 --hashlimit-mode srcip --hashlimit-srcmask 8 --hashlimit-htable-size 8 --hashlimit-htable-max 8 --hashlimit-htable-expire 8 --hashlimit-htable-gcinterval 8")]
    [InlineData("-m hashlimit --hashlimit-name numbers --hashlimit 1/s --hashlimit-mode srcip --hashlimit-burst 0xab", "-m hashlimit --hashlimit-name numbers --hashlimit 1/s --hashlimit-mode srcip --hashlimit-burst 171")]
    [InlineData("-m hashlimit --hashlimit-name numbers --hashlimit 1/s --hashlimit-mode srcip --hashlimit-htable-expire 4294967295", "-m hashlimit --hashlimit-name numbers --hashlimit 1/s --hashlimit-mode srcip --hashlimit-htable-expire 4294967295")]
    [InlineData("-t nat -p tcp -j DNAT --to-destination 192.0.2.1:010-020", "-t nat -p tcp -j DNAT --to-destination 192.0.2.1:8-16")]
    [InlineData("-t nat -p tcp -j DNAT --to-destination 192.0.2.1:0x50-0X60", "-t nat -p tcp -j DNAT --to-destination 192.0.2.1:80-96")]
    [InlineData("-t nat -p tcp -j DNAT --to-destination 192.0.2.1:+010", "-t nat -p tcp -j DNAT --to-destination 192.0.2.1:8")]
    [InlineData("-t nat -p tcp -j DNAT --to-destination 192.0.2.1:+010-+020", "-t nat -p tcp -j DNAT --to-destination 192.0.2.1:8-16")]
    public void ModuleValuesMatchTheNativeCanonicalRule(string input, string nativeCanonical)
    {
        var expected = IpTablesRule.Parse("-A INPUT " + nativeCanonical, null, new IpTablesChainSet(4));
        RuleParseAssert.RoundTrips("-A INPUT " + input, expected.GetActionCommand());
    }
}
