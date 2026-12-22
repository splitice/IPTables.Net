using System;
using System.Net;
using IPTables.Net.IpSet;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.DataTypes;
using IPTables.Net.Iptables.Helpers;
using IPTables.Net.Supporting;

namespace IPTables.Net.Tests;

public class IpAddressConversionTests
{
    [Theory]
    [InlineData("0.0.0.0", 0L)]
    [InlineData("1.2.3.4", 0x01020304L)]
    [InlineData("128.0.0.1", 0x80000001L)]
    [InlineData("192.0.2.255", 0xc00002ffL)]
    [InlineData("255.255.255.255", 0xffffffffL)]
    public void IPv4NumbersUseUnsignedNetworkByteOrder(string text, long number)
    {
        var address = IPAddress.Parse(text);

        Assert.Equal(number, address.ToInt());
        Assert.Equal(text, IPAddressExtension.LongToIP(number));
        Assert.Equal(address, IPAddressExtension.ToAddr(number));
    }

    [Theory]
    [InlineData(-1L)]
    [InlineData(0x100000000L)]
    public void OutOfRangeAddressesCannotWrapToAValidIPv4Address(long number)
    {
        Assert.Throws<FormatException>(() => IPAddressExtension.ToAddr(number));
    }

    [Theory]
    [InlineData(4, "inet")]
    [InlineData(6, "inet")]
    public void DestinationPortSetIsIndependentOfTheRuleFamily(int version, string family)
    {
        var system = new IpTablesSystem(new ScriptedSystem(), new RecordingAdapter());
        var sets = new IpSetSets(system);
        var rule = IpTablesRule.Parse("-A INPUT -p tcp -j ACCEPT", system, new IpTablesChainSet(version));

        PortRangeHelpers.DestinationPortIpSetter(rule, new() { new PortOrRange(443) }, "https", sets);

        var set = Assert.Single(sets.Sets);
        Assert.Equal(family, set.Family);
        Assert.Equal("https bitmap:port range 1-65535", set.GetCommand());
        Assert.Equal(443, Assert.Single(set.Entries).Port);
        Assert.Equal("-A INPUT -p tcp -j ACCEPT -m set --match-set https dst", rule.GetActionCommand());
    }

    [Fact]
    public void UnknownIpVersionCannotDefaultToAnIPv4Set()
    {
        Assert.Throws<InvalidOperationException>(() => PosixFamilyHelpers.GetIpFamily(0));
    }
}
