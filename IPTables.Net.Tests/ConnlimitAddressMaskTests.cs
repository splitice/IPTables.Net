using System;
using System.Net;
using IPTables.Net.Iptables.Modules.Connlimit;

namespace IPTables.Net.Tests;

public class ConnlimitAddressMaskTests
{
    [Theory]
    [InlineData("4294967040", "255.255.255.0")]
    [InlineData("0xffffff00", "255.255.255.0")]
    [InlineData("33", "0.0.0.33")]
    [InlineData("255.255.255", "255.255.0.255")]
    public void NativeIpv4NumericAndShortAddressMasksArePreserved(string input, string canonical) =>
        RuleParseAssert.RoundTrips("-A INPUT -m connlimit --connlimit-above 3 --connlimit-mask " + input,
            "-A INPUT -m connlimit --connlimit-above 3 --connlimit-mask " + canonical);

    [Fact]
    public void ProgrammaticMasksSwitchModesAndRejectForeignFamiliesAtomically()
    {
        var module = new ConnlimitModule(4) { Mask = 24, AddressMask = IPAddress.Parse("255.0.255.0") };
        Assert.Equal("--connlimit-mask 255.0.255.0", module.GetRuleString());
        Assert.Throws<ArgumentException>(() => module.AddressMask = IPAddress.IPv6Any);
        Assert.Equal("--connlimit-mask 255.0.255.0", module.GetRuleString());
        module.Mask = 16;
        Assert.Null(module.AddressMask);
        Assert.Equal("--connlimit-mask 16", module.GetRuleString());
        module.AddressMask = null;
        Assert.Equal("", module.GetRuleString());
    }

    [Theory]
    [InlineData(4, "255.255.255.0", 24)]
    [InlineData(4, "255.255.255.255", 32)]
    [InlineData(4, "0.0.0.0", 0)]
    [InlineData(6, "ffff:ffff:ffff:ffff::", 64)]
    [InlineData(6, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 128)]
    public void AddressMasksHaveTheSameIdentityAsTheirPrefix(int family, string address, int prefix)
    {
        var rule = RuleParseAssert.RoundTrips($"-A INPUT -m connlimit --connlimit-above 3 --connlimit-mask {address}", version: family);
        var module = rule.GetModule<ConnlimitModule>("connlimit");
        var numeric = new ConnlimitModule(family) { Above = 3, Mask = prefix };
        Assert.Equal(numeric, module);
        Assert.Equal(numeric.GetHashCode(), module.GetHashCode());
    }

    [Theory]
    [InlineData(4, "255.0.255.0", 8)]
    [InlineData(6, "ffff:0:ffff::", 16)]
    public void NoncontiguousAddressMasksRetainEveryBit(int family, string address, int leadingPrefix)
    {
        var rule = RuleParseAssert.RoundTrips($"-A INPUT -m connlimit --connlimit-above 3 --connlimit-mask {address}", version: family);
        var module = rule.GetModule<ConnlimitModule>("connlimit");
        Assert.NotEqual(new ConnlimitModule(family) { Above = 3, Mask = leadingPrefix }, module);
        Assert.Equal(module, (ConnlimitModule)module.Clone());
    }

    [Theory]
    [InlineData(4, "ffff:ffff::")]
    [InlineData(6, "255.255.255.0")]
    public void RejectsMasksFromAnotherAddressFamily(int family, string address) =>
        RuleParseAssert.Rejects($"-A INPUT -m connlimit --connlimit-above 3 --connlimit-mask {address}", family);
}
