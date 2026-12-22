using System;
using System.Collections.Generic;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.DataTypes;
using IPTables.Net.Iptables.Modules;
using IPTables.Net.Iptables.Modules.Multiport;
using IPTables.Net.Iptables.Modules.TcpMss;
using IPTables.Net.Iptables.Modules.TProxy;

namespace IPTables.Net.Tests;

public class TransportAndNatModuleCoverageTests
{
    public static IEnumerable<TheoryDataRow<string, bool, int, string>> Defaults()
    {
        foreach (var version in new[] { 4, 6 })
        {
            foreach (var name in new[] { "tcp", "udp", "multiport", "tcpmss", "netflow", "ctnetflow", "ts3init_get_cookie" })
                yield return new(name, false, version, "");
            foreach (var name in new[] { "DNAT", "SNAT", "SDNAT", "TCPMSS", "RTS", "TTL", "REJECT", "NETFLOW", "DYNJMP", "SYNJMP", "TS3INIT_GET_COOKIE", "TS3INIT_RESET" })
                yield return new(name, true, version, "");
            yield return new("ts3init_get_puzzle", false, version, "--random-seed ");
            yield return new("TS3INIT_SET_COOKIE", true, version, "--random-seed ");
            yield return new("TPROXY", true, version, "--on-port 0 --on-ip " + (version == 4 ? "0.0.0.0" : "::"));
        }
    }

    [Theory]
    [MemberData(nameof(Defaults))]
    public void UnconfiguredModulesRenderTheirDefaults(string name, bool target, int version, string expected)
    {
        var module = ModuleRegistry.Instance.GetModule(name, version, target).Activator(version);
        Assert.Equal(expected, module.GetRuleString());
        Assert.Equal(!target, module.NeedsLoading);
    }

    public static IEnumerable<TheoryDataRow<string, string>> PortAliases()
    {
        foreach (var protocol in new[] { "tcp", "udp" })
        foreach (var invert in new[] { "", "! " })
        foreach (var pair in new[] { ("--sport", "--sport"), ("--source-port", "--sport"),
                     ("--dport", "--dport"), ("--destination-port", "--dport") })
        {
            var prefix = $"-A INPUT -p {protocol} -m {protocol} {invert}";
            yield return new(prefix + pair.Item1 + " 0:65535", prefix + pair.Item2 + " 0:65535");
        }
    }

    [Theory]
    [MemberData(nameof(PortAliases))]
    public void PortAliasesPreserveRangesAndNegation(string input, string expected) =>
        RuleParseAssert.RoundTrips(input, expected);

    [Theory]
    [InlineData("-A INPUT -p udp -m udp --sport 0 --dport 65535")]
    [InlineData("-A INPUT -p tcp -m tcp ! --sport 0 ! --dport 65535 ! --tcp-flags ACK,FIN,PSH,RST,SYN,URG NONE ! --tcp-option 0")]
    [InlineData("-A INPUT -p tcp -m tcp --tcp-flags NONE ACK,FIN,PSH,RST,SYN,URG --tcp-option 255")]
    [InlineData("-A INPUT -p tcp -m multiport --ports 0,65535 ! --dports 1:10 ! --sports 20:30")]
    public void CombinedOptionsPreserveEveryMatch(string text) => RuleParseAssert.RoundTrips(text);

    [Theory]
    [InlineData("-A INPUT -p tcp -m tcp --tcp-flags ALL NONE", "-A INPUT -p tcp -m tcp --tcp-flags ACK,FIN,PSH,RST,SYN,URG NONE")]
    [InlineData("-A INPUT -j TCPMSS --clamp-mss-to-pmtu -p tcp", "-A INPUT -p tcp -j TCPMSS --clamp-mss-to-pmtu")]
    [InlineData("-A INPUT -p tcp -m tcp ! --syn", "-A INPUT -p tcp -m tcp ! --tcp-flags SYN,RST,ACK,FIN SYN")]
    [InlineData("-A INPUT -p tcp -m multiport --ports 80,80,100:200,100:200", "-A INPUT -p tcp -m multiport --ports 80,100:200")]
    [InlineData("-A INPUT -j TTL --ttl-inc 0", "-A INPUT -j TTL")]
    [InlineData("-A INPUT -j TTL --ttl-inc 4294967295", "-A INPUT -j TTL --ttl-inc 4294967295")]
    [InlineData("-A INPUT -j RTS --rts-dst 0.0.0.0", "-A INPUT -j RTS")]
    [InlineData("-A INPUT -j TCPMSS --set-mss 0", "-A INPUT -j TCPMSS")]
    [InlineData("-A INPUT -j SDNAT --ctmark 0 --ctmask 0", "-A INPUT -j SDNAT")]
    [InlineData("-A INPUT -j SDNAT --ctmask 0xffffffff --ctmark 0xffffffff", "-A INPUT -j SDNAT --ctmark 4294967295 --ctmask 4294967295")]
    [InlineData("-A INPUT -j TPROXY --tproxy-mark 0", "-A INPUT -j TPROXY --on-port 0 --on-ip 0.0.0.0 --tproxy-mark 0x0")]
    [InlineData("-A INPUT -j TPROXY --tproxy-mark 0xffffffff/0", "-A INPUT -j TPROXY --on-port 0 --on-ip 0.0.0.0 --tproxy-mark 0xFFFFFFFF/0x0")]
    public void AliasesAndDefaultsHaveCanonicalOutput(string input, string expected) =>
        RuleParseAssert.RoundTrips(input, expected);

    public static IEnumerable<TheoryDataRow<string, string, int>> NatOptions()
    {
        foreach (var pair in new[] { ("DNAT", "--to-destination"), ("SNAT", "--to-source"),
                     ("SDNAT", "--to-source"), ("SDNAT", "--to-destination") })
        foreach (var version in new[] { 4, 6 })
        {
            var address = version == 4 ? "192.0.2.1-192.0.2.2:80-90" : "[2001:db8::1]-[2001:db8::2]:80-90";
            var prefix = $"-A INPUT -j {pair.Item1}";
            yield return new(prefix + $" --persistent --random {pair.Item2} {address}",
                prefix + $" {pair.Item2} {address} --random --persistent", version);
            if (pair.Item2 == "--to-source" || pair.Item1 == "DNAT")
                yield return new(prefix + " --persistent --random", prefix + " --random --persistent", version);
        }
    }

    [Theory]
    [MemberData(nameof(NatOptions))]
    public void NatTargetsPreserveAddressPortRangesAndOrderFlags(string input, string expected, int version) =>
        RuleParseAssert.RoundTrips(input, expected, version);

    [Theory]
    [InlineData("tcp", "--sport bad")]
    [InlineData("tcp", "--dport 9:1")]
    [InlineData("tcp", "--tcp-option bad")]
    [InlineData("tcp", "--tcp-flags INVALID SYN")]
    [InlineData("udp", "--sport -1")]
    [InlineData("udp", "--dport 1:2:3")]
    [InlineData("multiport", "--ports 80,")]
    [InlineData("multiport", "--dports 90:80")]
    [InlineData("multiport", "--sports bad")]
    [InlineData("tcpmss", "--mss 100:1")]
    public void InvalidMatchesReportTheOriginalRule(string module, string options)
    {
        var text = $"-A INPUT -m {module} {options}";
        RuleParseAssert.Rejects(text);
    }

    [Theory]
    [InlineData("TCPMSS", "--set-mss bad")]
    [InlineData("DNAT", "--to-destination bad")]
    [InlineData("SNAT", "--to-source 192.0.2.1:65536")]
    [InlineData("SDNAT", "--ctmark 4294967296")]
    [InlineData("SDNAT", "--ctmask bad")]
    [InlineData("SDNAT", "--to-destination bad")]
    [InlineData("SDNAT", "--to-source bad")]
    [InlineData("TPROXY", "--on-port -1")]
    [InlineData("TPROXY", "--on-ip bad")]
    [InlineData("TPROXY", "--tproxy-mark bad")]
    [InlineData("TPROXY", "--tproxy-mark 1/bad")]
    [InlineData("RTS", "--rts-dst bad")]
    [InlineData("TTL", "--ttl-inc -1")]
    [InlineData("TTL", "--ttl-inc 4294967296")]
    public void InvalidTargetOptionsReportTheOriginalRule(string target, string options)
    {
        var text = $"-A INPUT -j {target} {options}";
        RuleParseAssert.Rejects(text);
    }

    [Fact]
    public void EmptyPortCollectionsAreOmittedInsteadOfRenderingAnEmptyOption()
    {
        var empty = new ValueOrNot<IEnumerable<PortOrRange>>(Array.Empty<PortOrRange>(), true);
        var module = new MultiportModule(4) { Ports = empty, DestinationPorts = empty, SourcePorts = empty };
        Assert.Equal("", module.GetRuleString());
    }

    [Theory]
    [InlineData(4, "--on-port 0 --on-ip 0.0.0.0 --tproxy-mark 0xFFFFFFFF/0xFF")]
    [InlineData(6, "--on-port 0 --on-ip :: --tproxy-mark 0xFFFFFFFF/0xFF")]
    public void ProgrammaticProxyMarksUseUnsignedHexadecimal(int version, string expected)
    {
        var module = new TProxyModule(version);
        module.SetMark(-1, 255);
        Assert.Equal(expected, module.GetRuleString());
        Assert.Equal(module, RuleParseAssert.RoundTrips("-A INPUT -j TPROXY " + expected, version: version)
            .GetModule<TProxyModule>("TPROXY"));
    }

    [Fact]
    public void ProgrammaticMssOptionsHaveASeparator()
    {
        var module = new TcpMssTargetModule(4) { ClampMssToPmtu = true, SetMss = 1460 };
        Assert.Equal("--clamp-mss-to-pmtu --set-mss 1460", module.GetRuleString());
    }

    public static IEnumerable<TheoryDataRow<string>> MissingValues()
    {
        foreach (var module in new[] { "tcp", "udp", "multiport", "tcpmss", "netflow", "ctnetflow",
                     "ts3init_get_cookie", "ts3init_get_puzzle" })
        foreach (var option in ModuleRegistry.Instance.GetModule(module, 4).Options)
        {
            if (option is "--syn" or "--nf-noports" or "--check-cookie") continue;
            yield return new($"-A INPUT -m {module} {option}");
        }
        foreach (var target in new[] { "DNAT", "SNAT", "SDNAT", "TCPMSS", "TPROXY", "RTS", "TTL", "REJECT", "TS3INIT_SET_COOKIE" })
        foreach (var option in ModuleRegistry.Instance.GetModule(target, 4, true).Options)
        {
            if (option is "--random" or "--persistent" or "--add-seqadj" or "--clamp-mss-to-pmtu") continue;
            yield return new($"-A INPUT -j {target} {option}");
        }
        yield return new("-A INPUT -m tcp --tcp-flags SYN");
    }

    [Theory]
    [MemberData(nameof(MissingValues))]
    public void MissingOptionValuesFailWithoutCreatingAChain(string text)
    {
        RuleParseAssert.Rejects(text);
    }

}
