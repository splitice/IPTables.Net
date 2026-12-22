using System;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.Adapter.Client.Helper;
using IPTables.Net.Iptables.Helpers;
using IPTables.Net.Iptables.RuleGenerator;

namespace IPTables.Net.Tests;

[Collection(SystemIptablesCollectionDefinition.Name)]
public class AggregationSystemTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AggregatedGotoAndReturnSkipTheRestOfTheOriginalChain(bool useGoto)
    {
        NativeFamilyTests.RequireFamily(4);
        var binary = IptablesSystemTestSupport.GetBinary(4);
        var name = "agg_" + Guid.NewGuid().ToString("N")[..12];
        var target = "agt_" + Guid.NewGuid().ToString("N")[..12];
        using var receiver = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var port = ((IPEndPoint)receiver.Client.LocalEndPoint).Port;
        var otherPort = port < 65533 ? port + 2 : port - 2;
        var output = new IpTablesRuleSet(4, null);
        var generator = new MultiportAggregator<string>(name, "filter", _ => "group",
            r => RulePortHelper.ExtractPort(r, false), PortRangeHelpers.DestinationPortSetter, null, "audit");
        foreach (var selectedPort in new[] { port, otherPort })
            generator.AddRule(IpTablesRule.Parse($"-A {name} -p udp -m udp --dport {selectedPort} " +
                (useGoto ? "-g " + target : "-j RETURN"), null, new IpTablesChainSet(4)));
        generator.Output(null, output);
        var hook = $"OUTPUT -p udp -d 127.0.0.1 --dport {port} -j {name}";
        try
        {
            IptablesSystemTestSupport.RequireSuccess(binary, "-N " + target);
            foreach (var chain in output.Chains) IptablesSystemTestSupport.RequireSuccess(binary, "-N " + chain.Name);
            foreach (var rule in output.Rules) IptablesSystemTestSupport.RequireSuccess(binary, rule.GetActionCommand());
            IptablesSystemTestSupport.RequireSuccess(binary, $"-A {name} -j ACCEPT");
            IptablesSystemTestSupport.RequireSuccess(binary, "-I " + hook);
            using var sender = new UdpClient();
            sender.Send(new byte[] { 1 }, new IPEndPoint(IPAddress.Loopback, port));
            using var process = Process.Start(new ProcessStartInfo(binary + "-save", "-c -t filter")
            { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false });
            var saved = process.StandardOutput.ReadToEnd();
            var error = process.StandardError.ReadToEnd();
            process.WaitForExit();
            Assert.True(process.ExitCode == 0, error);
            var rules = IPTablesSaveParser.GetRulesFromOutput(null, saved, "filter", 4).GetChainOrDefault(name, "filter").Rules;
            Assert.Equal(1L, rules.Take(rules.Count - 1).Sum(rule => rule.Counters.Packets));
            Assert.Equal(0L, rules.Last().Counters.Packets);
        }
        finally
        {
            IptablesSystemTestSupport.Execute(binary, "-D " + hook, false);
            foreach (var chain in output.Chains) IptablesSystemTestSupport.Execute(binary, "-F " + chain.Name, false);
            foreach (var chain in output.Chains) IptablesSystemTestSupport.Execute(binary, "-X " + chain.Name, false);
            IptablesSystemTestSupport.Execute(binary, "-X " + target, false);
        }
    }
}
