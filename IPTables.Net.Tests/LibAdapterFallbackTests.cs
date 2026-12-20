using System;
using System.Linq;
using IPTables.Net.Exceptions;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.Adapter;

namespace IPTables.Net.Tests;

public class LibAdapterFallbackTests
{
    [Theory]
    [InlineData(4, "iptables")]
    [InlineData(6, "ip6tables")]
    public void ImmediateEditsUseTheFamilyBinaryAndKeepPositionsAndCounters(int version, string binary)
    {
        var os = new ScriptedSystem();
        var system = new IpTablesSystem(os, new IPTablesLibAdapter());
        var rules = new IpTablesRuleSet(version, system);
        rules.AddRule("-A web -t mangle -p tcp -j RETURN");
        var rule = rules.AddRule("-A web -t mangle -j DROP");
        rule.Counters = new PacketCounters(900, 7);

        using var client = system.GetTableAdapter(version);
        client.AddChain("mangle", "web");
        client.AddRule("-A web -t mangle -p tcp -j RETURN");
        client.AddRule(rule);
        client.InsertRule(rule);
        client.ReplaceRule(rule);
        client.DeleteRule(rule);
        client.DeleteRule("mangle", "web", 1);
        client.DeleteChain("mangle", "web", flush: true);

        Assert.Equal(new[]
        {
            "-t mangle -N web", "-A web -t mangle -p tcp -j RETURN",
            "-A web -t mangle -c 7 900 -j DROP", "-I web 2 -t mangle -c 7 900 -j DROP",
            "-R web 2 -t mangle -c 7 900 -j DROP", "-D web -t mangle -j DROP",
            "-D web 1 -t mangle", "-t mangle -F web", "-t mangle -X web"
        }, os.Calls.Select(c => c.Arguments));
        Assert.All(os.Calls, call =>
        {
            Assert.Equal(binary, call.Binary);
            Assert.True(call.Process.IsDisposed);
        });
    }

    [Fact]
    public void RollbackReturnsToImmediateExecutionAndSurfacesBinaryErrors()
    {
        var os = new ScriptedSystem
        {
            Respond = (_, args) => args switch
            {
                "-V" => new("ip6tables v1.8.11 (legacy)"),
                "-L web -t filter" => new("", "No chain/target/match by that name.", 1),
                _ => new("", "permission denied", 1)
            }
        };
        using var client = new IpTablesSystem(os, new IPTablesLibAdapter()).GetTableAdapter(6);
        client.StartTransaction();
        Assert.Throws<IpTablesNetException>(() => client.StartTransaction());
        client.EndTransactionRollback();

        Assert.Equal(new Version(1, 8, 11), client.GetIptablesVersion());
        Assert.False(client.HasChain("filter", "web"));
        var error = Assert.Throws<IpTablesNetException>(() => client.AddRule("-A web -j DROP"));
        Assert.Contains("permission denied", error.Message);
        Assert.Equal(new[] { "-V", "-L web -t filter", "-A web -j DROP" }, os.Calls.Select(c => c.Arguments));
        Assert.All(os.Calls, call => Assert.Equal("ip6tables", call.Binary));
    }
}
