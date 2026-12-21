using System.Linq;
using IPTables.Net.Iptables.Adapter;

namespace IPTables.Net.Tests;

public class IpTablesSystemTests
{
    [Fact]
    public void FamilySpecificLookupsReturnTheRequestedSnapshotAfterClientDisposal()
    {
        const string saved = "*mangle\n:INPUT ACCEPT [0:0]\n:web - [0:0]\n" +
                             "-A INPUT -j web\n[7:900] -A web -s 2001:db8::1 -j RETURN\nCOMMIT\n";
        var os = new ScriptedSystem { Respond = (_, _) => new(saved) };
        var system = new IpTablesSystem(os, new IPTablesBinaryAdapter());

        Assert.Equal(new[] { "INPUT", "web" }, system.GetChainNames("mangle", 6));
        Assert.Null(system.GetChain("mangle", "missing", 6));
        var web = system.GetChain("mangle", "web", 6);
        Assert.Equal(6, web.IpVersion);
        Assert.Same(system, web.System);
        Assert.Equal("mangle", web.Table);
        Assert.Equal("web", web.Name);
        Assert.Equal(new[] { "INPUT", "web" }, system.GetChains("mangle", 6).Select(c => c.Name));
        var rule = Assert.Single(system.GetRules("mangle", "web", 6));
        Assert.Equal(7, rule.Counters.Packets);
        Assert.Equal(900, rule.Counters.Bytes);
        Assert.Equal("-A web -t mangle -s 2001:db8::1 -j RETURN", rule.GetActionCommand());
        Assert.True(rule.Compare(Assert.Single(system.GetRules("mangle", 6).GetChain("web", "mangle").Rules)));
        Assert.All(os.Calls, call =>
        {
            Assert.Equal("ip6tables-save", call.Binary);
            Assert.Equal("-c -t mangle", call.Arguments);
            Assert.True(call.Process.IsDisposed);
        });
    }

    [Fact]
    public void NamedChainEditsUseTheSameFamilyAndFlushOnlyWhenRequested()
    {
        var os = new ScriptedSystem();
        var system = new IpTablesSystem(os, new IPTablesBinaryAdapter());
        var chain = system.AddChain("web", "mangle", 6);
        Assert.True(chain.IsEmpty);
        Assert.Same(system, chain.System);
        chain.Delete(flush: true);
        system.DeleteChain("old", "mangle", 6);
        Assert.Equal(new[] { "-t mangle -N web", "-t mangle -F web", "-t mangle -X web", "-t mangle -X old" },
            os.Calls.Select(c => c.Arguments));
        Assert.All(os.Calls, call => Assert.Equal("ip6tables", call.Binary));
    }
}
