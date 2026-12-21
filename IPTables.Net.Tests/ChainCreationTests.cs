using System.Linq;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.Adapter;

namespace IPTables.Net.Tests;

public class ChainCreationTests
{
    private static IpTablesChain CreateSource(IpTablesSystem system)
    {
        var rules = new IpTablesRuleSet(6, new[]
        {
            "-A managed -t mangle -p tcp -j RETURN",
            "-A managed -t mangle -j DROP"
        }, system);
        return rules.Chains.GetChain("managed", "mangle");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AddChainHonorsRuleSelectionAndDisposesOwnedClient(bool addRules)
    {
        var adapter = new RecordingAdapter();
        var system = new IpTablesSystem(null, adapter);
        var source = CreateSource(null);

        var created = system.AddChain(source, addRules);

        Assert.Equal(6, adapter.Version);
        Assert.Equal(addRules
            ? new[] { "create mangle/managed", "add -A managed -t mangle -p tcp -j RETURN",
                "add -A managed -t mangle -j DROP", "dispose" }
            : new[] { "create mangle/managed", "dispose" }, adapter.Log);
        Assert.Equal(addRules ? 2 : 0, created.Rules.Count);
        Assert.Same(system, created.System);
        Assert.All(created.Rules, rule =>
        {
            Assert.Same(created, rule.Chain);
            Assert.Same(system, rule.System);
        });
        Assert.Null(source.System);
        Assert.All(source.Rules, rule => Assert.Same(source, rule.Chain));
        Assert.Equal(2, source.Rules.Count);
    }

    [Fact]
    public void AddChainQueuesRulesOnSuppliedTransactionWithoutMutatingSource()
    {
        var os = new ScriptedSystem();
        var system = new IpTablesSystem(os, new IPTablesRestoreAdapter());
        var source = CreateSource(system);
        var original = source.Rules.ToArray();
        using var client = system.GetTableAdapter(6);
        client.StartTransaction();
        try
        {
            system.AddChain(client, source, addRules: true);
            Assert.Empty(os.Calls);
            client.EndTransactionCommit();
        }
        finally
        {
            client.EndTransactionRollback();
        }

        Assert.Equal(original, source.Rules);
        var call = Assert.Single(os.Calls);
        Assert.Equal("ip6tables-restore", call.Binary);
        Assert.Equal("*mangle\n:managed - [0:0]\n-A managed -p tcp -j RETURN\n-A managed -j DROP\nCOMMIT\n\n",
            call.Text.Replace("\r", ""));
    }
}
