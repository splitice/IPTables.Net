using System;
using IPTables.Net.Exceptions;
using IPTables.Net.Iptables.Adapter;
using IPTables.Net.Iptables.NativeLibrary;

namespace IPTables.Net.Tests;

[Collection(SystemIptablesCollectionDefinition.Name)]
public class NativeTransactionTests
{
    [Fact]
    public void NonemptyChainDeletionReportsFailureAndRollbackDiscardsStagedEdits()
    {
        NativeFamilyTests.RequireFamily(4);
        var name = "gap" + Guid.NewGuid().ToString("N")[..12];
        var system = new IpTablesSystem(null, new IPTablesLibAdapter());
        using var client = system.GetTableAdapter(4);
        client.StartTransaction();
        try
        {
            client.AddChain("filter", name);
            client.AddRule($"-A {name} -j RETURN");
            Assert.Contains(name, client.GetChains("filter"));
            var error = Assert.Throws<IpTablesNetException>(() => client.DeleteChain("filter", name));
            Assert.Contains(name, error.Message);
            Assert.True(client.HasChain("filter", name));
            Assert.Single(client.ListRules("filter").GetChain(name, "filter").Rules);

            client.DeleteChain("filter", name, flush: true);
            Assert.False(client.HasChain("filter", name));
            Assert.Throws<IpTablesNetException>(() => client.DeleteChain("filter", name, flush: true));
            client.AddChain("filter", name);
        }
        finally
        {
            client.EndTransactionRollback();
        }

        Assert.Equal(0, IptcInterface.RefCount);
        using var read = new IptcInterface("filter", 4);
        Assert.False(read.HasChain(name));
    }
}
