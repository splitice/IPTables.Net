using System;
using System.IO;
using System.Linq;
using IPTables.Net.Exceptions;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.Adapter;
using IPTables.Net.Iptables.Adapter.Client;
using IPTables.Net.Iptables.Adapter.Client.Helper;
using IPTables.Net.Iptables.TableSync;

namespace IPTables.Net.Tests;

public class AdapterTransactionBoundaryTests
{
    [Theory]
    [InlineData("'O\\'Brien'", "\"O'Brien\"")]
    [InlineData("'a\\\\b'", "\"a\\\\b\"")]
    [InlineData("\"say \\\"yes\\\"\"", "\"say \\\"yes\\\"\"")]
    public void EscapedCommentDelimitersSurviveRestore(string value, string expected)
    {
        var os = new ScriptedSystem();
        using var client = new IpTablesSystem(os, new IPTablesRestoreAdapter()).GetTableAdapter(4);
        client.StartTransaction();
        client.AddRule("-A web -m comment --comment " + value);
        client.EndTransactionCommit();

        Assert.Equal("*filter\n-A web -m comment --comment " + expected + "\nCOMMIT\n\n",
            Assert.Single(os.Calls).Text.Replace("\r", ""));
    }

    [Theory]
    [InlineData("'incomplete\\")]
    [InlineData("\"incomplete\\")]
    public void TrailingEscapeCannotCloseAnUnterminatedComment(string value)
    {
        var builder = new IPTablesRestoreTableBuilder();
        Assert.Throws<IpTablesNetException>(() =>
            builder.AddCommand("filter", "-A web -m comment --comment " + value));
    }

    [Fact]
    public void ClosedRestoreStreamFailsBeforeWritingAnyCommands()
    {
        var builder = new IPTablesRestoreTableBuilder();
        builder.AddCommand("filter", "-A web -j DROP");
        using var stream = new MemoryStream();
        var writer = new StreamWriter(stream);
        stream.Close();
        Assert.Throws<IOException>(() => builder.WriteOutput(writer));
        Assert.Empty(stream.ToArray());
    }

    [Fact]
    public void DeletingAPendingChainDoesNotDeleteAnExistingChainInAnotherTable()
    {
        var os = new ScriptedSystem { Respond = (_, args) => args == "-L shared -t mangle"
            ? new(Error: "No chain/target/match by that name", Exit: 1) : new() };
        using var client = new IpTablesSystem(os, new IPTablesRestoreAdapter()).GetTableAdapter(4);
        Assert.True(client.HasChain("filter", "shared"));
        client.StartTransaction();
        try
        {
            Assert.False(client.HasChain("mangle", "shared"));
            client.AddChain("mangle", "shared");
            client.AddChain("mangle", "keep");
            Assert.True(client.HasChain("mangle", "shared"));
            client.DeleteChain("mangle", "shared", flush: true);
            Assert.False(client.HasChain("mangle", "shared"));
            Assert.True(client.HasChain("mangle", "keep"));
            client.DeleteChain("mangle", "obsolete", flush: true);
            Assert.Equal(2, os.Calls.Count);
            client.EndTransactionCommit();
        }
        finally
        {
            client.EndTransactionRollback();
        }

        Assert.Equal(new[] { "iptables", "iptables", "iptables-restore" }, os.Calls.Select(c => c.Binary));
        Assert.Equal("-L shared -t filter", os.Calls[0].Arguments);
        Assert.Equal("*mangle\n:shared - [0:0]\n:keep - [0:0]\n-F shared\n-X shared\n-F obsolete\n-X obsolete\nCOMMIT\n\n",
            os.Calls[2].Text.Replace("\r", ""));
    }

    [Fact]
    public void BatchedInsertIncludesPositionAndCountersAndDeleteBySpecOmitsBoth()
    {
        var os = new ScriptedSystem();
        var system = new IpTablesSystem(os, new IPTablesRestoreAdapter());
        var rules = new IpTablesRuleSet(6, system);
        rules.AddRule("-A web -t mangle -p tcp -j ACCEPT");
        var rule = rules.AddRule("-A web -t mangle -j RETURN");
        rule.Counters = new PacketCounters(512, 13);

        using var client = system.GetTableAdapter(6);
        client.StartTransaction();
        client.InsertRule(rule);
        client.DeleteRule(rule);
        client.EndTransactionCommit();

        var call = Assert.Single(os.Calls);
        Assert.Equal("ip6tables-restore", call.Binary);
        Assert.Equal("*mangle\n-I web 2 -c 13 512 -j RETURN\n-D web -j RETURN\nCOMMIT\n\n",
            call.Text.Replace("\r", ""));
    }

    [Fact]
    public void WrappedRestoreAndSaveKeepTheirArgumentsAndUseTheRequestedTable()
    {
        var os = new ScriptedSystem { Respond = (_, _) => new("*nat\n:web - [0:0]\nCOMMIT") };
        var adapter = new IPTablesRestoreAdapter("env iptables-restore", "env iptables-save");
        using var client = new IpTablesSystem(os, adapter).GetTableAdapter(4);

        Assert.True(client.ListRules("nat").HasChain("web", "nat"));
        client.StartTransaction();
        client.AddRule("-t nat -A web -j RETURN");
        client.EndTransactionCommit();

        Assert.All(os.Calls, call => Assert.Equal("env", call.Binary));
        Assert.Equal(new[] { "iptables-save -c -t nat", "iptables-restore --noflush --noclear" },
            os.Calls.Select(call => call.Arguments));
        Assert.StartsWith("*nat\n", os.Calls[1].Text.Replace("\r", ""));
    }

    [Theory]
    [InlineData(":outside - [0:0]\n*filter\nCOMMIT")]
    [InlineData("*filter\n:INPUT ACCEPT\nCOMMIT")]
    [InlineData("*filter\n: - [0:0]\nCOMMIT")]
    [InlineData("*filter\n[1:2] not-a-rule\nCOMMIT")]
    [InlineData("*filter\n:web - [0:0]\n:web - [0:0]\nCOMMIT")]
    public void InvalidSnapshotNeverBecomesARestoreBatch(string saved)
    {
        var os = new ScriptedSystem { Respond = (_, _) => new(saved) };
        var system = new IpTablesSystem(os, new IPTablesRestoreAdapter());
        var desired = new IpTablesRuleSet(4, new[] { "-A web -j DROP" }, system);

        Assert.Throws<IpTablesNetException>(() => desired.Sync(new DefaultRuleSync()));

        var call = Assert.Single(os.Calls);
        Assert.Equal("iptables-save", call.Binary);
        Assert.True(call.Process.IsDisposed);
    }

    [Fact]
    public void EmptyLibrarySyncAllowsRepeatedCommitAndSkipsUnopenedTables()
    {
        var os = new ScriptedSystem();
        var system = new IpTablesSystem(os, new IPTablesLibAdapter());
        var desired = new IpTablesRuleSet(6, system);
        var sync = new DefaultRuleSync { TableOrder = new[] { "mangle", "mangle", "filter" } };
        desired.Sync(sync, canDeleteChain: _ => throw new InvalidOperationException("Unexpected chain"));
        using var client = system.GetTableAdapter(6);
        client.EndTransactionCommit();
        client.StartTransaction();
        Assert.Throws<IpTablesNetException>(() => client.Dispose());
        client.EndTransactionRollback();
        Assert.Empty(os.Calls);
    }

    [Fact]
    public void LibraryChecksChainLengthBeforeInvokingTheBinary()
    {
        var os = new ScriptedSystem();
        using var client = new IpTablesSystem(os, new IPTablesLibAdapter()).GetTableAdapter(4);
        var name = new string('a', 30);
        client.AddChain("filter", name);
        Assert.Throws<IpTablesNetException>(() => client.AddChain("filter", name + "b"));
        Assert.Equal("-t filter -N " + name, Assert.Single(os.Calls).Arguments);
    }

    private sealed class MissingSnapshotClient(IpTablesSystem system)
        : IPTablesBinaryAdapterClient(4, system, "iptables")
    {
        public override IpTablesChainSet ListRules(string table) => null;
    }

    [Fact]
    public void MissingSnapshotIsDistinctFromMissingChain()
    {
        var system = new IpTablesSystem(null, new IPTablesBinaryAdapter());
        using var client = new MissingSnapshotClient(system);
        var error = Assert.Throws<IpTablesNetException>(() => system.GetChain(client, "mangle", "web"));
        Assert.Contains("mangle", error.Message);
    }
}
