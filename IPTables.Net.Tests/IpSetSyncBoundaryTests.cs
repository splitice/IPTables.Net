using System;
using System.IO;
using System.Linq;
using SystemInteract;
using IPTables.Net.Exceptions;
using IPTables.Net.IpSet;
using IPTables.Net.IpSet.Adapter;
using IPTables.Net.TestFramework;

namespace IPTables.Net.Tests;

public class IpSetSyncBoundaryTests
{
    [Theory]
    [InlineData("add demo")]
    [InlineData("add demo timeout 30")]
    [InlineData("add demo packets 1 bytes 40")]
    [InlineData("add demo bytes 40")]
    public void SavedEntryWithoutAKeyCannotRegisterAPhantomMember(string command)
    {
        var sets = new IpSetSets(new[] { "create demo hash:ip timeout 60 counters" }, null);

        Assert.Throws<IpTablesNetException>(() => sets.Accept(command, null));

        Assert.Empty(Assert.Single(sets.Sets).Entries);
    }

    [Fact]
    public void MalformedSaveAbortsSyncBeforeDeletingAnySets()
    {
        const string saved = "create retired hash:ip\ncreate live hash:ip\nadd live 192.0.2.1\nadd live timeout 30";
        var os = new ScriptedSystem { Respond = (_, args) => new(args == "save" ? saved : "") };
        var system = new IpTablesSystem(os, null);

        Assert.Throws<IpTablesNetException>(() => new IpSetSets(system).Sync(_ => true));

        Assert.Equal("save", Assert.Single(os.Calls).Arguments);
        Assert.False(system.SetAdapter.InTransaction);
    }

    [Fact]
    public void IncompatibleSetDiscardsEarlierQueuedChangesAndAllowsCleanRetry()
    {
        var os = new ScriptedSystem { Respond = (_, args) => new(args == "save" ? "create live hash:net" : "") };
        var system = new IpTablesSystem(os, null);
        var desired = new IpSetSets(new[]
        {
            "create staging hash:ip",
            "add staging 192.0.2.1",
            "create live hash:ip"
        }, system);

        var error = Assert.Throws<IpTablesNetException>(() => desired.Sync());

        Assert.Contains("live", error.Message);
        Assert.False(system.SetAdapter.InTransaction);
        Assert.Equal("save", Assert.Single(os.Calls).Arguments);

        new IpSetSets(new[] { "create live hash:net", "add live 192.0.2.0/24" }, system).Sync();
        Assert.Equal("add live 192.0.2.0/24\n", Assert.Single(os.Calls, c => c.Arguments == "restore").Text.Replace("\r", ""));
    }

    [Fact]
    public void FailedCommitWithoutStderrIsReportedAndRetryRechecksMembership()
    {
        var saved = "create demo hash:ip";
        var os = new ScriptedSystem { Respond = (_, args) => args == "save" ? new(saved) : new(Exit: 1) };
        var system = new IpTablesSystem(os, null);
        var desired = new IpSetSets(new[] { saved, "add demo 192.0.2.1" }, system);

        Assert.Throws<IpTablesNetException>(() => desired.Sync());
        Assert.False(system.SetAdapter.InTransaction);
        Assert.Equal("add demo 192.0.2.1\n", os.Calls.Last().Text.Replace("\r", ""));

        // The command may already have been applied before restore failed.
        saved += "\nadd demo 192.0.2.1";
        desired.Sync();
        Assert.Equal(new[] { "save", "restore", "save" }, os.Calls.Select(c => c.Arguments));
        Assert.All(os.Calls, c => Assert.True(c.Process.IsDisposed));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void BrokenRestorePipeCannotReportACommittedTransaction(bool closedAtStart)
    {
        using var input = new BrokenPipeWriter();
        if (closedAtStart) input.Close();
        var process = new MockIptablesSystemProcess(input: input);
        var adapter = new IpSetBinaryAdapter(new RestoreSystem(process));
        adapter.StartTransaction();
        adapter.DestroySet("one");
        adapter.DestroySet("two");
        adapter.DestroySet("three");

        Assert.Throws<IOException>(() => adapter.EndTransactionCommit());

        Assert.Equal(closedAtStart ? 0 : 2, input.Attempts);
        Assert.True(process.IsDisposed);
        Assert.False(adapter.InTransaction);
    }

    private sealed class BrokenPipeWriter() : StreamWriter(new MemoryStream())
    {
        public int Attempts { get; private set; }
        public override void WriteLine(string value)
        {
            if (++Attempts == 2) throw new IOException("broken pipe");
            base.WriteLine(value);
        }
    }

    private sealed class RestoreSystem(ISystemProcess process) : ISystemFactory
    {
        public ISystemProcess StartProcess(string command, string arguments) => process;
        public Stream Open(string path, FileMode mode, FileAccess access) => throw new NotSupportedException();
    }

    [Fact]
    public void RefreshByNameReplacesOnlyTheRequestedSetAndNormalizesHostBits()
    {
        var os = new ScriptedSystem
        {
            Respond = (_, _) => new("create users hash:net\nadd users 192.0.2.123/24\nadd users 192.0.2.0/24")
        };
        var system = new IpTablesSystem(os, null);
        var sets = new IpSetSets(new[] { "create users hash:net", "add users 198.51.100.0/24", "  ", "create other hash:ip" }, system);
        var other = sets.GetSetByName("other");

        var refreshed = sets.GetSetByName("users", fromSystem: true);

        Assert.Equal("save users", Assert.Single(os.Calls).Arguments);
        Assert.Equal("add users 192.0.2.0/24", Assert.Single(refreshed.GetEntryCommands()));
        Assert.Same(refreshed, sets.GetSetByName("users"));
        Assert.Same(other, sets.GetSetByName("other"));
    }

    [Fact]
    public void OverlappingSavedMembershipIsReconciledWithoutTouchingUnrelatedHosts()
    {
        const string config = "create demo hash:ip";
        const string subnet = "add demo 192.0.2.0/31";
        const string unrelated = "add demo 198.51.100.5";
        var saved = string.Join("\n", config, subnet, "add demo 192.0.2.1", unrelated);
        var os = new ScriptedSystem { Respond = (_, args) => new(args == "save" ? saved : "") };
        var desired = new IpSetSets(new[] { config, subnet, unrelated }, new IpTablesSystem(os, null));

        desired.Sync();

        var restore = Assert.Single(os.Calls, c => c.Arguments == "restore");
        Assert.Equal("del demo 192.0.2.0/31\nadd demo 192.0.2.0/31\n", restore.Text.Replace("\r", ""));
    }

    [Fact]
    public void ImmediateEntryFailureStopsBeforeAddingOrDestroyingOtherSets()
    {
        const string saved = "create ports bitmap:port range 1-1024\nadd ports 80\ncreate retired hash:ip";
        var os = new ScriptedSystem
        {
            Respond = (_, args) => args == "save" ? new(saved) : new(Error: "delete failed", Exit: 1)
        };
        var system = new IpTablesSystem(os, null);
        var desired = new IpSetSets(new[] { "create ports bitmap:port range 1-1024", "add ports 443" }, system);

        var error = Assert.Throws<IpTablesNetException>(() => desired.Sync(_ => true, transactional: false));

        Assert.Contains("ports", error.Message);
        Assert.Contains("delete failed", Assert.IsType<IpTablesNetException>(error.InnerException).Message);
        Assert.Equal(new[] { "save", "del ports 80" }, os.Calls.Select(c => c.Arguments));
        Assert.False(system.SetAdapter.InTransaction);
    }

    [Fact]
    public void PopulateOnCreateSeedsReplacementOnceAndPreservesSubsequentRuntimeChanges()
    {
        const string config = "create demo hash:ip family inet hashsize 1024 maxelem 65536 timeout 600 bucketsize 8 counters";
        var saved = "create demo hash:ip timeout 600 counters\nadd demo 192.0.2.1 timeout 410";
        var os = new ScriptedSystem { Respond = (_, args) => new(args == "save" ? saved : "") };
        var system = new IpTablesSystem(os, null);
        var desired = new IpSetSets(new[] { config, "add demo 192.0.2.2 timeout 300" }, system);
        Assert.Single(desired.Sets).SyncMode = IpSetSyncMode.SetAndEntriesOnCreate;

        desired.Sync();

        var restore = Assert.Single(os.Calls, c => c.Arguments == "restore");
        var stagingName = restore.Text.Split(' ')[1];
        Assert.Equal($"create {stagingName} hash:ip family inet hashsize 1024 maxelem 65536 timeout 600 bucketsize 8 counters\n" +
                     $"add {stagingName} 192.0.2.2 timeout 300\nswap {stagingName} demo\ndestroy {stagingName}\n", restore.Text.Replace("\r", ""));
        saved = config + "\nadd demo 192.0.2.3 timeout 120 packets 2 bytes 128";
        os.Calls.Clear();
        desired.Sync();
        Assert.Equal("save", Assert.Single(os.Calls).Arguments);
    }

    [Fact]
    public void PartialCidrExpansionOnlyReplacesMembersOfTheSameTuple()
    {
        const string config = "create demo hash:ip,port,ip";
        const string other = "add demo 192.0.2.1,tcp:443,198.51.100.2";
        const string saved = config + "\nadd demo 192.0.2.0,tcp:443,198.51.100.1\n" + other;
        var os = new ScriptedSystem { Respond = (_, args) => new(args == "save" ? saved : "") };
        var desired = new IpSetSets(new[] { config, "add demo 192.0.2.0/31,tcp:443,198.51.100.1", other },
            new IpTablesSystem(os, null));

        desired.Sync();

        var restore = Assert.Single(os.Calls, c => c.Arguments == "restore");
        Assert.Equal("del demo 192.0.2.0,tcp:443,198.51.100.1\nadd demo 192.0.2.0/31,tcp:443,198.51.100.1\n",
            restore.Text.Replace("\r", ""));
    }
}
