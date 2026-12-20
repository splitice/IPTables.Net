using System.Linq;
using IPTables.Net.Exceptions;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.Adapter;
using IPTables.Net.Iptables.TableSync;

namespace IPTables.Net.Tests;

public class SyncFailureRecoveryTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void FailedSecondTableReadPreventsChangesToEitherTable(bool restore)
    {
        var os = new ScriptedSystem
        {
            Respond = (_, args) => args == "-c -t filter"
                ? new("*filter\nCOMMIT")
                : new("*mangle\nCOMMIT", "permission denied", 1)
        };
        var system = new IpTablesSystem(os, restore ? new IPTablesRestoreAdapter() : new IPTablesBinaryAdapter());
        var desired = new IpTablesRuleSet(4, new[] { "-A managed -j DROP", "-A managed -t mangle -j RETURN" }, system);

        var error = Assert.Throws<IpTablesNetException>(() => desired.Sync(new DefaultRuleSync()));

        Assert.Contains("permission denied", error.Message);
        Assert.Equal(new[] { "-c -t filter", "-c -t mangle" }, os.Calls.Select(c => c.Arguments));
        Assert.All(os.Calls, call =>
        {
            Assert.Equal("iptables-save", call.Binary);
            Assert.True(call.Process.IsDisposed);
        });
    }

    [Fact]
    public void CleanupKeepsSameNamedChainInAnotherTable()
    {
        var os = new ScriptedSystem
        {
            Respond = (_, args) => args switch
            {
                "-c -t filter" => new("*filter\n:shared - [0:0]\nCOMMIT"),
                "-c -t mangle" => new("*mangle\n:shared - [0:0]\n:keep - [0:0]\nCOMMIT"),
                _ => new()
            }
        };
        var system = new IpTablesSystem(os, new IPTablesRestoreAdapter());
        var desired = new IpTablesRuleSet(6, system);
        desired.AddChain("shared", "filter");
        desired.AddChain("keep", "mangle");

        desired.Sync(new DefaultRuleSync(), canDeleteChain: _ => true);

        var cleanup = Assert.Single(os.Calls, call => call.Binary == "ip6tables-restore");
        Assert.Equal("*mangle\n-X shared\nCOMMIT\n\n", cleanup.Text.Replace("\r", ""));
    }

    [Fact]
    public void FailedRestoreCommitDoesNotPoisonClientOrReplayRejectedRules()
    {
        var os = new ScriptedSystem { Respond = (_, _) => new("", "line 2 failed", 1) };
        var system = new IpTablesSystem(os, new IPTablesRestoreAdapter());
        var sync = new DefaultRuleSync();
        var rejected = new IpTablesRuleSet(4, new[] { "-A INPUT -j DROP" }, system);
        var accepted = new IpTablesRuleSet(4, new[] { "-A OUTPUT -j RETURN" }, system);
        var input = new IpTablesChain("filter", "INPUT", 4, system);
        var output = new IpTablesChain("filter", "OUTPUT", 4, system);
        using var client = system.GetTableAdapter(4);
        try
        {
            var failure = Assert.Throws<IpTablesNetException>(() => input.Sync(client, rejected.Rules, sync));
            Assert.Contains("line 2 failed", failure.Message);
            os.Respond = (_, _) => new();
            output.Sync(client, accepted.Rules, sync);
        }
        finally
        {
            client.EndTransactionRollback();
        }

        Assert.Equal(2, os.Calls.Count);
        Assert.Equal("*filter\n-A OUTPUT -j RETURN\nCOMMIT\n\n", os.Calls[1].Text.Replace("\r", ""));
    }

    [Fact]
    public void RejectedRestorePreservesChainSoRetryStillEmitsEveryChange()
    {
        var os = new ScriptedSystem { Respond = (_, _) => new("", "line 3 failed", 1) };
        var system = new IpTablesSystem(os, new IPTablesRestoreAdapter());
        var current = new IpTablesRuleSet(4, new[] { "-A INPUT -j DROP" }, system);
        var desired = new IpTablesRuleSet(4, new[] { "-A INPUT -p tcp -j ACCEPT", "-A INPUT -j RETURN" }, system);
        var chain = current.Chains.GetChain("INPUT", "filter");
        var original = Assert.Single(chain.Rules);
        var sync = new DefaultRuleSync();
        using var client = system.GetTableAdapter(4);
        try
        {
            Assert.Throws<IpTablesNetException>(() => chain.Sync(client, desired.Rules, sync));
            Assert.Same(original, Assert.Single(chain.Rules));
            os.Respond = (_, _) => new();
            chain.Sync(client, desired.Rules, sync);
        }
        finally
        {
            client.EndTransactionRollback();
        }

        Assert.Equal(2, os.Calls.Count);
        Assert.All(os.Calls, call => Assert.Equal(
            "*filter\n-D INPUT 1\n-A INPUT -p tcp -j ACCEPT\n-A INPUT -j RETURN\nCOMMIT\n\n",
            call.Text.Replace("\r", "")));
        Assert.Equal(desired, current);
    }

    [Fact]
    public void ImmediateBinaryRetryKeepsChangesThatAlreadySucceeded()
    {
        var os = new ScriptedSystem
        {
            Respond = (_, args) => args == "-A INPUT -j DROP" ? new("", "rejected", 1) : new()
        };
        var system = new IpTablesSystem(os, new IPTablesBinaryAdapter());
        var desired = new IpTablesRuleSet(4, new[] { "-A INPUT -p tcp -j ACCEPT", "-A INPUT -j DROP" }, system);
        var chain = new IpTablesChain("filter", "INPUT", 4, system);
        using var client = system.GetTableAdapter(4);
        var sync = new DefaultRuleSync();

        Assert.Throws<IpTablesNetException>(() => chain.Sync(client, desired.Rules, sync));
        Assert.Equal("-A INPUT -p tcp -j ACCEPT", Assert.Single(chain.Rules).GetActionCommand());
        os.Respond = (_, _) => new();
        chain.Sync(client, desired.Rules, sync);

        Assert.Equal(new[] { "-A INPUT -p tcp -j ACCEPT", "-A INPUT -j DROP", "-A INPUT -j DROP" },
            os.Calls.Select(c => c.Arguments));
        Assert.True(chain.CompareRules(desired.Chains.GetChain("INPUT", "filter")));
    }

    [Fact]
    public void FailedReplacementRestoresOriginalRuleAndCanRetryAtSamePosition()
    {
        var os = new ScriptedSystem { Respond = (_, _) => new("", "rejected", 1) };
        var system = new IpTablesSystem(os, new IPTablesBinaryAdapter());
        var current = new IpTablesRuleSet(6, new[]
        {
            "-A custom -t mangle -p tcp -j RETURN",
            "-A custom -t mangle -j DROP"
        }, system);
        var chain = current.Chains.GetChain("custom", "mangle");
        var original = chain.Rules[1];
        var desired = new IpTablesRuleSet(6, system);
        var replacement = desired.AddRule("-A custom -t mangle -j ACCEPT");
        replacement.Counters = new PacketCounters(bytes: 345, packets: 12);

        Assert.Throws<IpTablesNetException>(() => original.ReplaceRule(replacement));
        Assert.Same(original, chain.Rules[1]);
        os.Respond = (_, _) => new();
        original.ReplaceRule(replacement);

        Assert.Equal(2, os.Calls.Count);
        Assert.All(os.Calls, call =>
        {
            Assert.Equal("ip6tables", call.Binary);
            Assert.Equal("-R custom 2 -t mangle -c 12 345 -j ACCEPT", call.Arguments);
        });
        Assert.Same(chain, chain.Rules[1].Chain);
        Assert.Same(desired.Chains.GetChain("custom", "mangle"), replacement.Chain);
        Assert.True(chain.Rules[1].Compare(replacement));
    }

    [Fact]
    public void CleanupRetryRediscoversCommittedChangesAndOnlyDeletesObsoleteChains()
    {
        var adapter = new RecordingAdapter();
        var system = new IpTablesSystem(null, adapter);
        var desired = new IpTablesRuleSet(4, new[] { "-A keep -j ACCEPT" }, system);
        var committed = false;
        var failed = false;
        adapter.Read = _ =>
        {
            var snapshot = committed ? desired.DeepClone() : new IpTablesRuleSet(4, system);
            snapshot.AddChain("old", "filter");
            return snapshot.Chains;
        };
        adapter.OnCall = call =>
        {
            if (call == "commit") committed = true;
            if (call == "delete filter/old" && !failed)
            {
                failed = true;
                throw new IpTablesNetExceptionErrno("try again", 11);
            }
        };

        desired.Sync(new DefaultRuleSync(), canDeleteChain: _ => true, maxRetries: 1);

        Assert.Equal(new[]
        {
            "start", "read filter", "create filter/keep", "add -A keep -j ACCEPT", "commit",
            "start", "read filter", "delete filter/old", "rollback",
            "start", "read filter", "commit",
            "start", "read filter", "delete filter/old", "commit", "dispose"
        }, adapter.Log);
    }
}
