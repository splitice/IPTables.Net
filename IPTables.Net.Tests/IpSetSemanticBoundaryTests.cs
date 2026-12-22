using System.Collections.Generic;
using System.Linq;
using IPTables.Net.IpSet;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.DataTypes;
using IPTables.Net.Iptables.Helpers;
using IPTables.Net.TestFramework;

namespace IPTables.Net.Tests;

public class IpSetSemanticBoundaryTests
{
    [Theory]
    [InlineData("hash:ip,port,net", "192.0.2.1,tcp:443,198.51.100.123/24", "192.0.2.1,tcp:443,198.51.100.0/24")]
    [InlineData("hash:net,port", "192.0.2.123/24,tcp:443", "192.0.2.0/24,tcp:443")]
    public void TupleComponentsKeepTheirAddressSlots(string type, string input, string expected)
    {
        var sets = new IpSetSets(new[] { "create demo " + type, "add demo " + input }, null);
        var set = Assert.Single(sets.Sets);
        Assert.Contains(type, set.GetCommand());
        Assert.Equal("add demo " + expected, Assert.Single(set.GetEntryCommands()));
        var saved = new IpSetSets(new[] { set.GetFullCommand(), Assert.Single(set.GetEntryCommands()) }, null);
        Assert.Equal(expected, Assert.Single(Assert.Single(saved.Sets).Entries).GetKeyCommand());
    }

    [Fact]
    public void ExplicitPermanentTimeoutAndOmittedTimeoutHaveDistinctMeaning()
    {
        var plain = IpSetSet.Parse("demo hash:ip", null);
        var enabled = IpSetSet.Parse("demo hash:ip timeout 0", null);
        Assert.False(plain.HasTimeout);
        Assert.True(enabled.HasTimeout);
        Assert.False(plain.SetEquals(enabled));
        Assert.EndsWith(" timeout 0", enabled.GetCommand());
        var sets = new IpSetSets(new[] { "create demo hash:ip timeout 60" }, null);
        var inherited = IpSetEntry.Parse("demo 192.0.2.1", sets);
        var permanent = IpSetEntry.Parse("demo 192.0.2.1 timeout 0", sets);
        Assert.NotEqual(inherited, permanent);
        Assert.Equal(2, new HashSet<IpSetEntry> { inherited, permanent }.Count);
        Assert.Single(new HashSet<IpSetEntry>(new[] { inherited, permanent }, IpSetEntryKeyComparer.Instance));
        Assert.Equal("add demo 192.0.2.1", inherited.GetFullCommand());
        Assert.Equal("add demo 192.0.2.1 timeout 0", permanent.GetFullCommand());
        Assert.Equal("del demo 192.0.2.1", permanent.GetFullCommand("del"));
        permanent.Timeout = 30;
        Assert.Equal("del demo 192.0.2.1", permanent.GetFullCommand("del"));
    }

    [Theory]
    [InlineData("")]
    [InlineData(" timeout 0")]
    [InlineData(" timeout 60")]
    public void StagingPreservesTimeoutPresenceOnSetsAndEntries(string setTimeout)
    {
        var os = new ScriptedSystem { Respond = (_, args) => new(args == "save" ? "create demo hash:ip hashsize 1024" + setTimeout : "") };
        var system = new IpTablesSystem(os, null);
        var desired = new IpSetSets(new[]
        {
            "create demo hash:ip hashsize 2048" + setTimeout,
            "add demo 192.0.2.1",
            "add demo 192.0.2.2 timeout 0",
            "add demo 192.0.2.3 timeout 30"
        }, system);
        desired.Sync();
        var text = Assert.Single(os.Calls, c => c.Arguments == "restore").Text.Replace("\r", "");
        var name = text.Split(' ')[1];
        Assert.Contains($"maxelem 65536{setTimeout}\n", text);
        Assert.Contains($"add {name} 192.0.2.1\n", text);
        Assert.Contains($"add {name} 192.0.2.2 timeout 0\n", text);
        Assert.Contains($"add {name} 192.0.2.3 timeout 30\n", text);
    }

    [Fact]
    public void NoncanonicalFirstAddressDoesNotRewriteEquivalentMembership()
    {
        Assert.Empty(Sync("hash:ip", new[] { "192.0.2.0", "192.0.2.1" }, new[] { "192.0.2.1/31" }));
    }

    [Fact]
    public void ProgrammaticNetworkKeysAreCanonicalizedWithoutMutatingCallerEntries()
    {
        var os = new ScriptedSystem { Respond = (_, args) => new(args == "save" ? "create demo hash:net\nadd demo 192.0.2.0/24" : "") };
        var desired = new IpSetSets(new[] { "create demo hash:net" }, new IpTablesSystem(os, null));
        var set = Assert.Single(desired.Sets);
        var entry = new IpSetEntry(set, IpCidr.Parse("192.0.2.123/24"));
        set.Entries.Add(entry);
        desired.Sync();
        Assert.Equal("save", Assert.Single(os.Calls).Arguments);
        Assert.Equal("192.0.2.123/24", entry.Cidr.ToString());
        Assert.Contains(entry, set.Entries);
    }

    [Fact]
    public void OverlapRepairPreservesUnrelatedTuplesAndDeletesAggregatesOnce()
    {
        var commands = Sync("hash:ip,port", new[] { "192.0.2.0,tcp:443", "192.0.2.0/31,tcp:80", "192.0.2.1,tcp:80" },
            new[] { "192.0.2.0/31,tcp:80", "192.0.2.0,tcp:443" });
        Assert.Equal(new[] { "del demo 192.0.2.0/31,tcp:80", "add demo 192.0.2.0/31,tcp:80" }, commands);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void OverlappingCoverageIsRebuiltWithoutDuplicateDeletion(bool reverse)
    {
        var current = new[] { "192.0.2.0", "192.0.2.0/29" };
        if (reverse) current = current.Reverse().ToArray();
        Assert.Equal(new[] { "del demo 192.0.2.0/29", "add demo 192.0.2.0/29" }, Sync("hash:ip", current, new[] { "192.0.2.0/29" }));
    }

    [Fact]
    public void RedundantDesiredSubnetsDoNotForceRepeatedRebuilds()
    {
        Assert.Empty(Sync("hash:ip", new[] { "192.0.2.0", "192.0.2.1" }, new[] { "192.0.2.0/31", "192.0.2.1" }));
    }

    [Fact]
    public void DeletingAnAggregateCannotCountItsDeletedHostAsRetained()
    {
        Assert.Equal(new[] { "del demo 192.0.2.0/30", "add demo 192.0.2.0" },
            Sync("hash:ip", new[] { "192.0.2.0/30", "192.0.2.0" }, new[] { "192.0.2.0" }));
    }

    [Fact]
    public void BitmapPortSetsCanBeReusedAcrossAddressFamilies()
    {
        var sets = new IpSetSets(null);
        foreach (var family in new[] { 4, 6 })
        {
            var rule = IpTablesRule.Parse("-A INPUT -p tcp -j ACCEPT", null, new IpTablesChainSet(family));
            PortRangeHelpers.DestinationPortIpSetter(rule, new() { new PortOrRange(443) }, "ports", sets);
        }
        var set = Assert.Single(sets.Sets);
        var saved = IpSetSet.Parse(set.GetCommand(), null);
        Assert.True(set.SetEquals(saved));
    }

    private static List<string> Sync(string type, string[] current, string[] wanted)
    {
        var os = new MockIpsetSystemFactory();
        var adapter = new MockIpsetBinaryAdapter(os);
        var system = new IpTablesSystem(os, null, adapter);
        IpSetSets Build(string[] entries) => new IpSetSets(new[] { "create demo " + type }.Concat(entries.Select(e => "add demo " + e)), system);
        adapter.SetSets(Build(current));
        Build(wanted).Sync(transactional: false);
        return os.Commands.Select(c => c.Value).ToList();
    }
}
