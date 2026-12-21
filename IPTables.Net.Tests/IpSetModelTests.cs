using System.Collections.Generic;
using IPTables.Net.Exceptions;
using IPTables.Net.IpSet;
using IPTables.Net.Iptables.DataTypes;

namespace IPTables.Net.Tests;

public class IpSetModelTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ConstructorsSnapshotCollectionsAndDeduplicateByEntryKey(bool bitmap)
    {
        var template = IpSetSet.Parse(bitmap ? "demo bitmap:port range 1-1000" : "demo hash:ip", null);
        var key = bitmap ? "443" : "192.0.2.1";
        var first = IpSetEntry.ParseFromParts(template, key);
        var second = IpSetEntry.ParseFromParts(template, key);
        second.Timeout = 30;
        var members = new HashSet<IpSetEntry> { first, second };
        var options = new List<string> { "counters" };

        var copy = bitmap
            ? new IpSetSet(template.Type, "demo", 60, "inet", null, IpSetSyncMode.SetAndEntries,
                template.BitmapRange, entries: members)
            : new IpSetSet(template.Type, "demo", 60, "inet", null, IpSetSyncMode.SetAndEntries,
                options, members);
        members.Clear();
        options.Clear();

        Assert.Equal(key, Assert.Single(copy.Entries).GetKeyCommand());
        Assert.Equal(bitmap ? "create demo bitmap:port range 1-1000 timeout 60"
            : "create demo hash:ip family inet hashsize 1024 maxelem 65536 timeout 60 counters", copy.GetFullCommand());
    }

    [Fact]
    public void EntryEqualityIncludesOwnerAndTimeoutWhileMembershipUsesJustTheKey()
    {
        var set = IpSetSet.Parse("first hash:ip timeout 60", null);
        var other = IpSetSet.Parse("other hash:ip timeout 60", null);
        var entry = IpSetEntry.ParseFromParts(set, "192.0.2.1");
        var sameKey = IpSetEntry.ParseFromParts(other, "192.0.2.1");
        var differentKey = IpSetEntry.ParseFromParts(set, "192.0.2.2");
        var expiring = IpSetEntry.ParseFromParts(set, "192.0.2.1");
        expiring.Timeout = 10;

        Assert.True(entry.Equals(entry));
        Assert.False(entry.Equals(null));
        Assert.False(entry.Equals(entry.GetKeyCommand()));
        Assert.NotEqual(entry, sameKey);
        Assert.NotEqual(entry, differentKey);
        Assert.NotEqual(entry, expiring);
        var keys = IpSetEntryKeyComparer.Instance;
        Assert.True(keys.Equals(entry, sameKey));
        Assert.True(keys.Equals(entry, expiring));
        Assert.False(keys.Equals(null, entry));
        Assert.False(keys.Equals(entry, null));
        Assert.True(keys.Equals(null, null));
    }

    [Fact]
    public void ManuallyConstructedKeysPreserveMacIdentityAndRejectEmptyEntries()
    {
        var set = IpSetSet.Parse("demo hash:ip", null);
        var address = IpCidr.Parse("192.0.2.1");
        var first = new IpSetEntry(set, address, mac: "02:00:00:00:00:01");
        var second = new IpSetEntry(set, address, mac: "02:00:00:00:00:02");

        Assert.Equal("192.0.2.1,02:00:00:00:00:01", first.GetKeyCommand());
        Assert.True(set.Entries.Add(first));
        Assert.True(set.Entries.Add(second));
        Assert.False(set.Entries.Add(new IpSetEntry(set, address, mac: first.Mac)));
        Assert.Throws<IpTablesNetException>(() => new IpSetEntry(set).GetKeyCommand());
    }

    [Theory]
    [InlineData(IpSetType.Ip)]
    [InlineData(IpSetType.Hash)]
    [InlineData(IpSetType.Bitmap)]
    public void IncompleteTypesDoNotProduceASetDescriptor(IpSetType type)
    {
        Assert.Null(IpSetTypeHelper.TypeToString(type));
    }

    [Fact]
    public void UnsupportedStorageCannotReplaceAnExistingSet()
    {
        var sets = new IpSetSets(new[] { "create demo hash:ip", "add demo 192.0.2.1" }, null);

        Assert.Throws<IpTablesNetException>(() => sets.Accept("create demo unknown:ip", null));

        Assert.Equal("add demo 192.0.2.1", Assert.Single(Assert.Single(sets.Sets).GetEntryCommands()));
    }
}
