using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Linq;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.Modules.Comment;
using IPTables.Net.Iptables.Modules.Core;
using IPTables.Net.Iptables.Modules.Tcp;
using ModuleMap = IPTables.Net.Supporting.OrderedDictionary<string, int>;
using Pair = System.Collections.Generic.KeyValuePair<string, int>;

namespace IPTables.Net.Tests;

public class OrderedDictionaryTests
{
    [Fact]
    public void IndexedModuleInsertionUsesTheSameOrderForInspectionAndRendering()
    {
        var rule = IpTablesRule.Parse("-A INPUT -p tcp -j ACCEPT -m tcp --dport 443", null, new IpTablesChainSet(4));
        rule.GetModuleOrLoad<CommentModule>("comment", 1).CommentText = "web";

        Assert.Equal("-A INPUT -p tcp -j ACCEPT -m comment --comment web -m tcp --dport 443",
            rule.GetActionCommand());
        Assert.Collection(rule.ModuleData,
            module => Assert.IsType<CoreModule>(module),
            module => Assert.IsType<CommentModule>(module),
            module => Assert.IsType<TcpModule>(module));

        Assert.True(rule.RemoveModule("comment"));
        Assert.False(rule.RemoveModule("comment"));
        Assert.Equal("-A INPUT -p tcp -j ACCEPT -m tcp --dport 443", rule.GetActionCommand());
    }

    [Fact]
    public void IndexAndKeyWritesKeepLiveViewsInLogicalOrder()
    {
        var map = new ModuleMap(2);
        var keys = map.Keys;
        var values = map.Values;
        Assert.Equal(0, map.Add("core", 1));
        map["tcp"] = 2;
        map.Insert(1, "comment", 3);
        map["comment"] = 4;
        map[2] = 5;

        Assert.Equal(1, map.IndexOfKey("comment"));
        Assert.Equal(4, map[1]);
        Assert.Equal(5, map["tcp"]);
        Assert.Equal(new[] { "core", "comment", "tcp" }, keys);
        Assert.Equal(new[] { 1, 4, 5 }, values);

        map.RemoveAt(0);
        Assert.False(map.TryGetValue("core", out _));
        Assert.True(map.Remove("comment"));
        Assert.False(map.Remove("missing"));
        Assert.Equal("tcp", Assert.Single(keys));
        Assert.Equal(5, Assert.Single(values));
        map.Clear();
        Assert.Empty(keys);
        Assert.Empty(values);
        Assert.Equal(0, map.Add("udp", 6));
    }

    [Fact]
    public void CustomComparerAppliesToIndexLookupUpdatesDuplicatesAndRemoval()
    {
        var map = new ModuleMap(StringComparer.OrdinalIgnoreCase) { { "core", 1 }, { "tcp", 2 } };

        Assert.Throws<ArgumentException>(() => map.Insert(0, "TCP", 3));
        map["TCP"] = 4;
        Assert.Equal(1, map.IndexOfKey("Tcp"));
        Assert.Equal(4, map[1]);
        Assert.Equal(map.Keys, map.Select(pair => pair.Key));
        Assert.True(map.Remove("CoRe"));
        Assert.Equal(-1, map.IndexOfKey("core"));
        Assert.Equal(4, Assert.Single(map).Value);
    }

    [Fact]
    public void RemovingAPairRequiresBothKeyAndValueToMatch()
    {
        ICollection<Pair> pairs = new ModuleMap();
        pairs.Add(new Pair("tcp", 1));

        Assert.False(pairs.Remove(new Pair("tcp", 2)));
        Assert.Contains(new Pair("tcp", 1), pairs);
        Assert.True(pairs.Remove(new Pair("tcp", 1)));
        Assert.Empty(pairs);
    }

    [Fact]
    public void InterfaceCopiesAndEnumeratorsRespectIndexedInsertion()
    {
        var map = new ModuleMap();
        IDictionary<string, int> generic = map;
        IOrderedDictionary ordered = map;
        IDictionary dictionary = map;
        generic.Add("tcp", 2);
        ordered.Insert(0, "core", 1);
        dictionary.Add("comment", 3);
        ordered[1] = 4;
        dictionary["comment"] = 5;

        Assert.Equal(4, dictionary["tcp"]);
        Assert.Equal(5, ordered[2]);
        Assert.True(dictionary.Contains("core"));
        var expected = new[] { new Pair("core", 1), new Pair("tcp", 4), new Pair("comment", 5) };
        var destination = new Pair[4];
        generic.CopyTo(destination, 1);
        Assert.Equal(expected, destination[1..]);
        dictionary.CopyTo(destination, 0);
        Assert.Equal(expected, destination[..3]);
        Assert.Equal(expected, ReadPairs(ordered.GetEnumerator()));
        Assert.Equal(expected, ReadPairs(dictionary.GetEnumerator()));
        Assert.Equal(new[] { "core", "tcp", "comment" }, dictionary.Keys.Cast<string>());
        Assert.Equal(new[] { 1, 4, 5 }, dictionary.Values.Cast<int>());
        dictionary.Remove("tcp");
        Assert.Equal(5, ordered[1]);
    }

    private static IEnumerable<Pair> ReadPairs(IDictionaryEnumerator iterator)
    {
        while (iterator.MoveNext())
            yield return new Pair((string)iterator.Key, (int)iterator.Value);
    }

    [Fact]
    public void InvalidIndicesAndUntypedWritesDoNotChangeExistingEntries()
    {
        var map = new ModuleMap { { "core", 1 } };
        IOrderedDictionary ordered = map;

        Assert.Throws<ArgumentOutOfRangeException>(() => map.Insert(-1, "tcp", 2));
        Assert.Throws<ArgumentOutOfRangeException>(() => map.Insert(2, "tcp", 2));
        Assert.Throws<ArgumentOutOfRangeException>(() => map[1] = 2);
        Assert.Throws<ArgumentOutOfRangeException>(() => map.RemoveAt(1));
        Assert.Throws<ArgumentNullException>(() => ordered.Add(null, 2));
        Assert.Throws<ArgumentException>(() => ordered.Add(1, 2));
        Assert.Throws<ArgumentNullException>(() => ordered[0] = null);
        Assert.Throws<ArgumentException>(() => ordered[0] = "invalid");
        Assert.Equal(new Pair("core", 1), Assert.Single(map));
    }
}
