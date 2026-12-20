using System;
using System.Linq;
using System.Net.Sockets;
using IPTables.Net.Exceptions;
using IPTables.Net.Iptables;

namespace IPTables.Net.Tests;

public class ChainIdentityTests
{
    [Fact]
    public void AddingDefaultsTwicePreservesExistingRulesAndTableBoundaries()
    {
        var system = new IpTablesSystem(null, new RecordingAdapter());
        var chains = new IpTablesChainSet(6);
        var existing = chains.AddChain("INPUT", "filter", system);
        var rule = IpTablesRule.Parse("-A INPUT -j ACCEPT", system, chains);
        existing.AddRule(rule);

        chains.AddDefaultChains(system);
        chains.AddDefaultChains("filter", system);

        Assert.Equal(17, chains.Chains.Count());
        Assert.Same(existing, chains.GetChain("INPUT", "filter"));
        Assert.Same(rule, Assert.Single(existing.Rules));
        Assert.True(chains.GetChain("INPUT", "mangle").IsEmpty);
        Assert.False(chains.HasChain("INPUT", "raw"));
        Assert.All(chains, chain =>
        {
            Assert.Equal(6, chain.IpVersion);
            Assert.Same(system, chain.System);
            Assert.True(IPTablesTables.IsInternalChain(chain.Table, chain.Name));
        });
        Assert.Throws<IpTablesNetException>(() => IPTablesTables.GetInternalChains("missing"));
    }

    [Fact]
    public void ChainSetKeysIgnoreHostButDistinguishTableNameAndFamily()
    {
        var system = new IpTablesSystem(null, new RecordingAdapter());
        var chains = new IpTablesChainSet(4);
        var original = chains.GetChainOrAdd("web", "filter", system);
        var otherHost = new IpTablesChain("filter", "web", 4, null);

        Assert.Same(original, chains.GetChainOrAdd("web", "filter", null));
        Assert.True(chains.HasChain(otherHost));
        Assert.False(chains.HasChain(new IpTablesChain("filter", "web", 6, system)));
        Assert.False(chains.HasChain("web", "nat"));
        Assert.Throws<IpTablesNetException>(() => chains.AddChain(otherHost));
        Assert.Throws<IpTablesNetException>(() => chains.AddChain("web", "filter", null));
        chains.RemoveChain(otherHost);
        Assert.Empty(chains);
        Assert.Throws<InvalidOperationException>(() => chains.GetChain("web", "filter"));
    }

    [Fact]
    public void ChainValueIncludesItsHostButExcludesItsMutableRules()
    {
        var system = new IpTablesSystem(null, new RecordingAdapter());
        var chain = new IpTablesChain("filter", "web", 4, system);
        var same = new IpTablesChain("filter", "web", 4, system);
        chain.AddRule(new IpTablesRule(system, chain));

        Assert.True(chain.Equals((object)chain));
        Assert.True(chain.Equals((object)same));
        Assert.Equal(chain.GetHashCode(), same.GetHashCode());
        Assert.False(chain.CompareRules(same));
        Assert.False(chain.Equals((IpTablesChain)null));
        Assert.False(chain.Equals((object)null));
        Assert.False(chain.Equals("web"));
        Assert.NotEqual(chain, new IpTablesChain("filter", "dns", 4, system));
        Assert.NotEqual(chain, new IpTablesChain("mangle", "web", 4, system));
        Assert.NotEqual(chain, new IpTablesChain("filter", "web", 6, system));
        Assert.NotEqual(chain, new IpTablesChain("filter", "web", 4, null));
    }

    [Fact]
    public void ChainKeysHandleUnspecifiedNamesAndNullReferences()
    {
        var key = new IpTablesChainDetailEquality();
        var first = new IpTablesChain(null, null, 4, null);
        var second = new IpTablesChain(null, null, 4, null);
        Assert.True(key.Equals(first, second));
        Assert.Equal(key.GetHashCode(first), key.GetHashCode(second));
        Assert.Equal(first.GetHashCode(), second.GetHashCode());
        Assert.False(key.Equals(null, first));
        Assert.False(key.Equals(second, null));
        Assert.True(key.Equals(null, null));
    }

    [Fact]
    public void RuleSetEqualityIgnoresChainInsertionOrderButPreservesRuleOrder()
    {
        var system = new IpTablesSystem(null, new RecordingAdapter());
        var original = new IpTablesRuleSet(4, new[] { "-A web -j ACCEPT", "-A web -j DROP" }, system);
        original.AddChain("empty", "filter");
        var reordered = new IpTablesRuleSet(4, system);
        reordered.AddChain("empty", "filter");
        reordered.AddRule("-A web -j DROP");
        reordered.AddRule("-A web -j ACCEPT", position: 0);

        Assert.True(original.Equals((object)reordered));
        Assert.Equal(original.GetHashCode(), reordered.GetHashCode());
        Assert.True(original.Equals((object)original));
        Assert.False(original.Equals((object)null));
        Assert.False(original.Equals(original.Chains));
        Assert.True(original.Chains.Equals(original.Chains));
        Assert.False(original.Chains.Equals(null));
        Assert.False(original.Chains.Equals(original));

        reordered.Chains.GetChain("web", "filter").Rules.Reverse();
        Assert.NotEqual(original, reordered);
        var renamed = new IpTablesRuleSet(4, system);
        renamed.AddChain("other", "filter");
        renamed.AddChain("empty", "filter");
        Assert.False(original.Chains.Equals(renamed.Chains));
    }

    [Theory]
    [InlineData(4, AddressFamily.InterNetwork)]
    [InlineData(6, AddressFamily.InterNetworkV6)]
    [InlineData(0, AddressFamily.Unknown)]
    public void EmptySnapshotsKeepFamilyAndHostIdentity(int version, AddressFamily family)
    {
        var set = new IpTablesRuleSet(version, null);
        var copy = set.DeepClone();
        Assert.Equal(family, set.AddressFamily);
        Assert.Equal(set, copy);
        Assert.Equal(set.GetHashCode(), copy.GetHashCode());
        Assert.NotEqual(set, new IpTablesRuleSet(version, new IpTablesSystem(null, new RecordingAdapter())));
    }
}
