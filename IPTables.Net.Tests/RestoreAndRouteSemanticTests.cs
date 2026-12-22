using System;
using System.Linq;
using IPTables.Net.Exceptions;
using IPTables.Net.Iptables.Adapter;
using IPTables.Net.IpUtils.Utils;

namespace IPTables.Net.Tests;

public class RestoreAndRouteSemanticTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RestorePreservesOrderedChainLifetime(bool initiallyLive)
    {
        var os = new ScriptedSystem();
        using var client = new IpTablesSystem(os, new IPTablesRestoreAdapter()).GetTableAdapter(4);
        client.StartTransaction();
        if (!initiallyLive) client.AddChain("filter", "temporary");
        else Assert.True(client.HasChain("filter", "temporary"));
        client.AddRule("-A temporary -j ACCEPT");
        client.DeleteChain("filter", "temporary", true);
        Assert.False(client.HasChain("filter", "temporary"));
        client.AddChain("filter", "temporary");
        Assert.True(client.HasChain("filter", "temporary"));
        client.AddRule("-A temporary -j DROP");
        client.EndTransactionCommit();
        var text = Assert.Single(os.Calls, c => c.Binary == "iptables-restore").Text.Replace("\r", "");
        Assert.Equal("*filter\n" + (initiallyLive ? "" : ":temporary - [0:0]\n") +
            "-A temporary -j ACCEPT\n-F temporary\n-X temporary\n-N temporary\n-A temporary -j DROP\nCOMMIT\n\n", text);
        client.StartTransaction();
        Assert.True(client.HasChain("filter", "temporary"));
        client.EndTransactionRollback();
    }

    [Fact]
    public void LiveQueryFailuresAreNotConvertedToAbsentChains()
    {
        var os = new ScriptedSystem { Respond = (_, _) => new(Error: "permission denied", Exit: 4) };
        using var client = new IpTablesSystem(os, new IPTablesRestoreAdapter()).GetTableAdapter(4);
        client.StartTransaction();
        try { Assert.Throws<IpTablesNetException>(() => client.HasChain("filter", "INPUT")); }
        finally { client.EndTransactionRollback(); }
    }

    [Fact]
    public void NonflushDeletionDoesNotEraseEarlierRuleOperations()
    {
        var os = new ScriptedSystem();
        using var client = new IpTablesSystem(os, new IPTablesRestoreAdapter()).GetTableAdapter(4);
        client.StartTransaction();
        client.AddChain("filter", "temporary");
        client.AddRule("-A temporary -j ACCEPT");
        client.DeleteChain("filter", "temporary");
        client.EndTransactionCommit();
        Assert.Equal("*filter\n:temporary - [0:0]\n-A temporary -j ACCEPT\n-X temporary\nCOMMIT\n\n", Assert.Single(os.Calls).Text.Replace("\r", ""));
    }

    [Fact]
    public void EscapedUnquotedCommentQuoteIsRenderedForRestore()
    {
        var os = new ScriptedSystem();
        using var client = new IpTablesSystem(os, new IPTablesRestoreAdapter()).GetTableAdapter(4);
        client.StartTransaction();
        client.AddRule(@"-A INPUT -m comment --comment a\'b -j ACCEPT");
        client.EndTransactionCommit();
        Assert.Contains("--comment \"a'b\" -j ACCEPT", Assert.Single(os.Calls).Text);
    }

    [Theory]
    [InlineData("-t nat")]
    [InlineData("-tnat")]
    [InlineData("--table nat")]
    [InlineData("--table=nat")]
    [InlineData("-t filter --table nat")]
    public void RawRestoreTableOptionsAreHeadersAndNotRuleArguments(string tableOption)
    {
        var os = new ScriptedSystem();
        using var client = new IpTablesSystem(os, new IPTablesRestoreAdapter()).GetTableAdapter(4);
        client.StartTransaction();
        client.AddRule(tableOption + " -A INPUT -m comment --comment '-t raw' -j ACCEPT");
        client.EndTransactionCommit();
        Assert.Equal("*nat\n-A INPUT -m comment --comment \"-t raw\" -j ACCEPT\nCOMMIT\n\n", Assert.Single(os.Calls).Text.Replace("\r", ""));
    }

    [Fact]
    public void LiteralTableLookingOptionOperandsRemainRuleValues()
    {
        var os = new ScriptedSystem();
        using var client = new IpTablesSystem(os, new IPTablesRestoreAdapter()).GetTableAdapter(4);
        client.StartTransaction();
        client.AddRule("-A INPUT -m comment --comment -t -j ACCEPT");
        client.EndTransactionCommit();
        Assert.StartsWith("*filter\n", Assert.Single(os.Calls).Text);
        Assert.Contains("--comment -t -j ACCEPT", os.Calls[0].Text);
    }

    [Theory]
    [InlineData("--src 192.0.2.1")]
    [InlineData("--dst 198.51.100.1")]
    [InlineData("-4")]
    [InlineData("-6")]
    [InlineData("--ipv4")]
    [InlineData("--ipv6")]
    [InlineData("-ptcp")]
    [InlineData("--protocol=tcp")]
    [InlineData("-mcomment --comment=hello")]
    [InlineData("-mcomment --comment=-t")]
    [InlineData("-p tcp -m tcp --tcp-flags=SYN ACK")]
    [InlineData("-c1 2")]
    public void KnownAliasesAndAttachedOperandsAllowFollowingTableOptions(string options)
    {
        var os = new ScriptedSystem();
        using var client = new IpTablesSystem(os, new IPTablesRestoreAdapter()).GetTableAdapter(4);
        client.StartTransaction();
        client.AddRule("-A INPUT " + options + " -t nat -j ACCEPT");
        client.EndTransactionCommit();
        Assert.Equal("*nat\n-A INPUT " + options + " -j ACCEPT\nCOMMIT\n\n", Assert.Single(os.Calls).Text.Replace("\r", ""));
    }

    [Fact]
    public void OpaqueExtensionArgumentsArePreservedWhenTableIsInTheGlobalPrefix()
    {
        var os = new ScriptedSystem();
        using var client = new IpTablesSystem(os, new IPTablesRestoreAdapter()).GetTableAdapter(4);
        client.StartTransaction();
        client.AddRule("-t nat -A INPUT -m vendor --opaque-option value -j ACCEPT");
        client.EndTransactionCommit();
        Assert.Equal("*nat\n-A INPUT -m vendor --opaque-option value -j ACCEPT\nCOMMIT\n\n", Assert.Single(os.Calls).Text.Replace("\r", ""));
    }

    [Theory]
    [InlineData("-t")]
    [InlineData("--table=''")]
    [InlineData("-t 'nat\nCOMMIT'")]
    [InlineData("-m vendor --opaque-option -t nat")]
    public void InvalidOrAmbiguousRawTableOptionsFailBeforeExecution(string suffix)
    {
        var os = new ScriptedSystem();
        using var client = new IpTablesSystem(os, new IPTablesRestoreAdapter()).GetTableAdapter(4);
        client.StartTransaction();
        try { Assert.Throws<IpTablesNetException>(() => client.AddRule("-A INPUT " + suffix)); }
        finally { client.EndTransactionRollback(); }
        Assert.Empty(os.Calls);
    }

    [Theory]
    [InlineData("blackhole")]
    [InlineData("prohibit")]
    [InlineData("unreachable")]
    [InlineData("throw")]
    [InlineData("anycast")]
    [InlineData("broadcast")]
    [InlineData("nat")]
    [InlineData("local")]
    [InlineData("multicast")]
    public void RouteTypesPrecedeDestinationsInAddAndDelete(string type)
    {
        var os = new ScriptedSystem();
        var routes = new IpRouteController(os);
        var route = routes.ParseObject(type + " 192.0.2.0/24 table 100");
        if (type == "local" || type == "multicast") Assert.Equal("192.0.2.0/24", route.Pairs[type]);
        routes.Add(route);
        routes.Delete(route);
        Assert.Equal(new[] { $"route add {type} 192.0.2.0/24 table 100", $"route delete {type} 192.0.2.0/24 table 100" }, os.Calls.Select(c => c.Arguments));
    }

    [Fact]
    public void MultipathContinuationsAreOneRouteAndPreserveCompoundValues()
    {
        var os = new ScriptedSystem { Respond = (_, args) => new(args == "route show" ? "default proto static mtu lock 1500\n    nexthop via inet 192.0.2.1 dev eth0 weight 1 linkdown\n    nexthop via inet 192.0.2.2 dev eth1 weight 2" : "") };
        var routes = new IpRouteController(os);
        var route = Assert.Single(routes.GetAll());
        Assert.Equal("lock 1500", route.Pairs["mtu"]);
        Assert.Equal("via inet 192.0.2.1 dev eth0 weight 1 nexthop via inet 192.0.2.2 dev eth1 weight 2", route.Pairs["nexthop"]);
        routes.Add(route);
        Assert.Equal("route add default proto static mtu lock 1500 nexthop via inet 192.0.2.1 dev eth0 weight 1 nexthop via inet 192.0.2.2 dev eth1 weight 2", os.Calls.Last().Arguments);
    }

    [Fact]
    public void InformationalFlagsAreIgnoredWithoutChangingValues()
    {
        var routes = new IpRouteController(new ScriptedSystem());
        var observed = routes.ParseObject("default via inet6 fe80::1 dev linkdown onlink linkdown");
        var desired = routes.ParseObject("default via inet6 fe80::1 dev linkdown onlink");
        Assert.Equal(desired, observed);
        Assert.Equal("default via inet6 fe80::1 dev linkdown onlink", string.Join(" ", routes.ExportObject(observed)));
        Assert.Equal(routes.ParseObject("default dev eth0"), routes.ParseObject("unicast default dev eth0"));
    }

    [Theory]
    [InlineData("blackhole")]
    [InlineData("default via inet6")]
    [InlineData("default mtu lock")]
    [InlineData("default nexthop")]
    [InlineData("nexthop via 192.0.2.1")]
    public void IncompleteRouteValuesAreRejected(string text)
    {
        Assert.Throws<IpTablesNetException>(() => new IpRouteController(new ScriptedSystem()).ParseObject(text));
    }
}
