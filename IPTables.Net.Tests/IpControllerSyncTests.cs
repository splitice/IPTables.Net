using System.Collections.Generic;
using System.IO;
using System.Linq;
using IPTables.Net.IpUtils.Sync;
using IPTables.Net.IpUtils.Utils;

namespace IPTables.Net.Tests;

public class IpControllerSyncTests
{
    [Fact]
    public void BoxedRouteIdentityIncludesValuesAndFlags()
    {
        var routes = new IpRouteController(new ScriptedSystem());
        object route = routes.ParseObject("default dev eth0 metric 20 onlink");
        var copy = routes.ParseObject("default metric 20 dev eth0 onlink");

        Assert.True(route.Equals(route));
        Assert.True(route.Equals(copy));
        Assert.False(route.Equals(null));
        Assert.False(route.Equals("default dev eth0 metric 20 onlink"));
        Assert.Equal(20, copy.GetNamed<int>("metric", int.Parse));
        copy.Singles.Clear();
        Assert.False(route.Equals(copy));
    }

    [Fact]
    public void ListingFailurePreservesTheUnderlyingErrorAndPreventsRouteChanges()
    {
        var cause = new IOException("Failed to start ip");
        var attempted = new List<string>();
        var os = new ScriptedSystem
        {
            Respond = (_, args) =>
            {
                attempted.Add(args);
                throw new IpControllerException(args, cause);
            }
        };
        var routes = new IpRouteController(os);
        var sync = new DefaultIpuSync(routes, () => routes.GetAll("100"));

        var error = Assert.Throws<IpControllerException>(() =>
            sync.Sync(new[] { routes.ParseObject("default dev eth0 table 100") }));

        Assert.Equal("route show table 100", Assert.Single(attempted));
        Assert.Equal(attempted[0], error.Message);
        Assert.Same(cause, error.InnerException);
    }

    [Fact]
    public void RouteReplacementKeepsBothCommandsInTheSelectedTable()
    {
        const string current = "default via 192.0.2.1 dev eth0 onlink\n192.0.2.0/24 dev eth0 scope link";
        var os = new ScriptedSystem { Respond = (_, args) => new(args == "route show table 100" ? current : "") };
        var routes = new IpRouteController(os);
        var sync = new DefaultIpuSync(routes, () => routes.GetAll("100"));

        sync.Sync(new[]
        {
            routes.ParseObject("default via 192.0.2.2 dev eth0 table 100 onlink"),
            routes.ParseObject("192.0.2.0/24 table 100 scope link dev eth0")
        });

        Assert.Equal(new[]
        {
            "route show table 100",
            "route delete default via 192.0.2.1 dev eth0 table 100 onlink",
            "route add default via 192.0.2.2 dev eth0 table 100 onlink"
        }, os.Calls.Select(c => c.Arguments));
    }

    [Fact]
    public void PolicyRuleReplacementKeepsPriorityNegationAndMaskedMark()
    {
        const string current = "100:\tnot from all fwmark 0x20/0xf0 lookup 150\n32766: from all lookup main";
        var os = new ScriptedSystem { Respond = (_, args) => new(args == "rule show" ? current : "") };
        var rules = new IpRuleController(os);
        var sync = new DefaultIpuSync(rules, rules.GetAll);

        sync.Sync(new[]
        {
            rules.ParseObject("100: not from all fwmark 0x20/0xf0 lookup 151"),
            rules.ParseObject("32766: from all lookup main")
        });

        Assert.Equal(new[]
        {
            "rule show",
            "rule delete not pref 100 from all fwmark 0x20/0xf0 lookup 150",
            "rule add not pref 100 from all fwmark 0x20/0xf0 lookup 151"
        }, os.Calls.Select(c => c.Arguments));
    }

    [Theory]
    [InlineData("delete", "unexpected output", "")]
    [InlineData("delete", "", "permission denied")]
    [InlineData("add", "unexpected output", "")]
    [InlineData("add", "", "permission denied")]
    public void UnexpectedMutationOutputStopsSyncEvenOnZeroExit(string operation, string output, string error)
    {
        var current = operation == "delete" ? "100: from all lookup 150" : "";
        var os = new ScriptedSystem
        {
            Respond = (_, args) => args == "rule show" ? new(current) : new(output, error)
        };
        var rules = new IpRuleController(os);
        var sync = new DefaultIpuSync(rules, rules.GetAll);
        var replacement = rules.ParseObject("100: lookup 151");

        var exception = Assert.Throws<IpControllerException>(() => sync.Sync(new[] { replacement }));

        Assert.Contains(output + error, exception.Message);
        var expected = operation == "delete" ? "rule delete pref 100 from all lookup 150" : "rule add pref 100 lookup 151 from all";
        Assert.Equal(new[] { "rule show", expected }, os.Calls.Select(c => c.Arguments));
        Assert.False(replacement.Pairs.ContainsKey("from"));
        Assert.All(os.Calls, c => Assert.True(c.Process.IsDisposed));
    }
}
