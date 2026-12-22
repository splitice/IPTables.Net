using System.Linq;
using IPTables.Net.IpUtils.Sync;
using IPTables.Net.IpUtils.Utils;

namespace IPTables.Net.Tests;

public class PolicyRuleFidelityTests
{
    [Theory]
    [InlineData("blackhole")]
    [InlineData("unreachable")]
    [InlineData("prohibit")]
    [InlineData("nop")]
    public void TerminalActionsSurviveListingsAndReplay(string action)
    {
        var os = new ScriptedSystem { Respond = (_, args) => new(args == "rule show" ? $"100: from all {action}" : "") };
        var controller = new IpRuleController(os);
        var rule = Assert.Single(controller.GetAll());
        Assert.Contains(action, rule.Singles);
        Assert.Equal("100", rule.Pairs["pref"]);
        controller.Add(rule);
        controller.Delete(rule);
        Assert.Equal(new[] { "rule show", $"rule add {action} pref 100 from all", $"rule delete {action} pref 100 from all" }, os.Calls.Select(c => c.Arguments));
    }

    [Fact]
    public void L3mdevDisplayMarkerBecomesAnExecutableSelector()
    {
        var os = new ScriptedSystem();
        var controller = new IpRuleController(os);
        var listed = controller.ParseObject("1000: from all lookup [l3mdev-table]");
        var explicitSelector = controller.ParseObject("1000: from all l3mdev");
        Assert.Equal(explicitSelector, listed);
        Assert.False(listed.Pairs.ContainsKey("lookup"));
        controller.Add(listed);
        controller.Delete(listed);
        Assert.Equal(new[] { "rule add l3mdev pref 1000 from all", "rule delete l3mdev pref 1000 from all" }, os.Calls.Select(c => c.Arguments));
    }

    [Fact]
    public void UnchangedSpecialActionsAndL3mdevDoNotTriggerSyncWrites()
    {
        var os = new ScriptedSystem { Respond = (_, args) => new(args == "rule show" ?
            "100: from all blackhole\n101: from all unreachable\n102: from all prohibit\n103: from all nop\n1000: from all lookup [l3mdev-table]" : "") };
        var controller = new IpRuleController(os);
        var desired = new[] { "100: from all blackhole", "101: from all unreachable", "102: from all prohibit", "103: from all nop", "1000: from all l3mdev" }.Select(controller.ParseObject).ToArray();
        new DefaultIpuSync(controller, controller.GetAll).Sync(desired);
        Assert.Equal("rule show", Assert.Single(os.Calls).Arguments);
    }

    [Theory]
    [InlineData("100: from all goto 200 [unresolved]", "100: from all goto 200")]
    [InlineData("101: from all iif policytmp [detached] lookup 100", "101: from all iif policytmp lookup 100")]
    [InlineData("101: from all iif [detached] lookup 100", "101: from all iif [detached] lookup 100")]
    public void InformationalMarkersAreIgnoredOnlyWhenTheyAreNotOperands(string listing, string desired)
    {
        var os = new ScriptedSystem { Respond = (_, args) => new(args == "rule show" ? listing : "") };
        var controller = new IpRuleController(os);
        var observed = Assert.Single(controller.GetAll());
        var canonical = controller.ParseObject(desired);
        Assert.Equal(canonical, observed);
        Assert.Equal(controller.ExportObject(canonical), controller.ExportObject(observed));
        new DefaultIpuSync(controller, controller.GetAll).Sync(new[] { canonical });
        Assert.All(os.Calls, call => Assert.Equal("rule show", call.Arguments));
    }
}
