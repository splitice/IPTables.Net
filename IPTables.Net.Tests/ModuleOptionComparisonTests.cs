using System.Collections.Generic;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.Modules;
using IPTables.Net.Iptables.Modules.Recent;

namespace IPTables.Net.Tests;

public class ModuleOptionComparisonTests
{
    [Fact]
    public void DefaultRecentMasksRepresentTheSameHostMatchInBothFamilies()
    {
        var ipv4 = new RecentModule(4);
        var ipv6 = new RecentModule(6);

        Assert.Equal(ipv4, ipv6);
        Assert.Equal(ipv4.GetHashCode(), ipv6.GetHashCode());
    }

    [Theory]
    [InlineData("core", "-s 0.0.0.0/0 -p tcp -j ACCEPT")]
    [InlineData("statistic", "-m statistic --mode nth --every 3 --packet 1")]
    [InlineData("statistic", "-m statistic --mode random --probability 0.25")]
    [InlineData("CT", "-j CT --ctevents destroy,new --helper ftp")]
    [InlineData("LOG", "-j LOG --log-prefix 'web access'")]
    [InlineData("NFLOG", "-j NFLOG --nflog-prefix 'new flow' --nflog-group 7")]
    [InlineData("TPROXY", "-j TPROXY --tproxy-mark 3/15 --on-port 8080")]
    [InlineData("SET", "-j SET --add-set web src --timeout 0 --exist")]
    [InlineData("TS3INIT_SET_COOKIE", "-j TS3INIT_SET_COOKIE --random-seed 123")]
    [InlineData("ts3init_get_puzzle", "-m ts3init_get_puzzle --check-cookie --random-seed 456")]
    [InlineData("hashlimit", "-m hashlimit --hashlimit 3/s --hashlimit-mode srcip --hashlimit-name requests")]
    [InlineData("set", "-m set --match-set web src --bytes-gt 512 --packets-lt 5")]
    [InlineData("comment", "-m comment --comment 'web traffic'")]
    [InlineData("nfacct", "-m nfacct --nfacct-name 'web traffic'")]
    [InlineData("bpf", "-m bpf --bytecode '1,6 0 0 262144'")]
    public void NormalizingConfiguredModulesDoesNotCreateDuplicateSetEntries(string key, string options)
    {
        var rule = IpTablesRule.Parse("-A managed " + options, null, new IpTablesChainSet(4));
        var configured = Assert.IsAssignableFrom<IIpTablesModule>(rule.GetModule<IIpTablesModule>(key));
        var modules = new HashSet<IIpTablesModule> { configured };

        var saved = IpTablesRule.Parse(rule.GetActionCommand(), null, new IpTablesChainSet(4));

        Assert.False(modules.Add(saved.GetModule<IIpTablesModule>(key)));
    }

    [Theory]
    [InlineData("-m recent --name web", "--rcheck", "--update")]
    [InlineData("-m recent --rcheck", "--name web", "--name ssh")]
    [InlineData("-m recent --rcheck", "--rsource", "--rdest")]
    [InlineData("-m recent --rcheck", "--seconds 10", "--seconds 20")]
    [InlineData("-m recent --rcheck --seconds 60", "", "--reap")]
    [InlineData("-m recent --rcheck", "--hitcount 2", "--hitcount 3")]
    [InlineData("-m recent --rcheck", "", "--rttl")]
    [InlineData("-m recent --rcheck", "--mask 255.255.0.0", "--mask 255.255.255.0")]
    [InlineData("-m recent --rcheck", "", "--mask 255.255.255.0")]
    [InlineData("-p tcp -m multiport", "--ports 80", "--dports 80")]
    [InlineData("-p tcp -m multiport", "--sports 80", "--dports 80")]
    [InlineData("-p tcp -m multiport", "--ports 80,443", "--ports 80,8443")]
    [InlineData("-p tcp -m multiport", "--sports 80,443", "--sports 80,8443")]
    [InlineData("-p tcp -m multiport", "--ports 80", "! --ports 80")]
    [InlineData("-p tcp -m multiport", "--sports 80", "! --sports 80")]
    [InlineData("-p tcp -m multiport", "--dports 80", "! --dports 80")]
    [InlineData("-m string", "--algo bm --string GET", "--algo kmp --string GET")]
    [InlineData("-m string --algo bm --string GET", "--from 1", "--from 2")]
    [InlineData("-m string --algo bm --string GET", "--to 10", "--to 20")]
    [InlineData("-m string --algo bm", "--string '|41|'", "--hex-string '|41|'")]
    [InlineData("-m statistic", "--mode random --probability 0.5", "--mode nth --every 2 --packet 0")]
    [InlineData("-m statistic --mode random", "--probability 0.25", "--probability 0.75")]
    [InlineData("-m statistic --mode nth", "--every 3", "--every 4")]
    [InlineData("-m statistic --mode nth --every 3", "--packet 0", "--packet 1")]
    [InlineData("-m devgroup", "--src-group 1", "--src-group 2")]
    [InlineData("-m netflow", "--fw_status 1", "--fw_status 2")]
    [InlineData("-m ts3init_get_cookie", "--min-client 1", "--min-client 2")]
    [InlineData("-m ts3init_get_puzzle", "--random-seed a", "--random-seed b")]
    [InlineData("-m ts3init_get_puzzle --random-seed a", "--min-client 1", "--min-client 2")]
    [InlineData("-m conntrack", "--ctstate NEW", "! --ctstate NEW")]
    [InlineData("-m conntrack", "--ctstate NEW", "--ctstate NEW --ctdir ORIGINAL")]
    [InlineData("-m conntrack", "--ctorigsrc 192.0.2.1", "--ctreplsrc 192.0.2.1")]
    public void ChangedMatchOptionsAffectRuleIdentity(string match, string before, string after)
    {
        AssertDifferent($"-A INPUT -j DROP {match}", before, after);
    }

    [Theory]
    [InlineData("CONNMARK", "--set-mark 1/255", "--set-mark 2/255")]
    [InlineData("CONNMARK", "--set-mark 0", "--restore-mark")]
    [InlineData("CONNMARK", "--save-mark --nfmask 1", "--save-mark --nfmask 2")]
    [InlineData("CONNMARK", "--restore-mark --ctmask 1", "--restore-mark --ctmask 2")]
    [InlineData("CONNMARK", "--save-mark", "--restore-mark")]
    [InlineData("TPROXY --on-port 8080", "", "--tproxy-mark 1")]
    [InlineData("TPROXY --on-port 8080", "--tproxy-mark 1", "--tproxy-mark 2")]
    [InlineData("TPROXY --on-port 8080", "--tproxy-mark 1/1", "--tproxy-mark 1/3")]
    [InlineData("TPROXY", "--on-port 8080", "--on-port 8081")]
    [InlineData("TCPMSS", "--set-mss 1320", "--clamp-mss-to-pmtu")]
    [InlineData("SET", "--add-set allowed src", "--add-set blocked src")]
    [InlineData("SET", "--add-set allowed src", "--add-set allowed dst")]
    [InlineData("SET", "--add-set allowed src", "--del-set allowed src")]
    [InlineData("SET --add-set allowed src", "", "--exist")]
    [InlineData("SET --add-set allowed src", "--timeout 0", "--timeout 30")]
    [InlineData("CT", "--helper ftp", "--helper sip")]
    [InlineData("CT", "", "--notrack")]
    [InlineData("CT", "--ctevents new", "--ctevents new,destroy")]
    [InlineData("NFLOG", "--nflog-prefix web", "--nflog-prefix ssh")]
    [InlineData("NFLOG", "--nflog-group 1", "--nflog-group 2")]
    [InlineData("NFLOG", "--nflog-range 100", "--nflog-range 200")]
    [InlineData("LOG", "--log-prefix web", "--log-prefix ssh")]
    [InlineData("NFQUEUE", "--queue-num 1", "--queue-num 2")]
    [InlineData("DNAT --to-destination 192.0.2.1", "", "--persistent")]
    [InlineData("DNAT --to-destination 192.0.2.1", "", "--random")]
    [InlineData("SNAT --to-source 192.0.2.1", "", "--persistent")]
    [InlineData("SNAT --to-source 192.0.2.1", "", "--random")]
    [InlineData("SDNAT --to-source 192.0.2.1", "", "--persistent")]
    [InlineData("SDNAT --to-source 192.0.2.1", "", "--random")]
    [InlineData("SDNAT", "--to-source 192.0.2.1", "--to-source 192.0.2.2")]
    [InlineData("SDNAT", "--to-destination 192.0.2.1", "--to-destination 192.0.2.2")]
    [InlineData("SDNAT --to-source 192.0.2.1", "--ctmark 1", "--ctmark 2")]
    [InlineData("SDNAT --to-source 192.0.2.1", "--ctmask 1", "--ctmask 2")]
    public void ChangedTargetOptionsAffectRuleIdentity(string target, string before, string after)
    {
        AssertDifferent($"-A managed -j {target}", before, after);
    }

    private static void AssertDifferent(string prefix, string before, string after)
    {
        var chains = new IpTablesChainSet(4);
        var current = IpTablesRule.Parse($"{prefix} {before}", null, chains);
        var desired = IpTablesRule.Parse($"{prefix} {after}", null, chains);

        Assert.False(current.Compare(desired));
        Assert.False(desired.Compare(current));
    }
}
