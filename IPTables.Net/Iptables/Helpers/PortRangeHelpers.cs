using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using IPTables.Net.IpSet;
using IPTables.Net.Iptables.DataTypes;
using IPTables.Net.Iptables.Modules.Core;
using IPTables.Net.Iptables.Modules.IpSet;
using IPTables.Net.Iptables.Modules.Multiport;
using IPTables.Net.Iptables.Modules.Tcp;
using IPTables.Net.Iptables.Modules.Udp;

namespace IPTables.Net.Iptables.Helpers
{
    public class PortRangeHelpers
    {
        public static List<PortOrRange> CompressRanges(List<PortOrRange> ranges)
        {
            var ret = new List<PortOrRange>();
            foreach (var current in ranges.OrderBy(a => a.LowerPort).ThenBy(a => a.UpperPort))
            {
                if (ret.Count == 0 || (ulong)current.LowerPort > (ulong)ret[ret.Count - 1].UpperPort + 1)
                    ret.Add(current);
                else
                {
                    var previous = ret[ret.Count - 1];
                    ret[ret.Count - 1] = new PortOrRange(previous.LowerPort, Math.Max(previous.UpperPort, current.UpperPort));
                }
            }
            return ret;
        }

        public static int CountRequiredMultiports(List<PortOrRange> ports)
        {
            SortRangeFirstLowHigh(ports);

            int count = 0, ruleCount = ports.Count == 0 ? 0 : 1;
            for (var i = 0; i < ports.Count; i++)
            {
                if (count == 14 && ports[i].IsRange())
                {
                    ruleCount++;
                    count = 0;
                }

                if (count == 15)
                {
                    ruleCount++;
                    count = 0;
                }

                var e = ports[i];
                if (e.IsRange())
                    count += 2;
                else
                    count++;
            }

            return ruleCount;
        }

        public static void SortRangeFirstLowHigh(List<PortOrRange> ports)
        {
            ports.Sort((a, b) =>
            {
                if (a.IsRange() && b.IsRange() || !a.IsRange() && !b.IsRange())
                {
                    return a.LowerPort.CompareTo(b.LowerPort);
                }

                if (a.IsRange()) return -1;
                return 1;
            });
        }


        public static void DestinationPortSetter(IpTablesRule rule, List<PortOrRange> ranges)
        {
            var protocol = rule.GetModule<CoreModule>("core").Protocol;
            if (ranges.Count == 1 && !protocol.Null && !protocol.Not)
            {
                if (protocol.Value == "tcp")
                {
                    var tcp = rule.GetModuleOrLoad<TcpModule>("tcp");
                    tcp.DestinationPort = new ValueOrNot<PortOrRange>(ranges[0]);
                }
                else
                {
                    var tcp = rule.GetModuleOrLoad<UdpModule>("udp");
                    tcp.DestinationPort = new ValueOrNot<PortOrRange>(ranges[0]);
                }
            }
            else
            {
                var multiport = rule.GetModuleOrLoad<MultiportModule>("multiport");
                multiport.DestinationPorts = new ValueOrNot<IEnumerable<PortOrRange>>(ranges);
            }
        }

        public static void DestinationPortIpSetter(IpTablesRule rule, List<PortOrRange> ranges, string setName,
            IpSetSets sets)
        {
            var ports = CompressRanges(ranges);
            if (ports.Count == 0 || ports[^1].UpperPort > ushort.MaxValue)
                throw new ArgumentOutOfRangeException(nameof(ranges));

            // Decide from the requested ranges so reusing a complemented set keeps its negation.
            var inverted = ports.Sum(r => r.UpperPort - r.LowerPort + 1) >= ushort.MaxValue / 2;
            if (!sets.HasSet(setName))
            {
                var set = new IpSetSet(IpSetType.Bitmap | IpSetType.Port, setName, 0,
                    PosixFamilyHelpers.GetIpFamily(rule.IpVersion), rule.Chain.System, IpSetSyncMode.SetAndEntries);
                if ((ports[0].LowerPort == 0) != inverted)
                    set.BitmapRange = new PortOrRange(0, ushort.MaxValue, '-');

                void AddPorts(uint start, uint endExclusive)
                {
                    for (var i = start; i < endExclusive; i++)
                        set.Entries.Add(new IpSetEntry(set, port: (int)i));
                }

                uint next = 0;
                foreach (var range in ports)
                {
                    if (inverted) AddPorts(next, range.LowerPort);
                    else AddPorts(range.LowerPort, range.UpperPort + 1);
                    next = range.UpperPort + 1;
                }
                if (inverted) AddPorts(next, ushort.MaxValue + 1);
                sets.AddSet(set);
            }

            var ipsetModule = rule.GetModuleOrLoad<SetMatchModule>("set");
            ipsetModule.MatchSetFlags = "dst";
            ipsetModule.MatchSet = new ValueOrNot<string>(setName, inverted);
        }

        public static void SourcePortSetter(IpTablesRule rule, List<PortOrRange> ranges)
        {
            var protocol = rule.GetModule<CoreModule>("core").Protocol;
            if (ranges.Count == 1 && !protocol.Null && !protocol.Not)
            {
                if (protocol.Value == "tcp")
                {
                    var tcp = rule.GetModuleOrLoad<TcpModule>("tcp");
                    tcp.SourcePort = new ValueOrNot<PortOrRange>(ranges[0]);
                }
                else
                {
                    var tcp = rule.GetModuleOrLoad<UdpModule>("udp");
                    tcp.SourcePort = new ValueOrNot<PortOrRange>(ranges[0]);
                }
            }
            else
            {
                var multiport = rule.GetModuleOrLoad<MultiportModule>("multiport");
                multiport.SourcePorts = new ValueOrNot<IEnumerable<PortOrRange>>(ranges);
            }
        }
    }
}