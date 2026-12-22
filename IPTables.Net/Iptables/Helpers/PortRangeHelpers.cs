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


        internal static List<PortOrRange> ValidateRanges(List<PortOrRange> ranges, bool multiport = true)
        {
            if (ranges == null || ranges.Count == 0 || ranges.Any(p => p.UpperPort > ushort.MaxValue))
                throw new ArgumentOutOfRangeException(nameof(ranges));
            var copy = new List<PortOrRange>(ranges);
            if (multiport && copy.Sum(p => p.IsRange() ? 2 : 1) > 15)
                throw new ArgumentOutOfRangeException(nameof(ranges), "Multiport supports at most 15 slots");
            return copy;
        }

        internal static void CheckDirectionalPorts(IpTablesRule rule)
        {
            var multiport = rule.GetModule<MultiportModule>("multiport");
            if (multiport != null && !multiport.Ports.Null)
                throw new ArgumentException("Cannot replace a directional port while --ports matches either direction");
        }

        internal static void ClearPorts(IpTablesRule rule, bool source)
        {
            var tcp = rule.GetModule<TcpModule>("tcp");
            if (tcp != null && !(source ? tcp.SourcePort : tcp.DestinationPort).Null)
            {
                if (source) tcp.SourcePort = default;
                else tcp.DestinationPort = default;
                if (tcp.SourcePort.Null && tcp.DestinationPort.Null && tcp.TcpFlags.Null && tcp.TcpOption.Null)
                    rule.RemoveModule("tcp");
            }
            var udp = rule.GetModule<UdpModule>("udp");
            if (udp != null && !(source ? udp.SourcePort : udp.DestinationPort).Null)
            {
                if (source) udp.SourcePort = default;
                else udp.DestinationPort = default;
                if (udp.SourcePort.Null && udp.DestinationPort.Null) rule.RemoveModule("udp");
            }
            var multiport = rule.GetModule<MultiportModule>("multiport");
            if (multiport != null && !(source ? multiport.SourcePorts : multiport.DestinationPorts).Null)
            {
                if (source) multiport.SourcePorts = default;
                else multiport.DestinationPorts = default;
                if (multiport.SourcePorts.Null && multiport.DestinationPorts.Null && multiport.Ports.Null)
                    rule.RemoveModule("multiport");
            }
        }

        private static int PortPosition(IpTablesRule rule, bool source)
        {
            var names = rule.ModuleDataInternal.Keys.ToList();
            var tcp = rule.GetModule<TcpModule>("tcp");
            var udp = rule.GetModule<UdpModule>("udp");
            var multiport = rule.GetModule<MultiportModule>("multiport");
            var position = names.FindIndex(name =>
                name == "tcp" && tcp != null && !(source ? tcp.SourcePort : tcp.DestinationPort).Null ||
                name == "udp" && udp != null && !(source ? udp.SourcePort : udp.DestinationPort).Null ||
                name == "multiport" && multiport != null && !(source ? multiport.SourcePorts : multiport.DestinationPorts).Null);
            return position < 0 ? names.Count : position;
        }

        private static void MoveMatch(IpTablesRule rule, string name, int position)
        {
            var module = rule.ModuleDataInternal[name];
            rule.RemoveModule(name);
            rule.ModuleDataInternal.Insert(Math.Min(position, rule.ModuleCount), name, module);
        }

        private static void SetPorts(IpTablesRule rule, List<PortOrRange> ranges, bool source)
        {
            var ports = ValidateRanges(ranges);
            CheckDirectionalPorts(rule);
            var protocol = rule.GetModule<CoreModule>("core").Protocol;
            if (!protocol.Null && (protocol.Not ||
                !(protocol.Value.Equals("tcp", StringComparison.OrdinalIgnoreCase) || protocol.Value == "6" ||
                  protocol.Value.Equals("udp", StringComparison.OrdinalIgnoreCase) || protocol.Value == "17")))
                throw new ArgumentException("Port setters require TCP or UDP", nameof(rule));
            var position = PortPosition(rule, source);
            var protocolMatch = !protocol.Null && (protocol.Value.Equals("tcp", StringComparison.OrdinalIgnoreCase) || protocol.Value == "6") ? "tcp" : "udp";
            var existingPosition = rule.ModuleDataInternal.Keys.ToList().IndexOf(protocolMatch);
            var useProtocol = ports.Count == 1 && !protocol.Null &&
                (existingPosition < 0 || position == rule.ModuleCount || existingPosition == position);
            if (position == rule.ModuleCount && useProtocol && existingPosition >= 0) position = existingPosition;
            var multiport = rule.GetModule<MultiportModule>("multiport");
            if (!useProtocol && multiport != null && !(source ? multiport.DestinationPorts : multiport.SourcePorts).Null)
                throw new ArgumentException("One multiport match cannot constrain both directions", nameof(rule));
            ClearPorts(rule, source);
            var match = useProtocol ? protocolMatch : "multiport";
            if (match == "tcp")
            {
                var module = rule.GetModuleOrLoad<TcpModule>("tcp");
                if (source) module.SourcePort = new ValueOrNot<PortOrRange>(ports[0]);
                else module.DestinationPort = new ValueOrNot<PortOrRange>(ports[0]);
            }
            else if (match == "udp")
            {
                var module = rule.GetModuleOrLoad<UdpModule>("udp");
                if (source) module.SourcePort = new ValueOrNot<PortOrRange>(ports[0]);
                else module.DestinationPort = new ValueOrNot<PortOrRange>(ports[0]);
            }
            else
            {
                var module = rule.GetModuleOrLoad<MultiportModule>("multiport");
                if (source) module.SourcePorts = new ValueOrNot<IEnumerable<PortOrRange>>(ports);
                else module.DestinationPorts = new ValueOrNot<IEnumerable<PortOrRange>>(ports);
            }
            MoveMatch(rule, match, position);
        }

        public static void DestinationPortSetter(IpTablesRule rule, List<PortOrRange> ranges) => SetPorts(rule, ranges, false);

        public static void SourcePortSetter(IpTablesRule rule, List<PortOrRange> ranges) => SetPorts(rule, ranges, true);

        public static void DestinationPortIpSetter(IpTablesRule rule, List<PortOrRange> ranges, string setName,
            IpSetSets sets)
        {
            var ports = CompressRanges(ValidateRanges(ranges, false));
            CheckDirectionalPorts(rule);
            var inverted = ports.Sum(r => r.UpperPort - r.LowerPort + 1) >= ushort.MaxValue / 2;
            var existingMatch = rule.GetModule<SetMatchModule>("set");
            if (existingMatch != null && !existingMatch.MatchSet.Null &&
                (existingMatch.MatchSet.Value != setName || existingMatch.MatchSet.Not != inverted || existingMatch.MatchSetFlags != "dst"))
                throw new ArgumentException("The rule already contains a different set match", nameof(rule));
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
            if (sets.HasSet(setName))
            {
                var existing = sets.GetSetByName(setName);
                if (!existing.SetEquals(set) || !existing.Entries.SetEquals(set.Entries))
                    throw new ArgumentException("The port set name is already registered with different contents", nameof(setName));
            }
            else sets.AddSet(set);

            var position = PortPosition(rule, false);
            if (position == rule.ModuleCount && existingMatch != null)
                position = rule.ModuleDataInternal.Keys.ToList().IndexOf("set");
            ClearPorts(rule, false);
            var ipsetModule = rule.GetModuleOrLoad<SetMatchModule>("set");
            ipsetModule.MatchSetFlags = "dst";
            ipsetModule.MatchSet = new ValueOrNot<string>(setName, inverted);
            MoveMatch(rule, "set", position);
        }
    }
}
