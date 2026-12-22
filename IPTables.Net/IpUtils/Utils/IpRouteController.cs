using System;
using System.Collections.Generic;
using System.Linq;
using SystemInteract;
using IPTables.Net.Exceptions;

namespace IPTables.Net.IpUtils.Utils
{
    public class IpRouteController : IpController
    {
        public IpRouteController(ISystemFactory system) : base("route", system)
        {
        }

        private static readonly HashSet<string> RouteTypes = new HashSet<string>
        { "unicast", "local", "broadcast", "multicast", "anycast", "blackhole", "unreachable", "prohibit", "throw", "nat" };
        private static readonly HashSet<string> Metrics = new HashSet<string>
        { "mtu", "advmss", "rtt", "rttvar", "window", "cwnd", "ssthresh", "reordering", "hoplimit",
            "initcwnd", "features", "rto_min", "initrwnd", "quickack", "congctl" };

        protected override bool IsSingle(string key) => key == "onlink" || key == "pervasive" ||
            RouteTypes.Contains(key) && key != "local" && key != "multicast";

        public List<IpObject> GetAll(string table = null)
        {
            var r = new List<IpObject>();
            var args = table == null ? new string[0] : new string[] {"table", table};
            var ret = Command("show", args);
            var lines = new List<string>();
            foreach (var raw in ret[0].Split('\n'))
            {
                var line = raw.Trim();
                if (line.Length == 0) continue;
                if (line.StartsWith("nexthop ", StringComparison.Ordinal))
                {
                    if (lines.Count == 0) throw new IpTablesNetException("Nexthop without a preceding route");
                    lines[lines.Count - 1] += " " + line;
                }
                else lines.Add(line);
            }
            foreach (var line in lines)
            {
                var l = line.Trim();
                IpObject obj;
                try
                {
                    obj = ParseObject(l);
                }
                catch (Exception ex)
                {
                    throw new IpTablesNetException("An exception occured while parsing route: " + line, ex);
                }

                if (obj != null)
                {
                    if (table != null && table != "default" && table != "all" && !obj.Pairs.ContainsKey("table")) obj.Pairs.Add("table", table);
                    r.Add(obj);
                }
            }

            return r;
        }

        public IpObject ParseObject(string str)
        {
            return ParseObject(str, "to");
        }

        protected override IpObject ParseObject(string str, string firstKey, char[] firstTrimChars = null)
        {
            var tokens = str.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries)
                .ToArray();
            if (tokens.Length == 0) return null;
            if (tokens[0] == "nexthop") throw new IpTablesNetException("Nexthop without a route prefix");
            var result = new IpObject();
            var i = 0;
            string type = null;
            if (RouteTypes.Contains(tokens[0])) type = tokens[i++];
            if (i == tokens.Length) throw new IpTablesNetException("Missing route destination");
            var destination = tokens[i++];
            if (IsSingle(destination) || RouteTypes.Contains(destination) || destination == "linkdown" || destination == "cache")
                throw new IpTablesNetException("Missing route destination");
            if (firstTrimChars != null) destination = destination.TrimEnd(firstTrimChars);
            if (type == "local" || type == "multicast") result.Pairs.Add(type, destination);
            else
            {
                result.Pairs.Add(firstKey ?? "to", destination);
                if (type != null && type != "unicast") result.Singles.Add(type);
            }
            while (i < tokens.Length)
            {
                var key = tokens[i++];
                if (key == "nexthop")
                {
                    if (i == tokens.Length) throw new IpTablesNetException("Missing nexthop parameters");
                    result.Pairs.Add(key, NormalizeNexthops(tokens.Skip(i).ToArray()));
                    break;
                }
                if (key == "linkdown" || key == "cache") continue;
                if (IsSingle(key))
                {
                    result.Singles.Add(key);
                    continue;
                }
                if (i == tokens.Length) throw new IpTablesNetException("Missing route value for " + key);
                var value = tokens[i++];
                if (Metrics.Contains(key) && value == "lock" || key == "via" && (value == "inet" || value == "inet6"))
                {
                    if (i == tokens.Length) throw new IpTablesNetException("Missing compound route value for " + key);
                    value += " " + tokens[i++];
                }
                result.Pairs.Add(key, value);
            }
            return result;
        }

        private static string NormalizeNexthops(string[] tokens)
        {
            var result = new List<string>();
            for (var i = 0; i < tokens.Length; i++)
            {
                var key = tokens[i];
                if (key == "linkdown") continue;
                result.Add(key);
                if (key == "nexthop" || key == "onlink" || key == "pervasive") continue;
                if (++i == tokens.Length) throw new IpTablesNetException("Missing nexthop value for " + key);
                var value = tokens[i];
                result.Add(value);
                if (key == "via" && (value == "inet" || value == "inet6"))
                {
                    if (++i == tokens.Length) throw new IpTablesNetException("Missing nexthop gateway");
                    result.Add(tokens[i]);
                }
            }
            return string.Join(" ", result);
        }

        internal override string[] ExportObject(IpObject obj)
        {
            var ret = new List<string>();
            var types = obj.Singles.Where(RouteTypes.Contains).Concat(obj.Pairs.Keys.Where(RouteTypes.Contains)).ToList();
            if (types.Count > 1) throw new IpTablesNetException("Multiple route types are not supported");
            var type = types.SingleOrDefault();
            if (type != null) ret.Add(type);
            if (type != null && obj.Pairs.TryGetValue(type, out var typedDestination))
            {
                if (obj.Pairs.ContainsKey("to")) throw new IpTablesNetException("Multiple route destinations");
                ret.Add(typedDestination);
            }
            else if (obj.Pairs.TryGetValue("to", out var destination)) ret.Add(destination);
            foreach (var kv in obj.Pairs)
            {
                if (kv.Key == "to" || kv.Key == type) continue;
                ret.Add(kv.Key);
                ret.Add(kv.Value);
            }
            ret.AddRange(obj.Singles.Where(flag => !RouteTypes.Contains(flag) && flag != "linkdown" && flag != "cache"));
            return ret.ToArray();
        }
    }
}
