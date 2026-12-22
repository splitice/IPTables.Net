using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using IPTables.Net.Exceptions;
using IPTables.Net.Iptables.DataTypes;
using IPTables.Net.Iptables.Helpers;
using IPTables.Net.Iptables.Modules;
using IPTables.Net.Iptables.Modules.Comment;
using IPTables.Net.Iptables.Modules.Core;
using IPTables.Net.Iptables.Modules.Multiport;
using IPTables.Net.Iptables.Modules.Tcp;
using IPTables.Net.Iptables.Modules.Udp;
using Serilog;

namespace IPTables.Net.Iptables.RuleGenerator
{
    /// <summary>
    /// Combine multiple rules with the same protocol and different ports into the same rule.
    /// 
    /// Requires disjoint selected port ranges and identical common matches and actions. Per-rule stateful or unknown match modules
    /// cannot be merged. An explicit baseRule selects the output template; its matches must be stateless.
    /// 
    /// e.g
    /// 
    /// Input:
    /// iptables -A INPUT -p tcp -m tcp --dport 80 -j ACCEPT
    /// iptables -A INPUT -p tcp -m multiport --dports 90:95 -j ACCEPT
    /// 
    /// Output:
    /// iptables -A INPUT -p tcp -m multiport --dports 80,90:95 -j ACCEPT
    /// 
    /// </summary>
    /// <typeparam name="TKey"></typeparam>
    public class MultiportAggregator<TKey> : IRuleGenerator
    {
        protected static readonly ILogger Log = IPTablesLogManager.GetLogger<MultiportAggregator<TKey>>();
        private string _chain;
        private string _table;
        private Dictionary<TKey, List<IpTablesRule>> _rules = new Dictionary<TKey, List<IpTablesRule>>();
        private Func<IpTablesRule, TKey> _extractKey;
        private Func<IpTablesRule, PortOrRange> _extractPort;
        private Action<IpTablesRule, List<PortOrRange>> _setPort;
        private string _commentPrefix;
        private Action<IpTablesRule, TKey> _setJump;
        private string _baseRule;
        private bool _ipset;
        private readonly bool? _sourcePorts;

        public IDictionary<TKey, List<IpTablesRule>> Rules => _rules;

        public MultiportAggregator(string chain, string table, Func<IpTablesRule, TKey> extractKey,
            Func<IpTablesRule, PortOrRange> extractPort, Action<IpTablesRule, List<PortOrRange>> setPort,
            Action<IpTablesRule, TKey> setJump, string commentPrefix,
            string baseRule = null, bool ipset = false, bool? sourcePorts = null)
        {
            _chain = chain;
            _table = table;
            _extractKey = extractKey;
            _extractPort = extractPort ?? throw new ArgumentNullException(nameof(extractPort));
            _setPort = setPort ?? throw new ArgumentNullException(nameof(setPort));
            _setJump = setJump;
            _commentPrefix = commentPrefix;
            _baseRule = baseRule;
            _ipset = ipset;
            _sourcePorts = sourcePorts;
        }

        private static List<ValueOrNot<PortOrRange>> DirectionalPorts(IpTablesRule rule, bool source)
        {
            PortRangeHelpers.CheckDirectionalPorts(rule);
            var ret = new List<ValueOrNot<PortOrRange>>();
            var tcp = rule.GetModule<TcpModule>("tcp");
            var udp = rule.GetModule<UdpModule>("udp");
            if (tcp != null) ret.Add(source ? tcp.SourcePort : tcp.DestinationPort);
            if (udp != null) ret.Add(source ? udp.SourcePort : udp.DestinationPort);
            var multiport = rule.GetModule<MultiportModule>("multiport");
            if (multiport != null)
            {
                var ports = source ? multiport.SourcePorts : multiport.DestinationPorts;
                if (!ports.Null)
                {
                    foreach (var value in ports.Value)
                        ret.Add(new ValueOrNot<PortOrRange>(value, ports.Not));
                }
            }
            return ret.Where(p => !p.Null).ToList();
        }

        private static IpTablesRule Normalize(IpTablesRule rule, bool? source)
        {
            var copy = rule.ShallowClone();
            if (source.HasValue) PortRangeHelpers.ClearPorts(copy, source.Value);
            copy.RemoveModule("comment");
            copy.Counters = default;
            copy.GetModuleOrLoad<CoreModule>("core").SetCounters = default;
            return copy;
        }

        private static readonly HashSet<string> PureMatches = new HashSet<string> { "core", "tcp", "udp", "multiport", "comment", "conntrack", "state",
            "length", "string", "mark", "connmark", "tcpmss", "helper", "devgroup", "socket", "u32", "iprange" };

        private static bool HasStatefulMatches(IpTablesRule rule) => rule.ModuleDataInternal.Keys.Any(name =>
            !PureMatches.Contains(name) && name.Any(char.IsLower));

        private (IpTablesRule Common, List<PortOrRange> Ports) ValidateGroup(List<IpTablesRule> rules, int version)
        {
            if (rules.Count > 1 && rules.Any(HasStatefulMatches))
                throw new IpTablesNetException("Stateful or unknown match modules cannot be aggregated");
            var ports = rules.Select(_extractPort).ToList();
            PortRangeHelpers.ValidateRanges(ports, false);
            var ordered = ports.OrderBy(port => port.LowerPort).ToList();
            for (var i = 1; i < ordered.Count; i++)
                if (ordered[i].LowerPort <= ordered[i - 1].UpperPort)
                    throw new IpTablesNetException("Overlapping input port ranges cannot be aggregated without changing action multiplicity");
            bool? source = _sourcePorts;
            if (!source.HasValue)
            {
                var first = rules[0];
                // Infer only from actual input data; never invoke a potentially stateful setter.
                bool matches(bool side) => DirectionalPorts(first, side).Any(p => p.Value.Equals(ports[0]));
                var src = matches(true);
                var dst = matches(false);
                if (src && dst)
                    throw new IpTablesNetException("Ambiguous port direction; supply sourcePorts explicitly");
                if (src || dst) source = src;
                else if (DirectionalPorts(first, true).Count != 0 || DirectionalPorts(first, false).Count != 0)
                    throw new IpTablesNetException("Extracted port does not match the input rule");
            }

            IpTablesRule common = null;
            for (var i = 0; i < rules.Count; i++)
            {
                var rule = rules[i];
                if (rule.IpVersion != version)
                    throw new IpTablesNetException("Cannot aggregate different address families");
                if (source.HasValue)
                {
                    var selected = DirectionalPorts(rule, source.Value);
                    if (selected.Count != 1 || selected[0].Not || !selected[0].Value.Equals(ports[i]))
                        throw new IpTablesNetException("Aggregation requires a single positive selected port constraint");
                }
                else if (DirectionalPorts(rule, true).Count != 0 || DirectionalPorts(rule, false).Count != 0)
                    throw new IpTablesNetException("Inconsistent port selection");
                var normalized = Normalize(rule, source);
                if (common == null) common = normalized;
                else
                {
                    normalized.Chain = common.Chain;
                    if (!common.Compare(normalized))
                        throw new IpTablesNetException("Aggregated rules must have identical common matches and actions");
                }
            }
            PortRangeHelpers.SortRangeFirstLowHigh(ports);
            ports = PortRangeHelpers.CompressRanges(ports);
            // Keep the original selected-match position for output so stateful modules retain their order.
            return (Normalize(rules[0], null), ports);
        }

        private IpTablesRule Template(IpTablesRule common, IpTablesSystem system, IpTablesRuleSet ruleSet, string chain)
        {
            var destination = ruleSet.Chains.GetChainOrAdd(chain, _table, system);
            if (_baseRule == null) return common.CopyToChain(destination);
            var rule = IpTablesRule.Parse(_baseRule, system, new IpTablesChainSet(ruleSet.IpVersion), ruleSet.IpVersion)
                .CopyToChain(destination);
            var core = rule.GetModuleOrLoad<CoreModule>("core");
            var original = common.GetModule<CoreModule>("core");
            core.Protocol = original.Protocol;
            if (!string.IsNullOrEmpty(original.Target))
            {
                if (core.Target != original.Target && core.Target != null) rule.RemoveModule(core.Target);
                core.Target = original.Target;
                core.TargetMode = original.TargetMode;
                if (common.ModuleDataInternal.TryGetValue(original.Target, out var targetModule))
                    rule.ModuleDataInternal[original.Target] = (IIpTablesModule)targetModule.Clone();
            }
            return rule;
        }

        private bool OutputRulesForGroup(IpTablesRuleSet ruleSet, IpTablesSystem system,
            IpTablesRule common, List<PortOrRange> ports, string chainName, TKey key, bool forceInline)
        {
            var ruleCount = PortRangeHelpers.CountRequiredMultiports(ports);
            var inline = forceInline || ruleCount == 1 && ports.Count == 1;
            var batches = new List<List<PortOrRange>>();
            var batch = new List<PortOrRange>();
            var slots = 0;
            foreach (var port in ports)
            {
                var cost = port.IsRange() ? 2 : 1;
                if (!_ipset && slots + cost > 15)
                {
                    batches.Add(batch);
                    batch = new List<PortOrRange>();
                    slots = 0;
                }
                batch.Add(port);
                slots += cost;
            }
            batches.Add(batch);
            for (var i = 0; i < batches.Count; i++)
            {
                var rule = Template(common, system, ruleSet, inline ? _chain : chainName);
                rule.GetModuleOrLoad<CommentModule>("comment").CommentText = _commentPrefix + "|" + chainName + "|" + (i + 1);
                _setPort(rule, batches[i]);
                ruleSet.AddRule(rule);
                if (inline) _setJump?.Invoke(rule, key);
            }
            return inline;
        }

        public void AddRule(IpTablesRule rule, TKey key)
        {
            if (!_rules.ContainsKey(key)) _rules.Add(key, new List<IpTablesRule>());
            _rules[key].Add(rule);
        }

        public void AddRule(IpTablesRule rule)
        {
            if (_extractKey == null)
                throw new IpTablesNetException("No key extractor provided, key must hence be provided");
            var key = _extractKey(rule);
            if (!_rules.ContainsKey(key)) _rules.Add(key, new List<IpTablesRule>());
            _rules[key].Add(rule);
        }

        public void Output(IpTablesSystem system, IpTablesRuleSet ruleSet)
        {
            // Validate all inputs before adding chains/rules or calling stateful output callbacks.
            CoreModule baseCore = null;
            if (_baseRule != null)
            {
                var template = IpTablesRule.Parse(_baseRule, system, new IpTablesChainSet(ruleSet.IpVersion), ruleSet.IpVersion);
                if (HasStatefulMatches(template))
                    throw new IpTablesNetException("An aggregation base template must use stateless matches");
                baseCore = template.GetModuleOrLoad<CoreModule>("core");
            }
            var plannedNames = new HashSet<string>();
            var plans = new List<(TKey Key, string Chain, IpTablesRule Common, List<PortOrRange> Ports)>();
            foreach (var group in _rules)
            {
                if (group.Value.Count == 0) continue;
                var chainName = ShortHash.HexHash(_chain + "_" + group.Key + "|" + _table);
                var marker = _commentPrefix + "|" + chainName + "|";
                if (!plannedNames.Add(chainName) || ruleSet.Chains.HasChain(chainName, _table) ||
                    ruleSet.Rules.Any(rule => rule.Chain.Table == _table &&
                        rule.GetModule<CommentModule>("comment")?.CommentText?.StartsWith(marker, StringComparison.Ordinal) == true))
                    throw new IpTablesNetException("Duplicate feature split: " + chainName);
                var plan = ValidateGroup(group.Value, ruleSet.IpVersion);
                plans.Add((group.Key, chainName, plan.Common, plan.Ports));
            }
            foreach (var plan in plans)
            {
                var chain = ruleSet.Chains.GetChainOrAdd(plan.Chain, _table, system);
                var effectiveCore = plan.Common.GetModule<CoreModule>("core");
                if (string.IsNullOrEmpty(effectiveCore.Target) && baseCore != null) effectiveCore = baseCore;
                // A new dispatch frame changes the meaning of goto and RETURN.
                var forceInline = effectiveCore.TargetMode == TargetMode.Goto || effectiveCore.Target == "RETURN";
                if (!OutputRulesForGroup(ruleSet, system, plan.Common, plan.Ports, plan.Chain, plan.Key, forceInline))
                {
                    var jump = Template(plan.Common, system, ruleSet, _chain);
                    // A dispatch must not evaluate stateful/probabilistic matches a second time.
                    foreach (var name in jump.ModuleDataInternal.Keys.Where(name => name != "core").ToList())
                        jump.RemoveModule(name);
                    var core = jump.GetModuleOrLoad<CoreModule>("core");
                    if (core.Target != null) jump.RemoveModule(core.Target);
                    _setJump?.Invoke(jump, plan.Key);
                    core.Jump = plan.Chain;
                    jump.GetModuleOrLoad<CommentModule>("comment").CommentText = _commentPrefix + "|MA|" + _chain + "_" + plan.Key;
                    ruleSet.AddRule(jump);
                }
                if (chain.Rules.Count == 0) ruleSet.Chains.RemoveChain(chain);
            }
        }
    }
}
