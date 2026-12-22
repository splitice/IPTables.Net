using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using Dynamitey;
using IPTables.Net.Exceptions;
using IPTables.Net.Iptables.Adapter.Client;
using IPTables.Net.Iptables.Modules;
using IPTables.Net.Supporting;

namespace IPTables.Net.Iptables
{
    /// <summary>
    /// An IPTables Rule, which is tied to a specific system (ready to be added, removed, updated etc)
    /// </summary>
    public class IpTablesRule
    {
        public enum ChainCreateMode
        {
            CreateNewChainIfNeeded,
            DontCreateErrorInstead,
            ReturnNewChain
        }

        public class ValueComparison : IEqualityComparer<IpTablesRule>
        {
            public virtual bool Equals(IpTablesRule x, IpTablesRule y)
            {
                return ReferenceEquals(x, y) || x != null && x.Compare(y);
            }

            public int GetHashCode(IpTablesRule obj)
            {
                if (obj == null) return 0;
                var moduleHash = 0;
                foreach (var module in obj._moduleData)
                    moduleHash ^= HashCode.Combine(module.Key, module.Value);
                return HashCode.Combine(obj.Chain, obj.ModuleCount, moduleHash);
            }
        }

        public class DebugComparison : ValueComparison
        {
            public static IEnumerable<string> GetModuleProperties(IIpTablesModule module)
            {
                return Dynamic.GetMemberNames(module).OrderBy(m => m);
            }

            public override bool Equals(IpTablesRule x, IpTablesRule y)
            {
                var ret = base.Equals(x, y);
                if (!ret && x != null && y != null && x.Chain != null && y.Chain != null)
                {
                    var diff = x._moduleData.DictionaryDiffering(y.ModuleDataInternal);
                    Console.WriteLine("1: {0}\r\n2: {1}\r\nDifference: {2}", x.GetActionCommand(), y.GetActionCommand(),
                        diff);
                    if (diff == null)
                    {
                        Console.WriteLine("Chain context or match order differs");
                        return false;
                    }

                    IIpTablesModule xModule;
                    if (!x._moduleData.TryGetValue(diff, out xModule))
                    {
                        Console.WriteLine("Rule 1 does not have module");
                        return false;
                    }

                    IIpTablesModule yModule;
                    if (!y._moduleData.TryGetValue(diff, out yModule))
                    {
                        Console.WriteLine("Rule 2 does not have module");
                        return false;
                    }

                    var list1 = GetModuleProperties(xModule).ToList();
                    var list2 = GetModuleProperties(yModule);

                    if (!list1.SequenceEqual(list2))
                    {
                        Console.WriteLine("Member Count miss-match");
                    }
                    else
                    {
                        var found = false;
                        foreach (var memberName in list1)
                        {
                            var xValue = Dynamic.InvokeGet(xModule, memberName);
                            var yValue = Dynamic.InvokeGet(yModule, memberName);
                            if (!object.Equals(xValue, yValue))
                            {
                                found = true;
                                Console.WriteLine("{0} did not match", memberName);
                            }
                        }

                        if (!found) Console.WriteLine("Out of {0} members all matched unexpectedly", list1.Count);
                    }
                }

                return ret;
            }
        }

        #region Fields

        /// <summary>
        /// Data stored for each IPTables module / extension (including "core")
        /// </summary>
        private readonly IPTables.Net.Supporting.OrderedDictionary<string, IIpTablesModule> _moduleData =
            new IPTables.Net.Supporting.OrderedDictionary<string, IIpTablesModule>();

        /// <summary>
        /// The System hosting this IPTables rule
        /// </summary>
        protected internal readonly IpTablesSystem _system;

        /// <summary>
        /// Packet Counters (byte / packets)
        /// </summary>
        private PacketCounters _counters = new PacketCounters();

        /// <summary>
        /// The chain in which this IPTables Rule exists
        /// </summary>
        private IpTablesChain _chain;

        #endregion

        #region Constructors

        /// <summary>
        /// Create a new (empty) IPTables Rule
        /// </summary>
        /// <param name="system"></param>
        /// <param name="chain"></param>
        public IpTablesRule(IpTablesSystem system, IpTablesChain chain)
        {
            _system = system;
            _chain = chain;
        }

        /// <summary>
        /// Copy constructor
        /// </summary>
        /// <param name="rule"></param>
        public IpTablesRule(IpTablesRule rule)
        {
            _system = rule.System;
            Chain = rule.Chain;
            foreach (var module in rule._moduleData)
                _moduleData.Add(module.Key, (IIpTablesModule)module.Value.Clone());
            _counters = rule.Counters;
        }

        #endregion

        #region Properties

        public int ModuleCount => _moduleData.Count;

        /// <summary>
        /// The chain in which this IPTables Rule exists
        /// </summary>
        public IpTablesChain Chain
        {
            get => _chain;
            set => _chain = value;
        }

        /// <summary>
        /// The packet and byte counters for the rule
        /// </summary>
        public PacketCounters Counters
        {
            get => _counters;
            set => _counters = value;
        }

        /// <summary>
        /// The Netfiler system to which this rule is tied
        /// </summary>
        internal IpTablesSystem System => _system;

        /// <summary>
        /// The parameters for all modules used in the rule (internal)
        /// </summary>
        internal IPTables.Net.Supporting.OrderedDictionary<string, IIpTablesModule> ModuleDataInternal => _moduleData;

        /// <summary>
        /// The parameters for all modules used in the rule
        /// </summary>
        public IEnumerable<IIpTablesModule> ModuleData
        {
            get { return _moduleData.Values.Select(a => a as IIpTablesModule); }
        }

        #endregion

        #region Methods

        /// <summary>Copies module state and counters while retaining the system and chain.</summary>
        public IpTablesRule ShallowClone()
        {
            return new IpTablesRule(this);
        }

        internal IpTablesRule CopyToChain(IpTablesChain chain)
        {
            ArgumentNullException.ThrowIfNull(chain);
            if (Chain == null || IpVersion != chain.IpVersion)
                throw new ArgumentException("Rule address family does not match the destination chain", nameof(chain));
            var copy = new IpTablesRule(chain.System, chain) { Counters = Counters };
            foreach (var module in _moduleData)
                copy._moduleData.Add(module.Key, (IIpTablesModule)module.Value.Clone());
            return copy;
        }

        /// <summary>
        /// Get the command parameters that would be necessary to define this rule
        /// </summary>
        /// <param name="incTable"></param>
        /// <param name="incCounters">Include nonzero initial packet and byte counters.</param>
        /// <returns></returns>
        public string GetCommand(bool incTable = true, bool incCounters = false)
        {
            var command = "";
            if (incTable && Chain.Table != "filter") command += "-t " + Chain.Table;

            if (incCounters && (_counters.Packets != 0 || _counters.Bytes != 0))
            {
                if (command.Length != 0) command += " ";
                command += "-c " + _counters.Packets + " " + _counters.Bytes;
            }

            foreach (var e in _moduleData)
            {
                if (e.Value.NeedsLoading)
                {
                    if (command.Length != 0) command += " ";

                    command += "-m " + e.Key;
                }

                var arguments = e.Value.GetRuleString();
                if (arguments.Length != 0)
                {
                    if (command.Length != 0) command += " ";

                    command += arguments;
                }
            }

            return command;
        }

        /// <summary>
        /// Get the parameters that would be necessary to call IPTables with to execute a specific action (add, insert, remove, etc)
        /// </summary>
        /// <param name="opt"></param>
        /// <param name="incTable"></param>
        /// <param name="incCounters">Include nonzero initial packet and byte counters.</param>
        /// <returns></returns>
        public string GetActionCommand(string opt = "-A", bool incTable = true, bool incCounters = false)
        {
            var command = opt + " " + Chain.Name + " ";

            if (opt == "-R")
            {
                var position = Chain.GetRulePosition(this);
                if (position == -1)
                    throw new IpTablesNetException(
                        "This rule does not have a specific position and hence can not be located for replace. Rule: " +
                        GetCommand(true));

                command += position + " ";
            }
            else if (opt == "-I")
            {
                var position = Chain.GetRulePosition(this);
                //Posotion not specified, insert at top
                if (position != -1) command += position + " ";
            }

            command += GetCommand(incTable, incCounters);
            return command;
        }

        public void AddRule(IIPTablesAdapterClient client)
        {
            if (Chain == null) throw new IpTablesNetException("Unknown Chain");

            client.AddRule(this);
            Chain.AddRule(this);
        }

        public void AddRule()
        {
            using (var client = _system.GetTableAdapter(Chain.IpVersion))
            {
                AddRule(client);
            }
        }

        public int IpVersion => _chain.IpVersion;

        public void ReplaceRule(IpTablesRule with)
        {
            ArgumentNullException.ThrowIfNull(with);
            if (with.Chain == null || with.IpVersion != IpVersion)
                throw new ArgumentException("Replacement address family does not match the chain", nameof(with));
            using (var client = _system.GetTableAdapter(IpVersion))
            {
                ReplaceRule(client, with);
            }
        }

        public void DeleteRule(IIPTablesAdapterClient client, bool usingPosition = true)
        {
            if (Chain == null) throw new IpTablesNetException("Unknown Chain");

            if (usingPosition)
            {
                var position = Chain.GetRulePosition(this);
                client.DeleteRule(Chain.Table, Chain.Name, position);
            }
            else
            {
                client.DeleteRule(this);
            }

            Chain.Rules.Remove(this);
        }


        public void DeleteRule(bool usingPosition = true)
        {
            using (var client = _system.GetTableAdapter(Chain.IpVersion))
            {
                DeleteRule(client, usingPosition);
            }
        }

        internal IIpTablesModule GetModuleForParseInternal(string name, ModuleEntry.ObjectActivator moduleType,
            int version, int index = -1)
        {
            IIpTablesModule module;
            if (!_moduleData.TryGetValue(name, out module))
            {
                module = moduleType(version);
                if (index < 0) _moduleData.Add(name, module);
                else _moduleData.Insert(index, name, module);
            }

            return module;
        }

        /// <summary>
        /// Append extra options to an existing rule (via parsing)
        /// </summary>
        /// <param name="rule"></param>
        /// <param name="version"></param>
        /// <param name="chains"></param>
        /// <param name="createChain"></param>
        public void AppendToRule(string rule, int version = -1, IpTablesChainSet chains = null,
            bool createChain = false)
        {
            if (version == -1) version = IpVersion;
            if (version != IpVersion || chains != null && chains.IpVersion != IpVersion)
                throw new ArgumentException("Appended options must use the rule's address family");

            var arguments = ArgumentHelper.SplitArguments(rule, out var literalArguments);
            var count = arguments.Length;

            try
            {
                var command = new IpTablesCommand(null, Chain.Table, IpTablesCommandType.Add);
                command.Rule = this;
                command.Table = Chain.Table;
                var parser = new CommandParser(arguments, command, chains, version, false, literalArguments);

                //Parse the extra options
                var not = false;
                for (var i = 0; i < count; i++)
                {
                    if (arguments[i] == "!")
                    {
                        not = true;
                        continue;
                    }

                    i += parser.FeedToSkip(i, not);
                    not = false;
                }

                //Only replace the chain if a new one has been supplied
                if (chains != null && (parser.ChainName != null || command.Table != Chain.Table))
                {
                    command.ChainName ??= Chain.Name;
                    var chain = parser.GetChainFromSet();
                    if (chain == null)
                    {
                        if (!createChain)
                            throw new IpTablesNetException(string.Format("Unable to find chain: {0}",
                                parser.ChainName));

                        chain = parser.GetNewChain(_system, version);
                    }

                    if (!ReferenceEquals(chain.System, _system))
                        throw new IpTablesNetException("Cannot retarget an existing rule to a different system");
                    Chain = chain;
                }
            }
            catch (Exception ex)
            {
                throw new IpTablesParserException(rule, ex);
            }
        }

        /// <summary>
        /// Parse a IPTables rule
        /// </summary>
        /// <param name="rule"></param>
        /// <param name="system"></param>
        /// <param name="chains"></param>
        /// <param name="version"></param>
        /// <param name="defaultTable"></param>
        /// <param name="createChain"></param>
        /// <returns></returns>
        public static IpTablesRule Parse(string rule, IpTablesSystem system, IpTablesChainSet chains,
            int version = -1, string defaultTable = "filter",
            ChainCreateMode createChain = ChainCreateMode.CreateNewChainIfNeeded)
        {
            if (version == -1) version = chains.IpVersion;
            CommandParser parser;
            var ipCmd = IpTablesCommand.Parse(rule, system, chains, out parser, version, defaultTable);
            if (ipCmd.Type != IpTablesCommandType.Add)
                throw new IpTablesParserException(rule, "must be add rule to parse");

            var chain = parser.GetChainFromSet();
            if (chain == null)
            {
                if (createChain == ChainCreateMode.DontCreateErrorInstead)
                    throw new IpTablesParserException(rule,
                        string.Format("Unable to find chain: {0}", parser.ChainName));

                var ipVersion = chains == null ? 4 : chains.IpVersion;
                if (createChain == ChainCreateMode.ReturnNewChain)
                    chain = parser.GetNewChain(system, ipVersion);
                else
                    chain = parser.CreateChain(system, ipVersion);
            }

            Debug.Assert(chain.IpVersion == version,
                string.Format("Chain version {0} should match {1}", chain.IpVersion, version));
            if (!ReferenceEquals(ipCmd.Rule.System, chain.System)) return ipCmd.Rule.CopyToChain(chain);
            ipCmd.Rule.Chain = chain;

            return ipCmd.Rule;
        }

        /// <summary>
        /// Get the data model for a module 
        /// </summary>
        /// <typeparam name="T"></typeparam>
        /// <param name="moduleName"></param>
        /// <returns></returns>
        public T GetModule<T>(string moduleName) where T : class, IIpTablesModule
        {
            if (!_moduleData.ContainsKey(moduleName)) return null;
            return _moduleData[moduleName] as T;
        }

        /// <summary>
        /// Returns true if the module exists in this rule
        /// </summary>
        /// <param name="moduleName"></param>
        /// <returns></returns>
        public bool HasModule(string moduleName)
        {
            return _moduleData.ContainsKey(moduleName);
        }

        public bool RemoveModule(string moduleName)
        {
            return _moduleData.Remove(moduleName);
        }

        /// <summary>
        /// Get the data model for a module, if it doesnt exist add it
        /// </summary>
        /// <typeparam name="T"></typeparam>
        /// <param name="moduleName"></param>
        /// <returns></returns>
        public T GetModuleOrLoad<T>(string moduleName, int index = -1) where T : class, IIpTablesModule
        {
            IIpTablesModule module;
            if (!_moduleData.TryGetValue(moduleName, out module))
            {
                var isTarget = IsTargetModuleName(moduleName);
                var moduleEntry = ModuleRegistry.Instance.GetModule(moduleName, IpVersion, isTarget, !isTarget);
                module = GetModuleForParseInternal(moduleName, moduleEntry.Activator, Chain.IpVersion, index);
            }

            return module as T;
        }

        private static bool IsTargetModuleName(string moduleName)
        {
            var sawLetter = false;

            foreach (var ch in moduleName)
            {
                if (!char.IsLetter(ch))
                    continue;

                sawLetter = true;
                if (!char.IsUpper(ch))
                    return false;
            }

            return sawLetter;
        }

        public void ReplaceRule(IIPTablesAdapterClient client, IpTablesRule withRule)
        {
            if (Chain == null) throw new IpTablesNetException("Unknown Chain");
            var idx = Chain.Rules.IndexOf(this);
            if (idx == -1) throw new IpTablesNetException("Could not find rule to replace");
            ArgumentNullException.ThrowIfNull(withRule);
            var replacement = withRule.CopyToChain(Chain);
            Chain.Rules[idx] = replacement;
            try { client.ReplaceRule(replacement); }
            catch { Chain.Rules[idx] = this; throw; }
        }

        #endregion

        internal void LoadModule(ModuleEntry entry)
        {
            GetModuleForParseInternal(entry.Name, entry.Activator, Chain.IpVersion);
        }

        public bool Compare(IpTablesRule y)
        {
            if (y == null || !Equals(Chain, y.Chain)) return false;
            // xt match evaluation order can change stateful behavior even when module values agree.
            var matches = _moduleData.Where(module => module.Value.NeedsLoading && module.Key != "comment").Select(module => module.Key);
            var otherMatches = y._moduleData.Where(module => module.Value.NeedsLoading && module.Key != "comment").Select(module => module.Key);
            if (!matches.SequenceEqual(otherMatches)) return false;

            var diff = _moduleData.DictionaryDiffering(y.ModuleDataInternal);
            return diff == default;
        }
    }
}
