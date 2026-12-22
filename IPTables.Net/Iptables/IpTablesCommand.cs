using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using IPTables.Net.Exceptions;
using IPTables.Net.Iptables.Modules;
using IPTables.Net.Supporting;

namespace IPTables.Net.Iptables
{
    public class IpTablesCommand
    {
        private IpTablesCommandType _type;
        private int _offset;
        private IpTablesRule _rule;
        public string ChainName;
        public string Table { get; set; }

        public IpTablesCommandType Type
        {
            get => _type;
            set => _type = value;
        }

        public int Offset
        {
            get => _offset;
            set => _offset = value;
        }

        public IpTablesRule Rule
        {
            get => _rule;
            set => _rule = value;
        }

        public IpTablesCommand(string chainName, string table, IpTablesCommandType type = IpTablesCommandType.Unknown,
            int offset = -1, IpTablesRule rule = null)
        {
            ChainName = chainName;
            Table = table;
            _type = type;
            _offset = offset;
            _rule = rule;
        }


        public override string ToString()
        {
            var action = _type switch
            {
                IpTablesCommandType.Add => "-A",
                IpTablesCommandType.Delete => "-D",
                IpTablesCommandType.Insert => "-I",
                IpTablesCommandType.Replace => "-R",
                _ => throw new Exception("Unknown command type")
            };
            var positional = _type != IpTablesCommandType.Add && _offset >= 0;
            var position = positional ? " " + (_offset + 1) : "";
            var table = string.IsNullOrEmpty(Table) || Table == "filter" ? "" : " -t " + Table;
            var specification = _type == IpTablesCommandType.Delete && positional ? "" : _rule?.GetCommand(false);
            return $"{action} {ChainName}{position}{table} {specification}".TrimEnd();
        }

        public static IpTablesCommand Parse(string rule, IpTablesSystem system, IpTablesChainSet chains,
            int version = -1, string defaultTable = "filter")
        {
            CommandParser parser;
            return Parse(rule, system, chains, out parser, version, defaultTable);
        }

        internal static IpTablesCommand Parse(string rule, IpTablesSystem system, IpTablesChainSet chains,
            out CommandParser parserOut, int version = -1, string defaultTable = "filter")
        {
            if (version == -1) version = chains?.IpVersion ?? 4;
            if (chains != null && chains.IpVersion != version)
                throw new ArgumentException("Parser address family does not match the chain set", nameof(version));
            string[] arguments;
            bool[] literalArguments;
            try { arguments = ArgumentHelper.SplitArguments(rule, out literalArguments); }
            catch (Exception ex) { throw new IpTablesParserException(rule, ex); }
            var count = arguments.Length;
            var ipRule = new IpTablesRule(system, new IpTablesChain(defaultTable, null, version, system));
            var ipCmd = new IpTablesCommand(null, defaultTable, IpTablesCommandType.Unknown, -1, ipRule);

            var parser = new CommandParser(arguments, ipCmd, chains, version, false, literalArguments);
            parserOut = parser;
            try
            {
                var not = false;
                for (var i = 0; i < count; i++)
                {
                    if (arguments[i] == "!")
                    {
                        if (not) throw new IpTablesNetException("Repeated negation");
                        not = true;
                        continue;
                    }

                    i += parser.FeedToSkip(i, not);
                    not = false;
                }
                if (not) throw new IpTablesNetException("Trailing negation");
                if (count == 0 || string.IsNullOrWhiteSpace(ipCmd.ChainName)) throw new IpTablesNetException("Missing command or chain");
            }
            catch (Exception ex)
            {
                if (ex is IpTablesParserException) throw;
                throw new IpTablesParserException(rule, ex);
            }

            return ipCmd;
        }

        public static IpTablesCommandType GetCommandType(string option)
        {
            switch (option)
            {
                case "-A":
                    return IpTablesCommandType.Add;
                case "-D":
                    return IpTablesCommandType.Delete;
                case "-I":
                    return IpTablesCommandType.Insert;
                case "-R":
                    return IpTablesCommandType.Replace;
            }

            throw new Exception(string.Format("Invalid option {0}", option));
        }
    }
}
