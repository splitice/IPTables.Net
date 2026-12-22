using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using IPTables.Net.Exceptions;
using IPTables.Net.Supporting;
using Serilog;

namespace IPTables.Net.Iptables.Adapter.Client.Helper
{
    internal class IPTablesRestoreTableBuilder
    {
        protected static readonly ILogger Log = IPTablesLogManager.GetLogger<IPTablesRestoreTableBuilder>();

        private class Table
        {
            internal readonly HashSet<string> Chains = new HashSet<string>();
            internal readonly Dictionary<string, bool> ChainStates = new Dictionary<string, bool>();
            internal readonly List<string> Commands = new List<string>();
        }

        private readonly Dictionary<string, Table> _tables = new Dictionary<string, Table>();

        public void AddChain(string table, string chain)
        {
            if (!_tables.ContainsKey(table)) _tables.Add(table, new Table());
            var chainTable = _tables[table];

            if (chainTable.ChainStates.TryGetValue(chain, out var exists))
            {
                if (exists) throw new IpTablesNetException("Chain has already been added");
                // Recreation must occur after the queued deletion, not in the initial header.
                chainTable.Commands.Add("-N " + chain);
            }
            else chainTable.Chains.Add(chain);
            chainTable.ChainStates[chain] = true;
        }

        public void AddCommand(string table, string ruleCommand)
        {
            if (!_tables.ContainsKey(table)) _tables.Add(table, new Table());
            var commandTable = _tables[table];

            //iptables-restore doesnt support ' quotes
            ruleCommand = NormalizeQuotes(ruleCommand);


            commandTable.Commands.Add(ruleCommand);
        }

        private static string NormalizeQuotes(string value)
        {
            string[] arguments;
            bool[] literal;
            try { arguments = ArgumentHelper.SplitArguments(value, out literal); }
            catch (FormatException ex) { throw new IpTablesNetException("Unterminated quoted restore argument", ex); }
            if (arguments.Any(argument => argument.IndexOfAny(new[] { '\0', '\r', '\n' }) >= 0))
                throw new IpTablesNetException("Restore arguments cannot contain NUL or line breaks");
            return string.Join(" ", arguments.Select((argument, index) =>
                literal[index] || argument.Length == 0 || argument.Any(char.IsWhiteSpace) ||
                argument.IndexOfAny(new[] { '\'', '"', '\\' }) >= 0
                    ? "\"" + argument.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\""
                    : argument));
        }

        private bool WriteOutputLine(StreamWriter output, string line)
        {
            if (!output.BaseStream.CanWrite) throw new IOException("Restore stream is not writable");
            output.WriteLine(line);
            output.Flush();
            return true;
        }

        public bool WriteOutput(StreamWriter output)
        {
            bool res;
            foreach (var table in _tables)
            {
                res = WriteOutputLine(output, "*" + table.Key);
                if (!res) return true;


                foreach (var chain in table.Value.Chains)
                {
                    if (IPTablesTables.IsInternalChain(table.Key, chain))
                        res = WriteOutputLine(output, ":" + chain + " ACCEPT [0:0]");
                    else
                        res = WriteOutputLine(output, ":" + chain + " - [0:0]");
                    if (!res) return true;
                }

                foreach (var command in table.Value.Commands)
                {
                    Log.Information("-t " + table.Key + " " + command);
                    res = WriteOutputLine(output, command);
                    if (!res) return true;
                }

                res = WriteOutputLine(output, "COMMIT");
                if (!res) return true;
                res = WriteOutputLine(output, "");
                if (!res) return true;
            }

            if (_tables.Count != 0) return true;

            return false;
        }

        public void Clear()
        {
            _tables.Clear();
        }

        public bool TryGetChainState(string table, string chainName, out bool exists)
        {
            exists = false;
            return _tables.TryGetValue(table, out var value) && value.ChainStates.TryGetValue(chainName, out exists);
        }

        public bool HasChain(string table, string chainName) => TryGetChainState(table, chainName, out var exists) && exists;

        public void DeleteChain(string table, string chainName, bool flush = false)
        {
            if (!_tables.TryGetValue(table, out var value)) _tables.Add(table, value = new Table());
            if (flush) AddCommand(table, "-F " + chainName);
            AddCommand(table, "-X " + chainName);
            value.ChainStates[chainName] = false;
        }
    }
}
