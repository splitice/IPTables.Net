using System;
using System.Collections.Generic;
using System.Linq;
using IPTables.Net.Exceptions;
using Serilog;
using IPTables.Net.Supporting;

namespace IPTables.Net.Iptables.Adapter.Client
{
    internal abstract class IpTablesAdapterClientBase : IIPTablesAdapterClient
    {
        protected static readonly ILogger Log = IPTablesLogManager.GetLogger<IIPTablesAdapterClient>();

        public abstract void StartTransaction();

        public abstract void EndTransactionCommit();

        public abstract void EndTransactionRollback();

        public abstract bool HasChain(string table, string chainName);

        public abstract void AddChain(string table, string chainName);

        public abstract void DeleteChain(string table, string chainName, bool flush = false);

        public abstract void DeleteRule(string table, string chainName, int position);

        public abstract void DeleteRule(IpTablesRule rule);

        public abstract void InsertRule(IpTablesRule rule);

        public abstract void ReplaceRule(IpTablesRule rule);

        public abstract void AddRule(IpTablesRule rule);
        public abstract void AddRule(string rule);
        public abstract Version GetIptablesVersion();

        public abstract IpTablesChainSet ListRules(string table);


        public virtual List<string> GetChains(string table)
        {
            return ListRules(table).Chains.Select((a) => a.Name).ToList();
        }

        public abstract void Dispose();

        private static readonly IReadOnlyDictionary<string, int> RawOptionArity = BuildRawOptionArity();

        private static Dictionary<string, int> BuildRawOptionArity()
        {
            var result = new Dictionary<string, int>(StringComparer.Ordinal);

            // Keep aliases together. Counts include required positional operands, such as
            // the second counter or TCP flag mask, rather than just getopt's first operand.
            Add(0,
                "-4 --ipv4", "-6 --ipv6", "-f --fragment --fragments",
                "-n --numeric", "-v --verbose", "-x --exact", "-V --version", "-0 --line-numbers",
                "--syn", "--set --rcheck --update --remove --rsource --rdest --reap --rttl",
                "--save-mark --restore-mark", "--log-tcp-sequence --log-tcp-options --log-ip-options",
                "--random --random-fully --persistent");
            Add(1,
                "-A --append", "-D --delete", "-C --check", "-I --insert", "-N --new-chain",
                "-p --protocol", "-s --source --src", "-d --destination --dst",
                "-i --in-interface", "-o --out-interface", "-m --match", "-j --jump", "-g --goto", "-M --modprobe",
                "--comment", "--string --hex-string --algo --from --to",
                "--sport --source-port --dport --destination-port",
                "--sports --source-ports --dports --destination-ports --ports --tcp-option",
                "--log-prefix --log-level", "--nflog-prefix --nflog-group --nflog-range --nflog-threshold",
                "--ctstate --state", "--limit --limit-burst",
                "--hashlimit --hashlimit-upto --hashlimit-above --hashlimit-name --hashlimit-mode --hashlimit-burst",
                "--hashlimit-srcmask --hashlimit-dstmask",
                "--hashlimit-htable-size --hashlimit-htable-max --hashlimit-htable-expire --hashlimit-htable-gcinterval",
                "--mark --set-mark --set-xmark --and-mark --or-mark --xor-mark",
                "--name --seconds --hitcount --mask", "--mode --probability --every --packet",
                "--u32 --length --nfacct-name --reject-with --to-destination --to-source --to-ports");
            Add(2,
                "-c --set-counters", "--tcp-flags", "--match-set",
                "-R --replace", "-E --rename-chain", "-P --policy");
            return result;

            void Add(int operandCount, params string[] aliasGroups)
            {
                foreach (var aliases in aliasGroups)
                    foreach (var option in aliases.Split(' '))
                        result.Add(option, operandCount);
            }
        }

        private static bool TryGetRawOptionArity(string option, out int arity)
        {
            if (RawOptionArity.TryGetValue(option, out arity)) return true;

            var equals = option.IndexOf('=');
            if (option.StartsWith("--", StringComparison.Ordinal) && equals > 2 &&
                RawOptionArity.TryGetValue(option.Substring(0, equals), out arity) && arity > 0)
            {
                arity--; // The first operand is already attached: --comment=value.
                return true;
            }
            if (option.Length > 2 && option[0] == '-' && option[1] != '-' &&
                RawOptionArity.TryGetValue(option.Substring(0, 2), out arity) && arity > 0)
            {
                arity--; // Short required operands can be attached too: -ptcp.
                return true;
            }
            return false;
        }

        protected string ExtractTable(string rule) => ExtractTable(rule, out _);

        protected string ExtractTable(string rule, out string withoutTable)
        {
            var arguments = ArgumentHelper.SplitArguments(rule);
            var kept = new List<string>();
            var table = "filter";
            var opaqueOption = false;
            for (var i = 0; i < arguments.Length; i++)
            {
                var option = arguments[i];
                var separate = option == "-t" || option == "--table";
                var attached = option.StartsWith("--table=", StringComparison.Ordinal) ||
                    option.StartsWith("-t", StringComparison.Ordinal) && option.Length > 2;
                if (separate || attached)
                {
                    if (opaqueOption)
                        throw new IpTablesNetException("Move the table option before extension options with unknown argument counts");
                    if (separate)
                    {
                        if (++i == arguments.Length) throw new IpTablesNetException("Missing table name");
                        table = arguments[i];
                    }
                    else table = option.StartsWith("--table=", StringComparison.Ordinal) ? option.Substring(8) : option.Substring(2);
                    if (table.Length == 0 || table.Length > 31 || table.Any(c =>
                        !(c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '_' or '-')))
                        throw new IpTablesNetException("Invalid table name");
                    continue;
                }
                kept.Add(option);
                if (TryGetRawOptionArity(option, out var arity))
                {
                    if (i + arity >= arguments.Length) throw new IpTablesNetException("Missing argument for " + option);
                    while (arity-- > 0) kept.Add(arguments[++i]);
                }
                else if (option.StartsWith("-", StringComparison.Ordinal)) opaqueOption = true;
            }
            withoutTable = string.Join(" ", kept.Select(ShellHelper.EscapeArguments));
            return table;
        }
    }
}
