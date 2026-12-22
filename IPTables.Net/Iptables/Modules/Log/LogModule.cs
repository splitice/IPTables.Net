using System;
using System.Collections.Generic;
using System.Text;
using IPTables.Net.Iptables.DataTypes;
using IPTables.Net.Iptables.Helpers;
using IPTables.Net.Supporting;

namespace IPTables.Net.Iptables.Modules.Log
{
    public class LogModule : ModuleBase, IEquatable<LogModule>, IIpTablesModule
    {
        private const string OptionPrefixLong = "--log-prefix";
        private const string OptionLevelLong = "--log-level";


        public int LogLevel = 4;
        public string LogPrefix;

        public LogModule(int version) : base(version)
        {
        }

        public bool Equals(LogModule other)
        {
            if (ReferenceEquals(null, other)) return false;
            if (ReferenceEquals(this, other)) return true;
            return string.Equals(LogPrefix, other.LogPrefix) && LogLevel == other.LogLevel;
        }


        public int Feed(CommandParser parser, bool not)
        {
            switch (parser.GetCurrentArg())
            {
                case OptionPrefixLong:
                    LogPrefix = parser.GetNextArg();
                    return 1;
                case OptionLevelLong:
                    LogLevel = ParseLevel(parser.GetNextArg());
                    return 1;
            }

            return 0;
        }

        public bool NeedsLoading => false;

        private static int ParseLevel(string value)
        {
            var level = value switch
            {
                "emerg" or "panic" => 0u,
                "alert" => 1u,
                "crit" => 2u,
                "error" => 3u,
                "warning" => 4u,
                "notice" => 5u,
                "info" => 6u,
                "debug" => 7u,
                _ => FlexibleUInt32.Parse(value)
            };
            if (level > 7) throw new ArgumentOutOfRangeException(nameof(value), "Log level must be between zero and seven");
            return (int)level;
        }

        public string GetRuleString()
        {
            var sb = new StringBuilder();

            if (LogPrefix != null)
            {
                sb.Append(OptionPrefixLong + " ");
                sb.Append(ShellHelper.EscapeArguments(LogPrefix));
            }

            if (sb.Length != 0) sb.Append(" ");
            sb.Append(OptionLevelLong + " ");
            sb.Append(LogLevel);

            return sb.ToString();
        }

        public static HashSet<string> GetOptions()
        {
            var options = new HashSet<string>
            {
                OptionLevelLong,
                OptionPrefixLong
            };
            return options;
        }

        public static ModuleEntry GetModuleEntry()
        {
            return GetTargetModuleEntryInternal("LOG", typeof(LogModule), GetOptions, (version) => new LogModule(version));
        }

        public override bool Equals(object obj)
        {
            if (ReferenceEquals(null, obj)) return false;
            if (ReferenceEquals(this, obj)) return true;
            if (obj.GetType() != GetType()) return false;
            return Equals((LogModule) obj);
        }

        public override int GetHashCode()
        {
            unchecked
            {
                return ((LogPrefix != null ? LogPrefix.GetHashCode() : 0) * 397) ^ LogLevel;
            }
        }
    }
}
