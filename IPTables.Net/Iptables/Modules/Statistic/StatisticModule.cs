using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using IPTables.Net.Iptables.DataTypes;
using IPTables.Net.Iptables.Helpers;
using IPTables.Net.Iptables.Modules.Log;

namespace IPTables.Net.Iptables.Modules.Statistic
{
    public class StatisticModule : ModuleBase, IEquatable<StatisticModule>, IIpTablesModule
    {
        private const string OptionModeLong = "--mode";
        private const string OptionProbabilityLong = "--probability";
        private const string OptionEveryLong = "--every";
        private const string OptionPacketLong = "--packet";

        public enum Modes
        {
            Random,
            Nth
        }

        public Modes Mode;
        public ValueOrNot<uint> Every;
        public uint Packet;

        public ValueOrNot<float> Probability
        {
            get => new ValueOrNot<float>(Every.Value / 2147483648.0f, Every.Not);
            set
            {
                if (value.Null) { Every = default; return; }
                if (!float.IsFinite(value.Value) || value.Value < 0 || value.Value > 1)
                    throw new ArgumentOutOfRangeException(nameof(value), "Probability must be between zero and one");
                Every = new ValueOrNot<uint>((uint)Math.Ceiling(value.Value * 2147483648.0), value.Not);
            }
        }

        public StatisticModule(int version)
            : base(version)
        {
        }

        public int Feed(CommandParser parser, bool not)
        {
            switch (parser.GetCurrentArg())
            {
                case OptionModeLong:
                    Mode = ParseMode(parser.GetNextArg());
                    return 1;
                case OptionProbabilityLong:
                    Probability = new ValueOrNot<float>(float.Parse(parser.GetNextArg(), NumberStyles.Float, CultureInfo.InvariantCulture), not);
                    return 1;
                case OptionPacketLong:
                    Packet = FlexibleUInt32.Parse(parser.GetNextArg());
                    return 1;
                case OptionEveryLong:
                    Every = new ValueOrNot<uint>(FlexibleUInt32.Parse(parser.GetNextArg()), not);
                    return 1;
            }

            return 0;
        }

        public static Modes ParseMode(string mode)
        {
            switch (mode)
            {
                case "random":
                    return Modes.Random;
                case "nth":
                    return Modes.Nth;
                default:
                    throw new ArgumentException("Invalid argument: " + mode);
            }
        }

        public static string OutputMode(Modes mode)
        {
            switch (mode)
            {
                case Modes.Random:
                    return "random";
                case Modes.Nth:
                    return "nth";
                default:
                    throw new ArgumentException("Invalid argument: " + mode);
            }
        }

        public bool NeedsLoading => true;

        public string GetRuleString()
        {
            var sb = new StringBuilder();

            sb.Append(OptionModeLong + " " + OutputMode(Mode) + " ");

            switch (Mode)
            {
                case Modes.Nth:
                    sb.Append(Every.ToOption(OptionEveryLong) + " " + OptionPacketLong + " " + Packet);
                    break;
                case Modes.Random:
                    sb.Append(Probability.ToOption(OptionProbabilityLong,
                        Probability.Value.ToString("R", CultureInfo.InvariantCulture)));
                    break;
            }

            return sb.ToString();
        }

        public static HashSet<string> GetOptions()
        {
            var options = new HashSet<string>
            {
                OptionModeLong,
                OptionEveryLong,
                OptionPacketLong,
                OptionProbabilityLong
            };
            return options;
        }

        public static ModuleEntry GetModuleEntry()
        {
            return GetModuleEntryInternal("statistic", typeof(StatisticModule), GetOptions, (version) => new StatisticModule(version));
        }

        public override bool Equals(object obj)
        {
            if (ReferenceEquals(null, obj)) return false;
            if (ReferenceEquals(this, obj)) return true;
            if (obj.GetType() != GetType()) return false;
            return Equals((StatisticModule) obj);
        }

        public bool Equals(StatisticModule other)
        {
            // Every also stores the fixed-point probability in random mode.
            return other != null && Mode == other.Mode && Every.Equals(other.Every) &&
                   (Mode != Modes.Nth || Packet == other.Packet);
        }

        public override int GetHashCode()
        {
            return HashCode.Combine(Mode, Every, Mode == Modes.Nth ? Packet : 0);
        }
    }
}
