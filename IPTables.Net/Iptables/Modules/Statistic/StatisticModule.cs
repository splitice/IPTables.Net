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
        private const double ProbabilityScale = 2147483648.0;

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
            get => Every.Null ? default : new ValueOrNot<float>((float)(Every.Value / ProbabilityScale), Every.Not);
            set
            {
                if (value.Null) { Every = default; return; }
                SetProbability(value.Value, value.Not);
            }
        }

        private void SetProbability(double value, bool not)
        {
            if (!double.IsFinite(value) || value < 0 || value > 1)
                throw new ArgumentOutOfRangeException(nameof(value), "Probability must be between zero and one");
            Every = new ValueOrNot<uint>((uint)Math.Round(value * ProbabilityScale, MidpointRounding.AwayFromZero), not);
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
                    SetProbability(double.Parse(parser.GetNextArg(), NumberStyles.Float, CultureInfo.InvariantCulture), not);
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

            sb.Append(OptionModeLong + " " + OutputMode(Mode));

            switch (Mode)
            {
                case Modes.Nth:
                    if (!Every.Null) sb.Append(" " + Every.ToOption(OptionEveryLong));
                    sb.Append(" " + OptionPacketLong + " " + Packet);
                    break;
                case Modes.Random:
                    if (!Every.Null)
                    {
                        if (Every.Value > ProbabilityScale)
                            throw new ArgumentOutOfRangeException(nameof(Every), "A random threshold cannot exceed 2^31");
                        // Eleven decimal places preserve every native 31-bit probability bucket.
                        sb.Append(" " + Every.ToOption(OptionProbabilityLong,
                            (Every.Value / ProbabilityScale).ToString("0.###########", CultureInfo.InvariantCulture)));
                    }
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
