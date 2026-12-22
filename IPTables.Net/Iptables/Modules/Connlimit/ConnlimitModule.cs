using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using IPTables.Net.Iptables.DataTypes;

namespace IPTables.Net.Iptables.Modules.Connlimit
{
    [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors | DynamicallyAccessedMemberTypes.PublicMethods | DynamicallyAccessedMemberTypes.PublicProperties | DynamicallyAccessedMemberTypes.NonPublicFields)]
    public class ConnlimitModule : ModuleBase, IIpTablesModule, IEquatable<ConnlimitModule>
    {
        public enum AddrMode
        {
            Source,
            Target
        }

        private const string OptionUpto = "--connlimit-upto";
        private const string OptionAbove = "--connlimit-above";
        private const string OptionMask = "--connlimit-mask";
        private const string OptionSourceAddr = "--connlimit-saddr";
        private const string OptionDestinationAddr = "--connlimit-daddr";

        private long _above = -1;
        private long _upto = -1;
        private int _mask = -1;
        private readonly int _defaultMask;

        // -1 clears a threshold; the complete native unsigned range remains available.
        public long Above
        {
            get => _above;
            set
            {
                ValidateThreshold(value);
                _above = value;
                if (value >= 0) _upto = -1;
            }
        }

        public AddrMode LimitMatch { get; set; } = AddrMode.Source;
        public int Mask
        {
            get => _mask;
            set
            {
                if (value < -1 || value > _defaultMask) throw new ArgumentOutOfRangeException(nameof(value));
                _mask = value;
            }
        }
        public long Upto
        {
            get => _upto;
            set
            {
                ValidateThreshold(value);
                _upto = value;
                if (value >= 0) _above = -1;
            }
        }

        private int EffectiveMask => Mask == -1 ? _defaultMask : Mask;

        private static void ValidateThreshold(long value)
        {
            if (value < -1 || value > uint.MaxValue) throw new ArgumentOutOfRangeException(nameof(value));
        }

        public ConnlimitModule(int version) : base(version)
        {
            _defaultMask = version == 6 ? 128 : 32;
        }

        public bool Equals(ConnlimitModule other)
        {
            if (ReferenceEquals(null, other)) return false;
            if (ReferenceEquals(this, other)) return true;
            return Above == other.Above && LimitMatch == other.LimitMatch && EffectiveMask == other.EffectiveMask && Upto == other.Upto;
        }

        public bool NeedsLoading => true;

        public int Feed(CommandParser parser, bool not)
        {
            switch (parser.GetCurrentArg())
            {
                case OptionUpto:
                    if (not) Above = FlexibleUInt32.Parse(parser.GetNextArg());
                    else Upto = FlexibleUInt32.Parse(parser.GetNextArg());
                    return 1;

                case OptionAbove:
                    if (not) Upto = FlexibleUInt32.Parse(parser.GetNextArg());
                    else Above = FlexibleUInt32.Parse(parser.GetNextArg());
                    return 1;
                case OptionMask:
                    Mask = checked((int)FlexibleUInt32.Parse(parser.GetNextArg()));
                    return 1;

                case OptionSourceAddr:
                    LimitMatch = AddrMode.Source;
                    return 0;

                case OptionDestinationAddr:
                    LimitMatch = AddrMode.Target;
                    return 0;
            }

            return 0;
        }

        public string GetRuleString()
        {
            var sb = new StringBuilder();

            if (Upto != -1)
            {
                sb.Append("--connlimit-upto ");
                sb.Append(Upto);
            }

            if (Above != -1)
            {
                if (sb.Length != 0)
                    sb.Append(" ");
                sb.Append("--connlimit-above ");
                sb.Append(Above);
            }

            if (Mask != -1)
            {
                if (sb.Length != 0)
                    sb.Append(" ");
                sb.Append("--connlimit-mask ");
                sb.Append(Mask);
            }

            if (LimitMatch != AddrMode.Source)
            {
                if (sb.Length != 0)
                    sb.Append(" ");
                sb.Append(OptionDestinationAddr);
            }

            return sb.ToString();
        }

        public static HashSet<string> GetOptions()
        {
            var options = new HashSet<string>
            {
                OptionUpto,
                OptionAbove,
                OptionMask,
                OptionSourceAddr,
                OptionDestinationAddr
            };
            return options;
        }

        public static ModuleEntry GetModuleEntry()
        {
            return GetModuleEntryInternal("connlimit", typeof(ConnlimitModule), GetOptions, (version) => new ConnlimitModule(version));
        }

        public override bool Equals(object obj)
        {
            if (ReferenceEquals(null, obj)) return false;
            if (ReferenceEquals(this, obj)) return true;
            if (obj.GetType() != GetType()) return false;
            return Equals((ConnlimitModule) obj);
        }

        public override int GetHashCode()
        {
            unchecked
            {
                var hashCode = Above.GetHashCode();
                hashCode = (hashCode * 397) ^ (int) LimitMatch;
                hashCode = (hashCode * 397) ^ EffectiveMask;
                hashCode = (hashCode * 397) ^ Upto.GetHashCode();
                return hashCode;
            }
        }
    }
}
