using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;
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
        private IPAddress _addressMask;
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
                _addressMask = null;
            }
        }

        /// <summary>An optional address-form mask, including noncontiguous masks. Setting Mask clears this value.</summary>
        public IPAddress AddressMask
        {
            get => _addressMask == null ? null : new IPAddress(_addressMask.GetAddressBytes());
            set
            {
                var family = _defaultMask == 32 ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6;
                if (value != null && value.AddressFamily != family)
                    throw new ArgumentException("The mask must match the module's address family", nameof(value));
                _addressMask = value == null ? null : new IPAddress(value.GetAddressBytes());
                _mask = -1;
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

        private IPAddress EffectiveMask
        {
            get
            {
                if (_addressMask != null) return _addressMask;
                var bytes = new byte[_defaultMask / 8];
                var prefix = Mask == -1 ? _defaultMask : Mask;
                for (var i = 0; i < bytes.Length; i++)
                    bytes[i] = (byte)(255 << (8 - Math.Clamp(prefix - i * 8, 0, 8)));
                return new IPAddress(bytes);
            }
        }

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
            return Above == other.Above && LimitMatch == other.LimitMatch && EffectiveMask.Equals(other.EffectiveMask) && Upto == other.Upto;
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
                    var mask = parser.GetNextArg();
                    if (mask.Contains('.') || mask.Contains(':')) AddressMask = IPAddress.Parse(mask);
                    else
                    {
                        var prefix = FlexibleUInt32.Parse(mask);
                        if (prefix <= _defaultMask) Mask = (int)prefix;
                        else AddressMask = IPAddress.Parse(mask);
                    }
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

            if (Mask != -1 || _addressMask != null)
            {
                if (sb.Length != 0)
                    sb.Append(" ");
                sb.Append("--connlimit-mask ");
                if (_addressMask != null) sb.Append(_addressMask);
                else sb.Append(Mask);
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
                hashCode = (hashCode * 397) ^ EffectiveMask.GetHashCode();
                hashCode = (hashCode * 397) ^ Upto.GetHashCode();
                return hashCode;
            }
        }
    }
}
