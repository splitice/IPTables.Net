using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using IPTables.Net.Exceptions;
using IPTables.Net.Iptables.DataTypes;
using IPTables.Net.Iptables.Helpers;
using IPTables.Net.Supporting;

namespace IPTables.Net.Iptables.Modules.HashLimit
{
    [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors | DynamicallyAccessedMemberTypes.PublicMethods | DynamicallyAccessedMemberTypes.PublicProperties | DynamicallyAccessedMemberTypes.NonPublicFields)]
    public class HashLimitModule : ModuleBase, IIpTablesModule, IEquatable<HashLimitModule>
    {
        private const string OptionHashLimit = "--hashlimit";
        private const string OptionHashLimitUpto = "--hashlimit-upto";
        private const string OptionHashLimitAbove = "--hashlimit-above";
        private const string OptionHashLimitBurst = "--hashlimit-burst";
        private const string OptionHashLimitName = "--hashlimit-name";
        private const string OptionHashLimitMode = "--hashlimit-mode";
        private const string OptionHashLimitSrcMask = "--hashlimit-srcmask";
        private const string OptionHashLimitDstMask = "--hashlimit-dstmask";
        private const string OptionHashLimitHtableSize = "--hashlimit-htable-size";
        private const string OptionHashLimitHtableMax = "--hashlimit-htable-max";
        private const string OptionHashLimitHtableExpire = "--hashlimit-htable-expire";
        private const string OptionHashLimitHtableGcInterval = "--hashlimit-htable-gcinterval";

        private const int DefaultMaskIpv4 = 32;
        private const int DefaultMaskIpv6 = 128;
        private char _scale = 'b';

        public const ushort ByteShift = 4;

        private ulong _burst = 5;
        private char? _burstScale;
        private bool _burstProvided;
        public ulong Burst
        {
            get => _burst;
            set { _burst = value; _burstScale = null; _burstProvided = true; }
        }

        public string Name { get; set; }
        public ulong LimitRate { get; set; } = 3;
        public LimitUnit Unit { get; set; } = LimitUnit.Hour;
        public HashLimitMode LimitMode { get; set; } = HashLimitMode.Upto | HashLimitMode.Packets;
        public string Mode { get; set; } = "";
        public int SrcMask { get; set; }
        public int DstMask { get; set; }
        public long HtableSize { get; set; } = 65000;
        public long HtableMax { get; set; } = 200000;
        public long HtableExpire { get; set; } = 10000;
        public long HtableGcInterval { get; set; } = 1000;

        public char Scale
        {
            get => _scale;
            set => _scale = value;
        }

        public const uint Hz = 250;
        public const ulong LimitScale = 1000000;

        public HashLimitModule(int version) : base(version)
        {
            if (version == 4)
            {
                SrcMask = DefaultMaskIpv4;
                DstMask = DefaultMaskIpv4;
            }
            else if (version == 6)
            {
                SrcMask = DefaultMaskIpv6;
                DstMask = DefaultMaskIpv6;
            }
        }


        private static uint _POW2_BELOW2(uint x)
        {
            return x | (x >> 1);
        }

        private static uint _POW2_BELOW4(uint x)
        {
            return _POW2_BELOW2(x) | _POW2_BELOW2(x >> 2);
        }

        private static uint _POW2_BELOW8(uint x)
        {
            return _POW2_BELOW4(x) | _POW2_BELOW4(x >> 4);
        }

        private static uint _POW2_BELOW16(uint x)
        {
            return _POW2_BELOW8(x) | _POW2_BELOW8(x >> 8);
        }

        private static uint _POW2_BELOW32(uint x)
        {
            return _POW2_BELOW16(x) | _POW2_BELOW16(x >> 16);
        }

        private static uint POW2_BELOW32(uint x)
        {
            return (_POW2_BELOW32(x) >> 1) + 1;
        }

        public bool Equals(HashLimitModule other)
        {
            if (ReferenceEquals(null, other)) return false;
            if (ReferenceEquals(this, other)) return true;
            return Unit == other.Unit && LimitMode == other.LimitMode &&
                   CanonicalRate() == other.CanonicalRate() && CanonicalBurst() == other.CanonicalBurst() &&
                   string.Equals(Name, other.Name) && string.Equals(Mode, other.Mode) && SrcMask == other.SrcMask &&
                   DstMask == other.DstMask && HtableSize == other.HtableSize && HtableMax == other.HtableMax &&
                   HtableExpire == other.HtableExpire && HtableGcInterval == other.HtableGcInterval;
        }

        private static ulong ComparablyReduce(ulong a, LimitUnit unit)
        {
            var factor = LimitScaleFactor(unit);
            if (a == 0 || factor == 0) throw new ArgumentOutOfRangeException(nameof(a), "Rate and unit must be positive");
            var interval = LimitScale * factor / a;
            const uint MaxCpj = 0xFFFFFFFF / Hz;
            var creditsPerSecond = (ulong)Hz * POW2_BELOW32(MaxCpj);
            // Divide into whole and fractional seconds to avoid overflowing the product.
            return interval / LimitScale * creditsPerSecond +
                   interval % LimitScale * creditsPerSecond / LimitScale;
        }

        public static bool CompareRate(HashLimitMode mode, ulong a, ulong b, LimitUnit unit)
        {
            if ((mode & HashLimitMode.Bytes) == 0)
            {
                var a32 = ComparablyReduce(a, unit);
                var b32 = ComparablyReduce(b, unit);

                return a32 == b32;
            }

            return a == b;
        }

        public bool NeedsLoading => true;

        private static ulong ParseAmount(string text, out char scale, bool nativeBaseZero = false)
        {
            text = text.ToLowerInvariant();
            scale = 'b';
            if (nativeBaseZero)
            {
                // Parse a complete integer first: the final 'b' in 0xab is a hex digit.
                try { return FlexibleUInt64.Parse(text); }
                catch (FormatException) { }
            }
            if (text.EndsWith("b", StringComparison.Ordinal)) text = text.Substring(0, text.Length - 1);
            if (text.Length != 0 && (text[^1] == 'k' || text[^1] == 'm' || text[^1] == 'g'))
            { scale = text[^1]; text = text.Substring(0, text.Length - 1); }
            return nativeBaseZero ? FlexibleUInt64.Parse(text) : ulong.Parse(text);
        }

        public int Feed(CommandParser parser, bool not)
        {
            var current = parser.GetCurrentArg();
            switch (current)
            {
                case OptionHashLimitMode:
                    Mode = parser.GetNextArg();
                    return 1;
                case OptionHashLimitSrcMask:
                    SrcMask = checked((int)FlexibleUInt32.Parse(parser.GetNextArg()));
                    return 1;
                case OptionHashLimitDstMask:
                    DstMask = checked((int)FlexibleUInt32.Parse(parser.GetNextArg()));
                    return 1;
                case OptionHashLimitHtableSize:
                    HtableSize = FlexibleUInt32.Parse(parser.GetNextArg());
                    return 1;
                case OptionHashLimitHtableMax:
                    HtableMax = FlexibleUInt32.Parse(parser.GetNextArg());
                    return 1;
                case OptionHashLimitHtableExpire:
                    HtableExpire = FlexibleUInt32.Parse(parser.GetNextArg());
                    return 1;
                case OptionHashLimitHtableGcInterval:
                    HtableGcInterval = FlexibleUInt32.Parse(parser.GetNextArg());
                    return 1;

                case OptionHashLimitName:
                    Name = parser.GetNextArg();
                    return 1;

                case OptionHashLimit:
                case OptionHashLimitAbove:
                case OptionHashLimitUpto:
                    var s = parser.GetNextArg().Split(new[] {'/'});
                    if (s.Length > 2) throw new IpTablesNetException("Invalid limit format");
                    var bytes = s[0].EndsWith("b", StringComparison.OrdinalIgnoreCase);
                    if (bytes)
                    {
                        var amount = ParseAmount(s[0], out _scale);
                        if (amount == 0) throw new IpTablesNetException("Rate must be positive");
                        LimitRate = Math.Max(1, RoundByte(amount));
                    }
                    else
                    {
                        _scale = 'b';
                        LimitRate = ulong.Parse(s[0]);
                        if (LimitRate == 0) throw new IpTablesNetException("Rate must be positive");
                    }

                    Unit = s.Length == 2 ? GetUnit(s[1]) : LimitUnit.Hour;
                    var above = (current == OptionHashLimitAbove) ^ not;
                    LimitMode = (bytes ? HashLimitMode.Bytes : HashLimitMode.Packets) |
                        (above ? HashLimitMode.Above : HashLimitMode.Upto);

                    return 1;

                case OptionHashLimitBurst:
                    Burst = ParseAmount(parser.GetNextArg(), out var burstScale, true);
                    _burstScale = burstScale;

                    return 1;
            }

            return 0;
        }

        public static ulong RoundByte(ulong bytes, uint mult)
        {
            if (mult == 0) throw new ArgumentOutOfRangeException(nameof(mult));
            bytes = checked(bytes * mult);
            var cost = ByteCost(bytes);
            var r = cost != 0 ? uint.MaxValue / cost : uint.MaxValue;
            r = (r - 1) << ByteShift;
            r /= mult;
            return r;
        }

        private ulong RoundByte(ulong bytes)
        {
            var mult = GetMultiplyScale();
            return RoundByte(bytes, mult);
        }

        public uint GetMultiplyScale()
        {
            return ScaleFactor(_scale);
        }

        private static uint ScaleFactor(char scale)
        {
            switch (scale)
            {
                case 'k':
                    return 1024;
                case 'm':
                    return 1024 * 1024;
                case 'g':
                    return 1024 * 1024 * 1024;
            }

            return 1;
        }

        private static ulong ByteCost(ulong bytes)
        {
            var chunks = bytes >> ByteShift;
            if (chunks >= uint.MaxValue) throw new ArgumentOutOfRangeException(nameof(bytes), "Byte rate exceeds kernel representation");
            return uint.MaxValue / (chunks + 1);
        }

        private bool ByteMode => (LimitMode & HashLimitMode.Bytes) != 0;
        private ulong RateBytes => RoundByte(checked(LimitRate * GetMultiplyScale()), 1);
        private ulong CanonicalRate() => ByteMode ? ByteCost(checked(LimitRate * GetMultiplyScale())) : ComparablyReduce(LimitRate, Unit);
        private ulong CanonicalBurst()
        {
            if (!ByteMode) return checked(Burst * ScaleFactor(_burstScale ?? 'b'));
            if (!_burstProvided || Burst == 0) return 0;
            var rate = RateBytes;
            var bytes = checked(Burst * ScaleFactor(_burstScale ?? _scale));
            if (rate == 0 || bytes < rate)
                throw new IpTablesNetException("Byte burst must be at least one representable rate quantum");
            return bytes / rate + (bytes % rate == 0 ? 0ul : 1ul);
        }

        public string GetRuleString()
        {
            var sb = new StringBuilder();

            sb.Append(OptionHashLimitName);
            sb.Append(" ");
            sb.Append(ShellHelper.EscapeArguments(Name));

            sb.Append(" ");
            if ((LimitMode & HashLimitMode.Above) == 0)
                sb.Append(OptionHashLimitUpto);
            else
                sb.Append(OptionHashLimitAbove);
            sb.Append(" ");
            if ((LimitMode & HashLimitMode.Bytes) == HashLimitMode.Bytes)
                OutputByte(sb, LimitRate);
            else
                sb.Append(LimitRate);
            sb.Append("/");
            sb.Append(GetUnit(Unit));

            if (!ByteMode || CanonicalBurst() != 0)
            {
                sb.Append(" ");
                sb.Append(OptionHashLimitBurst);
                sb.Append(" ");
                if (ByteMode)
                {
                    var credits = CanonicalBurst();
                    var bytes = checked(credits * RateBytes);
                    var scale = GetMultiplyScale();
                    var displayed = bytes / scale;
                    var truncated = displayed * scale;
                    if (truncated >= RateBytes && truncated / RateBytes + (truncated % RateBytes == 0 ? 0ul : 1ul) == credits)
                        OutputByte(sb, displayed);
                    else sb.Append(bytes).Append('b');
                }
                else sb.Append(CanonicalBurst());
            }

            if (!string.IsNullOrEmpty(Mode))
            {
                sb.Append(" ");
                sb.Append(OptionHashLimitMode);
                sb.Append(" ");
                sb.Append(Mode);
            }

            sb.Append(" ");
            sb.Append(OptionHashLimitSrcMask);
            sb.Append(" ");
            sb.Append(SrcMask);

            sb.Append(" ");
            sb.Append(OptionHashLimitDstMask);
            sb.Append(" ");
            sb.Append(DstMask);

            sb.Append(" ");
            sb.Append(OptionHashLimitHtableSize);
            sb.Append(" ");
            sb.Append(HtableSize);

            sb.Append(" ");
            sb.Append(OptionHashLimitHtableMax);
            sb.Append(" ");
            sb.Append(HtableMax);

            sb.Append(" ");
            sb.Append(OptionHashLimitHtableExpire);
            sb.Append(" ");
            sb.Append(HtableExpire);

            sb.Append(" ");
            sb.Append(OptionHashLimitHtableGcInterval);
            sb.Append(" ");
            sb.Append(HtableGcInterval);

            return sb.ToString();
        }

        private void OutputByte(StringBuilder sb, ulong limitRate)
        {
            sb.Append(limitRate);
            if (_scale != 'b') sb.Append(_scale);
            sb.Append("b");
        }

        private LimitUnit GetUnit(string strUnit)
        {
            switch (strUnit)
            {
                case "s":
                case "sec":
                case "second":
                    return LimitUnit.Second;
                case "m":
                case "min":
                case "minute":
                    return LimitUnit.Minute;
                case "h":
                case "hour":
                    return LimitUnit.Hour;
                case "d":
                case "day":
                    return LimitUnit.Day;
            }

            throw new IpTablesNetException("Invalid limit unit");
        }

        private string GetUnit(LimitUnit limitUnit)
        {
            switch (limitUnit)
            {
                case LimitUnit.Second:
                    return "second";
                case LimitUnit.Minute:
                    return "minute";
                case LimitUnit.Hour:
                    return "hour";
                case LimitUnit.Day:
                    return "day";
            }

            throw new IpTablesNetException("Invalid hashlimit unit");
        }

        public static uint LimitScaleFactor(LimitUnit unit)
        {
            switch (unit)
            {
                case LimitUnit.Second: return 1;
                case LimitUnit.Minute: return 60;
                case LimitUnit.Hour: return 60 * 60;
                case LimitUnit.Day: return 60 * 60 * 24;
            }

            return 0;
        }

        public static HashSet<string> GetOptions()
        {
            var options = new HashSet<string>
            {
                OptionHashLimit,
                OptionHashLimitAbove,
                OptionHashLimitUpto,
                OptionHashLimitBurst,
                OptionHashLimitDstMask,
                OptionHashLimitHtableExpire,
                OptionHashLimitHtableGcInterval,
                OptionHashLimitHtableMax,
                OptionHashLimitHtableSize,
                OptionHashLimitMode,
                OptionHashLimitName,
                OptionHashLimitSrcMask
            };
            return options;
        }

        public static ModuleEntry GetModuleEntry()
        {
            return GetModuleEntryInternal("hashlimit", typeof(HashLimitModule), GetOptions, (version) => new HashLimitModule(version));
        }

        public override bool Equals(object obj)
        {
            if (ReferenceEquals(null, obj)) return false;
            if (ReferenceEquals(this, obj)) return true;
            if (obj.GetType() != GetType()) return false;
            return Equals((HashLimitModule) obj);
        }

        public override int GetHashCode()
        {
            unchecked
            {
                var hashCode = CanonicalBurst().GetHashCode();
                hashCode = (hashCode * 397) ^ (Name != null ? Name.GetHashCode() : 0);
                hashCode = (hashCode * 397) ^ CanonicalRate().GetHashCode();
                hashCode = (hashCode * 397) ^ (int) Unit;
                hashCode = (hashCode * 397) ^ (int) LimitMode;
                hashCode = (hashCode * 397) ^ (Mode != null ? Mode.GetHashCode() : 0);
                hashCode = (hashCode * 397) ^ SrcMask;
                hashCode = (hashCode * 397) ^ DstMask;
                hashCode = (hashCode * 397) ^ HtableSize.GetHashCode();
                hashCode = (hashCode * 397) ^ HtableMax.GetHashCode();
                hashCode = (hashCode * 397) ^ HtableExpire.GetHashCode();
                hashCode = (hashCode * 397) ^ HtableGcInterval.GetHashCode();
                return hashCode;
            }
        }
    }
}
