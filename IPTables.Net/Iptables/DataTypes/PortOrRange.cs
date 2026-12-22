using System;

namespace IPTables.Net.Iptables.DataTypes
{
    public struct PortOrRange : IEquatable<PortOrRange>
    {
        public static PortOrRange Any = new PortOrRange(0, 0, ':');
        private readonly uint _lowerPort;
        private readonly char _splitChar;
        private readonly uint _upperPort;

        public PortOrRange(uint lowerPort, uint upperPort, char splitChar = ':')
        {
            if (lowerPort > upperPort) throw new ArgumentOutOfRangeException(nameof(upperPort));
            _lowerPort = lowerPort;
            _upperPort = upperPort;
            _splitChar = splitChar;
        }

        public PortOrRange(uint lowerPort, char splitChar = ':')
        {
            _upperPort = _lowerPort = lowerPort;
            _splitChar = splitChar;
        }

        public uint UpperPort => _upperPort;

        public uint LowerPort => _lowerPort;

        public bool IsRange()
        {
            return _upperPort != _lowerPort;
        }

        public override string ToString()
        {
            if (LowerPort == UpperPort) return LowerPort.ToString();

            return string.Format("{0}{2}{1}", LowerPort, UpperPort, _splitChar);
        }

        public static PortOrRange Parse(string getNextArg, char splitChar)
        {
            return Parse(getNextArg, splitChar, false);
        }

        public static PortOrRange Parse(string getNextArg, char splitChar, bool nativeBaseZero)
        {
            return Parse(getNextArg, splitChar, nativeBaseZero, false);
        }

        public static PortOrRange Parse(string getNextArg, char splitChar, bool nativeBaseZero, bool allowOpenBounds)
        {
            uint ParseValue(string text)
            {
                var value = nativeBaseZero ? FlexibleUInt32.Parse(text) : uint.Parse(text);
                if (allowOpenBounds && value > ushort.MaxValue)
                    throw new ArgumentOutOfRangeException(nameof(text), "The value must fit a sixteen-bit range");
                return value;
            }
            var split = getNextArg.Split(new[] {splitChar});
            if (split.Length == 1) return new PortOrRange(ParseValue(split[0]), splitChar);

            if (split.Length != 2) throw new FormatException("Expected one value or two range endpoints");
            var lower = allowOpenBounds && split[0].Length == 0 ? 0 : ParseValue(split[0]);
            var upper = allowOpenBounds && split[1].Length == 0 ? ushort.MaxValue : ParseValue(split[1]);
            return new PortOrRange(lower, upper, splitChar);
        }

        internal static ValueOrNot<PortOrRange> NormalizeTransportMatch(ValueOrNot<PortOrRange> value) =>
            !value.Null && !value.Not && value.Value.LowerPort == 0 && value.Value.UpperPort == ushort.MaxValue
                ? default : value;

        public bool Equals(PortOrRange other)
        {
            return _lowerPort == other._lowerPort && _upperPort == other._upperPort;
        }

        public override bool Equals(object obj)
        {
            if (ReferenceEquals(null, obj)) return false;
            return obj is PortOrRange && Equals((PortOrRange) obj);
        }

        public override int GetHashCode()
        {
            unchecked
            {
                return ((int) _lowerPort * 397) ^ (int) _upperPort;
            }
        }
    }
}
