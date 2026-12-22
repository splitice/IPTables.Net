using System;
using System.Net;
using System.Numerics;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using IPTables.Net.Exceptions;

namespace IPTables.Net.Iptables.DataTypes
{
    public struct IPPortOrRange : IEquatable<IPPortOrRange>
    {
        private const string PortPattern = @"[+]?(?:0[xX][0-9a-fA-F]+|[0-9]+)(?:-[+]?(?:0[xX][0-9a-fA-F]+|[0-9]+))?";
        private static Regex ParsePattern = new Regex(
            $@"^(?:(?:(?:\[(?<ip1_1>[0-9a-fA-F\:\.]+)\]-)?\[(?<ip2_1>[0-9a-fA-F\:\.]+)\](?::(?<port_1>{PortPattern}))?)|(?:(?:(?<ip1_2>[0-9\.]+)-)?(?<ip2_2>[0-9\.]+)(?::(?<port_2>{PortPattern}))?)|(?:(?:(?<ip1_3>[0-9a-fA-F\:\.]+)-)?(?<ip2_3>[0-9a-fA-F\:\.]+)))$");

        private readonly IPAddress _lowerAddress;
        private readonly IPAddress _upperAddress;
        private readonly PortOrRange _port;
        private readonly bool _hasPort;
        private readonly bool _isSpecified;

        public IPPortOrRange(IPAddress lowerAddress, IPAddress upperAddress, PortOrRange port)
            : this(lowerAddress, upperAddress, port, port.LowerPort != 0 || port.UpperPort != 0) { }

        /// <summary>Use hasPort to distinguish an explicit zero port from an omitted port.</summary>
        public IPPortOrRange(IPAddress lowerAddress, IPAddress upperAddress, PortOrRange port, bool hasPort)
            : this(lowerAddress, upperAddress, port, hasPort, true) { }

        private IPPortOrRange(IPAddress lowerAddress, IPAddress upperAddress, PortOrRange port, bool hasPort, bool isSpecified)
        {
            ArgumentNullException.ThrowIfNull(lowerAddress);
            ArgumentNullException.ThrowIfNull(upperAddress);
            if (lowerAddress.AddressFamily != upperAddress.AddressFamily ||
                new BigInteger(lowerAddress.GetAddressBytes(), true, true) > new BigInteger(upperAddress.GetAddressBytes(), true, true))
                throw new ArgumentException("Invalid address range");
            if (port.UpperPort > ushort.MaxValue) throw new ArgumentOutOfRangeException(nameof(port));
            _lowerAddress = lowerAddress;
            _upperAddress = upperAddress;
            _port = hasPort ? port : PortOrRange.Any;
            _hasPort = hasPort;
            _isSpecified = isSpecified;
        }

        public IPPortOrRange(IPAddress lowerAddress, IPAddress upperAddress) : this(lowerAddress, upperAddress, PortOrRange.Any) { }
        public IPPortOrRange(IPAddress lowerAddress, PortOrRange port) : this(lowerAddress, lowerAddress, port) { }
        public IPPortOrRange(IPAddress lowerAddress) : this(lowerAddress, lowerAddress, PortOrRange.Any) { }

        public IPAddress LowerAddress => _lowerAddress;

        public IPAddress UpperAddress => _upperAddress;

        public PortOrRange Port => _port;
        public bool HasPort => _hasPort;
        public bool IsSpecified => _isSpecified;

        internal static IPPortOrRange Unspecified => new IPPortOrRange(IPAddress.Any, IPAddress.Any, PortOrRange.Any, false, false);

        public bool Equals(IPPortOrRange other)
        {
            if (!IsSpecified || !other.IsSpecified) return IsSpecified == other.IsSpecified;
            return Equals(LowerAddress, other.LowerAddress) && Equals(UpperAddress, other.UpperAddress) &&
                   HasPort == other.HasPort && (!HasPort || Port.Equals(other.Port));
        }

        public override bool Equals(object obj) => obj is IPPortOrRange other && Equals(other);

        public override int GetHashCode() => !IsSpecified ? 0 :
            HashCode.Combine(LowerAddress, UpperAddress, HasPort, HasPort ? Port.GetHashCode() : 0);

        private string PortStringRepresentation()
        {
            if (!_hasPort) return "";

            return _port.IsRange() ? $"{_port.LowerPort}-{_port.UpperPort}" : _port.LowerPort.ToString();
        }

        public override string ToString()
        {
            if (!IsSpecified) return "";
            var strPort = PortStringRepresentation();
            if (LowerAddress.Equals(UpperAddress))
            {
                if (strPort.Length == 0) return LowerAddress.ToString();
                return FormatIp(LowerAddress) + ":" + PortStringRepresentation();
            }

            if (strPort.Length == 0) return string.Format("{0}-{1}", FormatIp(LowerAddress), FormatIp(UpperAddress));
            return string.Format("{0}-{1}:{2}", FormatIp(LowerAddress), FormatIp(UpperAddress), strPort);
        }

        private string FormatIp(IPAddress ip)
        {
            if (ip.AddressFamily == AddressFamily.InterNetworkV6) return "[" + ip + "]";
            return ip.ToString();
        }

        public static IPPortOrRange Parse(string getNextArg)
        {
            var match = ParsePattern.Match(getNextArg);

            if (!match.Success) throw new ArgumentException("Invalid IP port or range format");

            IPAddress lowerIp = null;
            IPAddress upperIp = null;
            string port = null;

            for (var i = 0; i < match.Groups.Count; i++)
            {
                var g = match.Groups[i];
                if (g.Value == "") continue;

                var name = ParsePattern.GroupNameFromNumber(i);
                if (name == "ip1_1" || name == "ip1_2" || name == "ip1_3")
                    lowerIp = IPAddress.Parse(g.Value);
                else if (name == "ip2_1" || name == "ip2_2" || name == "ip2_3")
                    upperIp = IPAddress.Parse(g.Value);
                else if (name == "port_1" || name == "port_2" || name == "port_3") port = g.Value;
            }

            if (lowerIp == null) lowerIp = upperIp;

            if (port == null) return new IPPortOrRange(lowerIp, upperIp);
            return new IPPortOrRange(lowerIp, upperIp, PortOrRange.Parse(port, '-', true), true);
        }
    }
}
