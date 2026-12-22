using System;
using System.Globalization;

namespace IPTables.Net.Iptables.DataTypes
{
    // xtables integer options use strtoull(..., 0): decimal, octal, or hexadecimal.
    internal static class FlexibleUInt64
    {
        public static ulong Parse(string number)
        {
            ArgumentNullException.ThrowIfNull(number);
            number = number.TrimStart();
            if (number.StartsWith("+", StringComparison.Ordinal)) number = number.Substring(1);
            if (number.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                if (number.Length == 2) throw new FormatException("A hexadecimal integer requires digits");
                return ulong.Parse(number.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
            }
            if (number.Length > 1 && number[0] == '0') return Convert.ToUInt64(number, 8);
            return ulong.Parse(number, NumberStyles.None, CultureInfo.InvariantCulture);
        }
    }
}
