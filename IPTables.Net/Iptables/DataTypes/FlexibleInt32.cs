using System;
using System.Globalization;

namespace IPTables.Net.Iptables.DataTypes
{
    public class FlexibleInt32
    {
        public static int Parse(string number)
        {
            ArgumentNullException.ThrowIfNull(number);
            // Signed callers store native unsigned mark/mask bits in an int.
            // Retain support for existing programmatic signed decimal values.
            if (number.TrimStart().StartsWith("-", StringComparison.Ordinal))
                return int.Parse(number, NumberStyles.Integer, CultureInfo.InvariantCulture);
            return unchecked((int)FlexibleUInt32.Parse(number));
        }
    }
}
