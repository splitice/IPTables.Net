using System;
using System.Globalization;
using System.Numerics;
using System.Text.RegularExpressions;

namespace IPTables.Net.Iptables.DataTypes
{
    // Native floating-point options also accept C hexadecimal significands and binary exponents.
    internal static class FlexibleDouble
    {
        private static readonly Regex HexPattern = new Regex(
            @"^(?<sign>[+-]?)0[xX](?<whole>[0-9a-fA-F]*)(?:\.(?<fraction>[0-9a-fA-F]*))?(?:[pP](?<exponent>[+-]?[0-9]+))?$");

        public static double Parse(string text)
        {
            ArgumentNullException.ThrowIfNull(text);
            var match = HexPattern.Match(text.Trim());
            if (!match.Success) return double.Parse(text, NumberStyles.Float, CultureInfo.InvariantCulture);
            var digits = match.Groups["whole"].Value + match.Groups["fraction"].Value;
            if (digits.Length == 0) throw new FormatException("A hexadecimal significand requires digits");
            var significand = BigInteger.Parse("0" + digits, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
            var negative = match.Groups["sign"].Value == "-";
            if (significand.IsZero) return negative ? -0.0 : 0.0;
            var exponentText = match.Groups["exponent"].Value;
            var exponent = exponentText.Length == 0 ? BigInteger.Zero :
                BigInteger.Parse(exponentText, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);
            exponent -= 4L * match.Groups["fraction"].Length;
            var bits = significand.GetBitLength();
            var highestBit = exponent + bits - 1;
            if (highestBit > 1023) return negative ? double.NegativeInfinity : double.PositiveInfinity;
            if (highestBit < -1075) return negative ? -0.0 : 0.0;

            // Round once to binary64, including subnormals, before applying the scale.
            // Scaling a long significand after a double cast would overflow prematurely.
            var power = (long)exponent;
            var discard = checked((int)Math.Max(bits - 53, -1074 - power));
            if (discard > 0)
            {
                var rounded = significand >> discard;
                var remainder = significand - (rounded << discard);
                var halfway = BigInteger.One << (discard - 1);
                if (remainder > halfway || (remainder == halfway && !rounded.IsEven)) rounded++;
                significand = rounded;
                power += discard;
            }
            var value = Math.ScaleB((double)significand, checked((int)power));
            return negative ? -value : value;
        }
    }
}
