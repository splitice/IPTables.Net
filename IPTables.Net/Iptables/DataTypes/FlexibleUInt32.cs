using System;
using System.Globalization;

namespace IPTables.Net.Iptables.DataTypes
{
    public static class FlexibleUInt32
    {
        public static uint Parse(string number)
        {
            return checked((uint)FlexibleUInt64.Parse(number));
        }
    }
}
