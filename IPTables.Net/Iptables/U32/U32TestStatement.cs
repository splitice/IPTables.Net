using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace IPTables.Net.Iptables.U32
{
    internal class U32TestStatement : IU32Statement, IEquatable<U32TestStatement>
    {
        public U32Location Left;
        public List<U32Range> Right;

        public U32TestStatement(U32Location left, List<U32Range> right)
        {
            Left = left;
            Right = right;
        }

        public override string ToString()
        {
            return Left + "=" + string.Join(",", Right.Select((a) => a.ToString()).ToArray());
        }

        public static U32TestStatement Parse(ref string strExpr)
        {
            var right = new List<U32Range>();
            var left = U32Location.Parse(ref strExpr);
            if (strExpr.Length == 0 || strExpr[0] != '=') throw new FormatException("Missing U32 comparison");
            strExpr = strExpr.Substring(1);
            while (true)
            {
                if (strExpr.Length == 0) throw new FormatException("Missing U32 comparison value");
                right.Add(U32Range.Parse(ref strExpr));
                if (strExpr.Length == 0 || strExpr[0] != ',') break;
                strExpr = strExpr.Substring(1);
            }

            return new U32TestStatement(left, right);
        }

        public bool Equals(U32TestStatement other)
        {
            if (ReferenceEquals(null, other)) return false;
            if (ReferenceEquals(this, other)) return true;
            return Equals(Left, other.Left) && Right.SequenceEqual(other.Right);
        }

        public override bool Equals(object obj)
        {
            if (ReferenceEquals(null, obj)) return false;
            if (ReferenceEquals(this, obj)) return true;
            if (obj.GetType() != GetType()) return false;
            return Equals((U32TestStatement) obj);
        }

        public override int GetHashCode()
        {
            var hash = new HashCode();
            hash.Add(Left);
            foreach (var range in Right) hash.Add(range);
            return hash.ToHashCode();
        }
    }
}
