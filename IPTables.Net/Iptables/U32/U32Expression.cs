using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace IPTables.Net.Iptables.U32
{
    public class U32Expression : IEquatable<U32Expression>
    {
        private List<IU32Statement> _statements = new List<IU32Statement>();

        public U32Expression(List<IU32Statement> statements)
        {
            ArgumentNullException.ThrowIfNull(statements);
            if (statements.Count == 0 || statements.Any(statement => statement == null))
                throw new ArgumentException("A U32 expression must contain complete tests", nameof(statements));
            _statements = new List<IU32Statement>(statements);
        }

        public override string ToString()
        {
            return string.Join(" ", _statements.Select((a) => a.ToString()).ToArray());
        }

        public static U32Expression Parse(string strExpr)
        {
            ArgumentNullException.ThrowIfNull(strExpr);
            strExpr = new string(strExpr.Where(c => !char.IsWhiteSpace(c)).ToArray());
            if (strExpr.Length == 0) throw new FormatException("Missing U32 expression");
            var statements = new List<IU32Statement>();
            statements.Add(U32TestStatement.Parse(ref strExpr));
            while (strExpr.Length != 0)
            {
                if (!strExpr.StartsWith("&&", StringComparison.Ordinal))
                    throw new FormatException("Expected && between U32 tests");
                var previousLength = strExpr.Length;
                var statement = U32AndTestStatement.Parse(ref strExpr);
                if (statement == null || strExpr.Length >= previousLength)
                    throw new FormatException("Incomplete U32 test");
                statements.Add(statement);
            }
            return new U32Expression(statements);
        }

        public bool Equals(U32Expression other)
        {
            return other != null && _statements.SequenceEqual(other._statements);
        }

        public override bool Equals(object obj)
        {
            if (ReferenceEquals(null, obj)) return false;
            if (ReferenceEquals(this, obj)) return true;
            if (obj.GetType() != GetType()) return false;
            return Equals((U32Expression) obj);
        }

        public override int GetHashCode()
        {
            var hash = new HashCode();
            foreach (var statement in _statements) hash.Add(statement);
            return hash.ToHashCode();
        }
    }
}
