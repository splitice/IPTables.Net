using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using IPTables.Net.Iptables.DataTypes;

namespace IPTables.Net.Iptables.Modules.State
{
    [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors | DynamicallyAccessedMemberTypes.PublicMethods | DynamicallyAccessedMemberTypes.PublicProperties | DynamicallyAccessedMemberTypes.NonPublicFields)]
    public class StateModule : ModuleBase, IIpTablesModule, IEquatable<StateModule>
    {
        private const string OptionState = "--state";

        public ConnectionStateSet State = null;
        public bool Negated { get; set; }

        public StateModule(int version) : base(version)
        {
        }

        public override object Clone()
        {
            var clone = (StateModule)MemberwiseClone();
            if (State != null) clone.State = new ConnectionStateSet(State.States);
            return clone;
        }

        public bool Equals(StateModule other)
        {
            if (ReferenceEquals(null, other)) return false;
            if (ReferenceEquals(this, other)) return true;
            return Negated == other.Negated && Equals(State, other.State);
        }

        public bool NeedsLoading => true;

        public int Feed(CommandParser parser, bool not)
        {
            switch (parser.GetCurrentArg())
            {
                case OptionState:
                    State = ConnectionStateSet.Parse(parser.GetNextArg());
                    Negated = not;
                    return 1;
            }

            return 0;
        }

        public string GetRuleString()
        {
            var sb = new StringBuilder();

            if (State != null)
            {
                if (Negated) sb.Append("! ");
                sb.Append(OptionState + " ");
                sb.Append(State);
            }

            return sb.ToString();
        }

        public static HashSet<string> GetOptions()
        {
            var options = new HashSet<string>
            {
                OptionState
            };
            return options;
        }

        public static ModuleEntry GetModuleEntry()
        {
            return GetModuleEntryInternal("state", typeof(StateModule), GetOptions, (version) => new StateModule(version), false);
        }

        public override bool Equals(object obj)
        {
            if (ReferenceEquals(null, obj)) return false;
            if (ReferenceEquals(this, obj)) return true;
            if (obj.GetType() != GetType()) return false;
            return Equals((StateModule) obj);
        }

        public override int GetHashCode()
        {
            return HashCode.Combine(State, Negated);
        }
    }
}
