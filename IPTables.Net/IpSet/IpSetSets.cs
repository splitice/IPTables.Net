using System;
using System.Collections.Generic;
using IPTables.Net.Exceptions;
using IPTables.Net.Supporting;

namespace IPTables.Net.IpSet
{
    public class IpSetSets
    {
        private Dictionary<string, IpSetSet> _sets = new Dictionary<string, IpSetSet>();
        private IpTablesSystem _system;

        public IpSetSets(IEnumerable<string> commands, IpTablesSystem system)
        {
            _system = system;
            foreach (var command in commands) Accept(command, system);
        }

        public IpSetSets(IpTablesSystem system)
        {
            _system = system;
        }

        public IEnumerable<IpSetSet> Sets => _sets.Values;

        public IpTablesSystem System => _system;

        /// <summary>
        /// Sync with an IPTables system
        /// </summary>
        /// <param name="canDeleteSet"></param>
        /// <param name="transactional"></param>
        public void Sync(
            Func<IpSetSet, bool> canDeleteSet = null, bool transactional = true)
        {
            if (transactional) System.SetAdapter.StartTransaction();
            var temporarySets = new HashSet<string>();
            var commitAttempted = false;

            try
            {
                var systemSets = System.SetAdapter.SaveSets(System);
                foreach (var set in _sets.Values)
                {
                    var created = false;
                    var systemSet = systemSets.GetSetByName(set.Name);
                    if (systemSet == null)
                    {
                        System.SetAdapter.CreateSet(set);
                        systemSet = new IpSetSet(set.Type, set.Name, set.Timeout, set.Family, System, set.SyncMode,
                            set.BitmapRange, set.CreateOptions)
                        {
                            HashSize = set.HashSize, MaxElem = set.MaxElem,
                            BucketSize = set.BucketSize, InitVal = set.InitVal
                        };
                        created = true;
                    }
                    else if (!systemSet.SetEquals(set))
                    {
                        if (systemSet.Type != set.Type || systemSet.Family != set.Family)
                            throw new IpTablesNetException("Cannot swap sets with different types or address families: " + set.Name);
                        // Keep within ipset's 31-character name limit and avoid
                        // sharing staging names between concurrent sync attempts.
                        string temporaryName;
                        do { temporaryName = "ipt_" + Guid.NewGuid().ToString("N").Substring(0, 27); }
                        while (systemSets.HasSet(temporaryName) || _sets.ContainsKey(temporaryName));
                        var entries = set.SyncMode == IpSetSyncMode.SetOnly ? systemSet.Entries : set.Entries;
                        var replacement = new IpSetSet(set.Type, temporaryName, set.Timeout, set.Family, System,
                            set.SyncMode, set.BitmapRange, set.CreateOptions)
                        {
                            HashSize = set.HashSize, MaxElem = set.MaxElem,
                            BucketSize = set.BucketSize, InitVal = set.InitVal
                        };
                        System.SetAdapter.CreateSet(replacement);
                        temporarySets.Add(temporaryName);

                        // Restore is a sequence of immediate operations. Fully populate the
                        // staging name before the atomic swap makes it visible to rules.
                        foreach (var entry in entries)
                        {
                            var copy = IpSetEntry.ParseFromParts(replacement, entry.GetKeyCommand());
                            copy.Timeout = entry.Timeout;
                            System.SetAdapter.AddEntry(copy);
                        }
                        System.SetAdapter.SwapSet(temporaryName, set.Name);
                        System.SetAdapter.DestroySet(temporaryName);
                        if (!transactional) temporarySets.Remove(temporaryName);
                        continue;
                    }

                    if (set.SyncMode == IpSetSyncMode.SetAndEntries ||
                        set.SyncMode == IpSetSyncMode.SetAndEntriesOnCreate && created)
                        systemSet.SyncEntries(set);
                }

                if (canDeleteSet != null)
                    foreach (var set in systemSets.Sets)
                        if (!_sets.ContainsKey(set.Name) && canDeleteSet(set))
                            System.SetAdapter.DestroySet(set.Name);

                if (transactional)
                {
                    commitAttempted = true;
                    if (!System.SetAdapter.EndTransactionCommit())
                        throw new IpTablesNetException("Failed to commit IPSets");
                }
            }
            catch
            {
                if (transactional) System.SetAdapter.EndTransactionRollback();
                // A failed restore may already have created a staging set. Clear only
                // our staging names, preserving the original failure and live membership.
                if (!transactional || commitAttempted)
                    foreach (var name in temporarySets)
                        try { System.SetAdapter.DestroySet(name); } catch { }
                throw;
            }
        }


        public IpSetSet GetSetByName(string name, bool fromSystem = false)
        {
            if (fromSystem) LoadFromSystem(name);

            IpSetSet ret = null;
            _sets.TryGetValue(name, out ret);
            return ret;
        }

        private void LoadFromSystem(string name = null)
        {
            System.SetAdapter.SaveSets(this, name);
        }

        public bool HasSet(string name)
        {
            return _sets.ContainsKey(name);
        }

        public void AddSet(IpSetSet set, bool force = false)
        {
            if (force)
                _sets[set.Name] = set;
            else
                _sets.Add(set.Name, set);
        }

        public void Accept(string line, IpTablesSystem iptables)
        {
            var split = ArgumentHelper.SplitArguments(line);

            if (split.Length == 0) return;

            var command = split[0];
            switch (command)
            {
                case "create":
                    var set = IpSetSet.Parse(split, iptables, 1);
                    AddSet(set, true);
                    break;
                case "add":
                    IpSetEntry.Parse(split, this, 1);
                    break;
            }
        }
    }
}
