using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using SystemInteract;
using IPTables.Net.Exceptions;
using IPTables.Net.IpSet;
using IPTables.Net.TestFramework;

namespace IPTables.Net.Tests;

public class IpSetReplacementTests
{
    [Theory]
    [InlineData(IpSetSyncMode.SetOnly, false)]
    [InlineData(IpSetSyncMode.SetOnly, true)]
    [InlineData(IpSetSyncMode.SetAndEntries, false)]
    [InlineData(IpSetSyncMode.SetAndEntries, true)]
    [InlineData(IpSetSyncMode.SetAndEntriesOnCreate, false)]
    [InlineData(IpSetSyncMode.SetAndEntriesOnCreate, true)]
    public void ReplacementIsFullyPopulatedBeforeBecomingVisible(IpSetSyncMode mode, bool transactional)
    {
        var os = new ReplacementSystem();
        var desired = Desired(os, mode);

        desired.Sync(transactional: transactional);

        Assert.Equal(mode == IpSetSyncMode.SetOnly ? new[] { "192.0.2.1" } : new[] { "192.0.2.2", "192.0.2.3" }, os.Live.Order());
        Assert.False(os.StageExists);
        Assert.Equal(1, os.Swaps);
        Assert.InRange(os.StageName.Length, 1, 31);
        var swap = os.Commands.IndexOf($"swap {os.StageName} demo");
        var additions = os.Commands.FindAll(c => c.StartsWith("add ", StringComparison.Ordinal));
        Assert.NotEmpty(additions);
        Assert.All(additions, c =>
        {
            Assert.StartsWith($"add {os.StageName} ", c);
            Assert.True(os.Commands.IndexOf(c) < swap);
        });
        Assert.All(Assert.Single(desired.Sets).Entries, entry => Assert.Equal("demo", entry.Set.Name));
        os.Commands.Clear();
        desired.Sync(transactional: transactional);
        Assert.Empty(os.Commands);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void FailedPopulationLeavesTheLiveSetUntouchedAndRetrySucceeds(bool transactional)
    {
        var os = new ReplacementSystem { FailPopulation = true };
        var desired = Desired(os, IpSetSyncMode.SetAndEntries);

        var error = Assert.Throws<IpTablesNetException>(() => desired.Sync(transactional: transactional));

        Assert.Contains("population failed", error.ToString());
        Assert.Equal(new[] { "192.0.2.1" }, os.Live);
        Assert.False(os.StageExists);
        Assert.Equal(0, os.Swaps);
        Assert.Equal(2, os.Commands.Count(command => command.StartsWith($"add {os.StageName} ", StringComparison.Ordinal)));
        Assert.Contains($"destroy {os.StageName}", os.Commands);
        Assert.DoesNotContain("destroy demo", os.Commands);
        Assert.False(desired.System.SetAdapter.InTransaction);

        os.FailPopulation = false;
        desired.Sync(transactional: transactional);
        Assert.Equal(new[] { "192.0.2.2", "192.0.2.3" }, os.Live.Order());
        Assert.Equal(1, os.Swaps);
        Assert.False(os.StageExists);
    }

    [Fact]
    public void FailedStageCreationDoesNotDestroyAnExistingSet()
    {
        var os = new ScriptedSystem
        {
            Respond = (_, args) => args == "save" ? new("create demo hash:ip") : new(Error: "already exists", Exit: 1)
        };
        var system = new IpTablesSystem(os, null);
        var desired = new IpSetSets(new[] { "create demo hash:ip hashsize 2048" }, system);

        Assert.Throws<IpTablesNetException>(() => desired.Sync(transactional: false));

        Assert.DoesNotContain(os.Calls, call => call.Arguments.StartsWith("destroy", StringComparison.Ordinal));
    }

    [Fact]
    public void ReplacingAMaximumLengthNameUsesAValidIndependentStagingName()
    {
        var name = new string('a', 31);
        var os = new ScriptedSystem { Respond = (_, args) => new(args == "save" ? $"create {name} hash:ip" : "") };
        var desired = new IpSetSets(new[] { $"create {name} hash:ip hashsize 2048" }, new IpTablesSystem(os, null));

        desired.Sync();

        var restore = Assert.Single(os.Calls, call => call.Arguments == "restore").Text;
        var stagingName = restore.Split(' ')[1];
        Assert.InRange(stagingName.Length, 1, 31);
        Assert.NotEqual(name, stagingName);
        Assert.Contains($"swap {stagingName} {name}", restore);
    }

    private static IpSetSets Desired(ReplacementSystem os, IpSetSyncMode mode)
    {
        var desired = new IpSetSets(new[]
        {
            "create demo hash:ip hashsize 2048",
            "add demo 192.0.2.2",
            "add demo 192.0.2.3"
        }, new IpTablesSystem(os, null));
        Assert.Single(desired.Sets).SyncMode = mode;
        return desired;
    }

    // Model ipset's immediate command semantics, including restore stopping at
    // the first failed line. Every swap observes the membership visible to rules.
    private sealed class ReplacementSystem : ISystemFactory
    {
        public HashSet<string> Live = new() { "192.0.2.1" };
        private HashSet<string> _stage = new();
        private bool _resized;
        public bool StageExists;
        public string StageName;
        public bool FailPopulation;
        public int Swaps;
        public readonly List<string> Commands = new();

        public ISystemProcess StartProcess(string command, string arguments)
        {
            Assert.Equal("ipset", command);
            if (arguments == "save")
            {
                var saved = $"create demo hash:ip hashsize {(_resized ? 2048 : 1024)}\n" +
                    string.Join("\n", Live.Select(member => "add demo " + member));
                if (StageExists) saved += $"\ncreate {StageName} hash:ip hashsize 2048";
                return Reply(saved);
            }
            if (arguments == "restore")
            {
                var input = new RestoreWriter(lines =>
                {
                    foreach (var line in lines)
                        if (!Apply(line)) break;
                });
                return Reply(error: FailPopulation ? "population failed" : "", exit: FailPopulation ? 1 : 0, input: input);
            }
            var success = Apply(arguments);
            return Reply(error: success ? "" : "population failed", exit: success ? 0 : 1);
        }

        private bool Apply(string command)
        {
            Commands.Add(command);
            var arguments = command.Split(' ');
            if (arguments[0] == "create" && arguments[1] != "demo")
            {
                Assert.False(StageExists);
                StageName = arguments[1];
                StageExists = true;
                _stage = new();
            }
            else if (arguments[0] == "add" && arguments[1] == StageName)
            {
                Assert.True(StageExists);
                if (FailPopulation && _stage.Count != 0) return false;
                _stage.Add(command.Split(' ')[2]);
            }
            else if (command == $"swap {StageName} demo")
            {
                Assert.True(StageExists);
                Assert.NotEmpty(_stage);
                (Live, _stage) = (_stage, Live);
                _resized = true;
                Swaps++;
            }
            else if (command == $"destroy {StageName}") StageExists = false;
            else throw new InvalidOperationException("Unexpected command: " + command);
            return true;
        }

        private static ISystemProcess Reply(string output = "", string error = "", int exit = 0, StreamWriter input = null) =>
            new MockIptablesSystemProcess(new StreamReader(new MemoryStream(Encoding.UTF8.GetBytes(output))),
                new StreamReader(new MemoryStream(Encoding.UTF8.GetBytes(error))), exit, input);
        public Stream Open(string path, FileMode mode, FileAccess access) => throw new NotSupportedException();
    }

    private sealed class RestoreWriter(Action<string[]> apply) : StreamWriter(new MemoryStream(), new UTF8Encoding(false))
    {
        public override void Close()
        {
            Flush();
            apply(Encoding.UTF8.GetString(((MemoryStream)BaseStream).ToArray()).Split('\n', StringSplitOptions.RemoveEmptyEntries));
            base.Close();
        }
    }
}
