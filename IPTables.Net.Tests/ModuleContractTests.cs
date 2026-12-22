using System;
using System.Collections.Generic;
using IPTables.Net.Exceptions;
using IPTables.Net.Iptables;
using IPTables.Net.Iptables.Modules;
using IPTables.Net.Iptables.Modules.Polyfill;
using IPTables.Net.Iptables.Modules.U32;
using IPTables.Net.Iptables.U32;

namespace IPTables.Net.Tests;

public class ModuleContractTests
{
    public static IEnumerable<TheoryDataRow<string, bool>> BuiltIns()
    {
        foreach (var create in ModuleRegistry.IncludedModules)
        {
            var entry = create();
            yield return new(entry.Name, entry.IsTarget);
        }
    }

    [Theory]
    [MemberData(nameof(BuiltIns))]
    public void UnrecognizedOptionsAreNotConsumedOrStored(string name, bool target)
    {
        var module = ModuleRegistry.Instance.GetModule(name, 4, target).Activator(4);
        if (module is U32Module u32)
            u32.ByteCode = U32Expression.Parse("0&0xff=6");
        var before = Assert.IsAssignableFrom<IIpTablesModule>(module.Clone());
        var parser = new CommandParser(new[] { "--unknown-option", "value" },
            new IpTablesCommand(null, "filter"), new IpTablesChainSet(4), 4);

        Assert.Equal(0, module.Feed(parser, false));
        Assert.Equal(0, module.Feed(parser, true));
        Assert.Equal(before, module);
    }

    [Theory]
    [MemberData(nameof(BuiltIns))]
    [InlineData("vendor-match", false)]
    public void CloningPreservesModuleIdentityForRuleComparison(string name, bool target)
    {
        var entry = ModuleRegistry.Instance.GetModule(name, 6, target);
        var module = entry.Activator(6);
        if (module is U32Module u32)
            u32.ByteCode = U32Expression.Parse("0&0xff=6");

        var clone = Assert.IsAssignableFrom<IIpTablesModule>(module.Clone());
        Assert.NotSame(module, clone);
        Assert.True(module.Equals(module));
        Assert.False(module.Equals(null));
        Assert.False(module.Equals(name));
        Assert.True(module.Equals(clone));
        Assert.True(clone.Equals(module));
        Assert.Equal(module.GetHashCode(), clone.GetHashCode());

        // Dispatch to the module's concrete IEquatable<T>, as a typed collection would.
        AssertTypedEquality((dynamic)module, clone);
    }

    private static void AssertTypedEquality<T>(T module, IIpTablesModule clone) where T : class, IIpTablesModule
    {
        if (module is IEquatable<T> typed)
        {
            Assert.False(typed.Equals(null));
            Assert.True(typed.Equals(module));
            Assert.True(typed.Equals(Assert.IsType<T>(clone)));
        }
    }

    [Theory]
    [InlineData("tcp", true)]
    [InlineData("MARK", false)]
    public void WrongModuleKindCannotFallBackToPolyfill(string name, bool target)
    {
        var registry = new ModuleRegistry();
        Assert.Null(registry.GetModuleOrDefault(name, target));
        var error = Assert.Throws<IpTablesNetException>(() => registry.GetModule(name, 4, target));
        Assert.Contains(name, error.Message);
        Assert.Equal(name, registry.GetModule(name, 4, !target).Name);
    }

    [Fact]
    public void RegistrationHonorsReplacementAndKeepsFallbackOutOfTheRegistry()
    {
        var registry = new ModuleRegistry();
        const string name = "local-match";
        Assert.Throws<IpTablesNetException>(() => registry.GetModule(name, 4, polyfill: false));
        Assert.IsType<PolyfillModule>(registry.GetModule(name, 4).Activator(4));
        Assert.Null(registry.GetModuleOrDefault(name));

        var first = registry.GetModule("tcp", 4);
        first.Name = name;
        registry.RegisterModule(first, replace: false);
        var replacement = registry.GetModule("udp", 4);
        replacement.Name = name;
        Assert.Throws<ArgumentException>(() => registry.RegisterModule(replacement, replace: false));
        Assert.Same(first.Activator, registry.GetModule(name, 4).Activator);
        registry.RegisterModule(replacement);
        Assert.Same(replacement.Activator, registry.GetModule(name, 4).Activator);
        Assert.Null(ModuleRegistry.Instance.GetModuleOrDefault(name));
    }

    [Fact]
    public void CommandOnlyParsingKeepsPositionAndTableWithoutLoadingExtensions()
    {
        string[] args = { "-I", "web", "2", "-m", "vendor-match", "--extension-option", "-t", "mangle" };
        var command = new IpTablesCommand(null, "filter");
        var parser = new CommandParser(args, command, new IpTablesChainSet(6), 6, onlyCommand: true);
        for (var i = 0; i < args.Length; i++)
            i += parser.FeedToSkip(i, false);

        Assert.Equal("mangle", command.Table);
        Assert.Equal("web", command.ChainName);
        Assert.Equal(IpTablesCommandType.Insert, command.Type);
        Assert.Equal(1, command.Offset);
        Assert.Null(command.Rule);
    }
}
