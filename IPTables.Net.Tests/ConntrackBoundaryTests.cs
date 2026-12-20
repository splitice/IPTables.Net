using System;
using System.Collections.Generic;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using IPTables.Net.Conntrack;
using IPTables.Net.Exceptions;

namespace IPTables.Net.Tests;

public class ConntrackBoundaryTests
{
    private sealed class Native : ConntrackApi
    {
        public readonly List<string> Calls = new();
        public IntPtr Node;

        internal override void Mark(uint mark, uint mask) => Calls.Add($"mark {mark}/{mask}");
        internal override void ClearMark() => Calls.Add("clear mark");
        internal override int Restore(bool expectations, byte[] data)
        {
            Calls.Add("restore");
            return 0;
        }

        internal override void Filter(int family, ConntrackQueryFilter[] filters) => Calls.Add("filter");
        internal override void ClearFilter() => Calls.Add("clear filter");
        internal override int Dump(bool expectations, ref ConntrackHelper.CrImg image)
        {
            Calls.Add("dump");
            image.CrNode = Node;
            return 0;
        }
        internal override int Length(IntPtr node) => IntPtr.Size + 19;
        internal override void Free(ref ConntrackHelper.CrImg image)
        {
            Assert.Equal(Node, image.CrNode);
            Calls.Add("free");
            image.CrNode = IntPtr.Zero;
        }
    }

    [Theory]
    [InlineData(0u, 0u, "restore")]
    [InlineData(0u, 255u, "mark 0/255,restore,clear mark")]
    [InlineData(7u, 0u, "mark 7/0,restore,clear mark")]
    public void RestoreDistinguishesNoOverrideFromClearingSelectedBits(uint mark, uint mask, string expected)
    {
        var native = new Native();
        var system = new ConntrackSystem(native);

        Assert.Equal(0, system.Restore(false, Array.Empty<byte>(), mark, mask));

        Assert.Equal(expected, string.Join(",", native.Calls));
    }

    [Fact]
    public void UnsupportedFamilyIsRejectedBeforeInstallingAnyFilter()
    {
        var native = new Native();
        var system = new ConntrackSystem(native);

        Assert.Throws<ArgumentOutOfRangeException>("addressFamily", () =>
            system.Dump(false, _ => Assert.Fail("Unexpected callback"), addressFamily: AddressFamily.Unix));

        Assert.Empty(native.Calls);
    }

    [Fact]
    public void TruncatedDumpIsFreedWithoutExposingItToTheCallback()
    {
        var native = new Native { Node = Marshal.AllocHGlobal(IntPtr.Size + 19) };
        try
        {
            Marshal.WriteIntPtr(native.Node, IntPtr.Zero);
            var system = new ConntrackSystem(native);
            Assert.Throws<IpTablesNetException>(() => system.Dump(false, _ => Assert.Fail("Unexpected callback")));
            Assert.Equal(new[] { "filter", "dump", "free", "clear filter" }, native.Calls);
        }
        finally
        {
            Marshal.FreeHGlobal(native.Node);
        }
    }
}
