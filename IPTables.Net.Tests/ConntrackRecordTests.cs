using System;
using System.Runtime.InteropServices;
using IPTables.Net.Conntrack;

namespace IPTables.Net.Tests;

[Collection(SystemIptablesCollectionDefinition.Name)]
public class ConntrackRecordTests
{
    // Exercise the native predicate against a local message without dumping the kernel table.
    [DllImport(ConntrackHelper.Helper, EntryPoint = "conditional_filter")]
    [return: MarshalAs(UnmanagedType.I1)]
    private static extern bool Matches(byte[] record);

    private static byte[] MarkRecord(ushort key)
    {
        // nlmsghdr (16), nfgenmsg (4), nlattr (4), and a four-byte mark in network order.
        var record = new byte[28];
        BitConverter.TryWriteBytes(record.AsSpan(), record.Length);
        record[16] = 2; // AF_INET
        BitConverter.TryWriteBytes(record.AsSpan(20), (ushort)8);
        BitConverter.TryWriteBytes(record.AsSpan(22), key);
        new byte[] { 0x80, 0x12, 0x34, 0x56 }.CopyTo(record, 24);
        return record;
    }

    [Fact]
    public void NativeExtractionRespectsAttributeIdentityAndPayloadSize()
    {
        TestEnvironment.RequireLinuxSystemTests();
        var system = new ConntrackSystem();
        var mark = system.GetConstant("CTA_MARK");
        var record = MarkRecord(mark);
        var filters = new[] { new ConntrackQueryFilter { Key = mark } };

        Assert.True(system.ExtractField<uint>(filters, record, out var value));
        Assert.Equal(new byte[] { 0x80, 0x12, 0x34, 0x56 }, BitConverter.GetBytes(value));
        Assert.False(system.ExtractField<ulong>(filters, record, out var tooWide));
        Assert.Equal(0ul, tooWide);
        filters[0].Key = system.GetConstant("CTA_TIMEOUT");
        Assert.False(system.ExtractField<uint>(filters, record, out var missing));
        Assert.Equal(0u, missing);
    }

    [Fact]
    public void NativeFilterMatchesFamilyAndBytesAndClearsBothConstraints()
    {
        TestEnvironment.RequireLinuxSystemTests();
        var native = new ConntrackApi();
        var key = new ConntrackSystem().GetConstant("CTA_MARK");
        var record = MarkRecord(key);
        var expected = GCHandle.Alloc(record[24..], GCHandleType.Pinned);
        try
        {
            var filter = new ConntrackQueryFilter
            {
                Key = key, CompareLength = 4, Compare = expected.AddrOfPinnedObject()
            };
            native.Filter(2, new[] { filter });
            Assert.True(Matches(record), filter.ToString());
            record[27] ^= 1;
            Assert.False(Matches(record));
            record[27] ^= 1;
            record[16] = 10; // AF_INET6
            Assert.False(Matches(record));
        }
        finally
        {
            native.ClearFilter();
            expected.Free();
        }
        record[27] ^= 1;
        Assert.True(Matches(record));
    }
}
