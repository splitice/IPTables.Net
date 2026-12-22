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

    [Fact]
    public void NativePredicateRejectsAbsentShortAndOutOfBoundsAttributes()
    {
        TestEnvironment.RequireLinuxSystemTests();
        var api = new ConntrackApi();
        var system = new ConntrackSystem();
        var mark = system.GetConstant("CTA_MARK");
        var record = MarkRecord(mark);
        var missing = new byte[20];
        BitConverter.TryWriteBytes(missing.AsSpan(), missing.Length);
        missing[16] = 2;
        var expected = GCHandle.Alloc(record[24..], GCHandleType.Pinned);
        try
        {
            var filter = new ConntrackQueryFilter { Key = mark, CompareLength = 4, Compare = expected.AddrOfPinnedObject() };
            api.Filter(2, new[] { filter });
            Assert.False(Matches(missing));
            var shortRecord = (byte[])record.Clone();
            BitConverter.TryWriteBytes(shortRecord.AsSpan(20), (ushort)5);
            Assert.False(Matches(shortRecord));
            Assert.True(Matches(record));
            foreach (var key in new[] { -1, system.GetConstant("CTA_MAX") + 1 })
            {
                filter.Key = key;
                api.Filter(2, new[] { filter });
                Assert.False(Matches(record));
                Assert.False(system.ExtractField<uint>(new[] { filter }, record, out _));
            }
        }
        finally { api.ClearFilter(); expected.Free(); }
    }

    [Fact]
    public void NativeNestedPathsAcceptInclusiveMaximumKeysAndRejectMissingParents()
    {
        TestEnvironment.RequireLinuxSystemTests();
        var system = new ConntrackSystem();
        var api = new ConntrackApi();
        var record = new byte[32];
        BitConverter.TryWriteBytes(record.AsSpan(), record.Length);
        record[16] = 2;
        BitConverter.TryWriteBytes(record.AsSpan(20), (ushort)12);
        BitConverter.TryWriteBytes(record.AsSpan(22), (ushort)(system.GetConstant("CTA_HELP") | 0x8000));
        BitConverter.TryWriteBytes(record.AsSpan(24), (ushort)8);
        BitConverter.TryWriteBytes(record.AsSpan(26), (ushort)2);
        new byte[] { 0x80, 0x12, 0x34, 0x56 }.CopyTo(record, 28);
        var expected = GCHandle.Alloc(record[28..], GCHandleType.Pinned);
        try
        {
            var path = new[]
            {
                new ConntrackQueryFilter { Key = system.GetConstant("CTA_HELP"), Max = 2 },
                new ConntrackQueryFilter { Key = 2, CompareLength = 4, Compare = expected.AddrOfPinnedObject() }
            };
            api.Filter(2, path);
            Assert.True(Matches(record));
            Assert.False(Matches(MarkRecord(system.GetConstant("CTA_MARK"))));
            Assert.True(Matches(record));
            Assert.True(system.ExtractField<uint>(path, record, out var value));
            Assert.Equal(record[28..], BitConverter.GetBytes(value));
            path[1].Key = 3;
            Assert.False(system.ExtractField<uint>(path, record, out _));
        }
        finally { api.ClearFilter(); expected.Free(); }
    }
}
