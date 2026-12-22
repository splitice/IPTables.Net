namespace IPTables.Net.Iptables.DataTypes
{
    public struct CounterPacketsAndBytes
    {
        public ulong Bytes;
        public ulong Packets;

        public CounterPacketsAndBytes(uint packets, uint bytes) : this((ulong)packets, bytes) { }

        public CounterPacketsAndBytes(ulong packets, ulong bytes)
        {
            Packets = packets;
            Bytes = bytes;
        }
    }
}
