namespace IPTables.Net.Tests;

public class SingleLengthRuleParseTests
{
    [Theory]
    [InlineData("10")]
    [InlineData("10:100")]
    [InlineData("0")]
    [InlineData("0:65535")]
    public void LengthsRoundTripWithAndWithoutInversion(string length)
    {
        foreach (var invert in new[] { "", "! " })
            RuleParseAssert.RoundTrips($"-A INPUT -m length {invert}--length {length} -j ACCEPT");
    }
}
