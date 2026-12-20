using System.Linq;
using IPTables.Net.Supporting;

namespace IPTables.Net.Tests
{
    public class LevensheteinSolutionTest
    {
        [Theory]
        [InlineData("", "", 0)]
        [InlineData("", "abc", 3)]
        [InlineData("abc", "", 3)]
        [InlineData("same", "same", 0)]
        [InlineData("kitten", "sitting", 3)]
        [InlineData("democrat", "republican", 8)]
        public void DistanceIsSymmetric(string source, string target, int expected)
        {
            var solution = new LevenshteinSolution<char>();
            var from = source.ToCharArray();
            var to = target.ToCharArray();

            Assert.Equal(expected, solution.GetDistance(from, to));
            Assert.Equal(expected, solution.GetDistance(to, from));
        }

        [Theory]
        [InlineData("", "")]
        [InlineData("", "xyz")]
        [InlineData("xyz", "")]
        [InlineData("bc", "abcd")]
        [InlineData("abcd", "bc")]
        [InlineData("abcd", "abxycd")]
        [InlineData("abxycd", "abcd")]
        [InlineData("abcdef", "xabydf")]
        [InlineData("democrat", "republican")]
        public void InstructionsProduceTargetWithoutChangingSource(string source, string target)
        {
            var solution = new LevenshteinSolution<char>();
            var from = source.ToCharArray();
            var instructions = solution.GetInstructions(from, target.ToCharArray());

            Assert.Equal(target, new string(solution.ApplyInstructions(from, instructions)));
            Assert.Equal(source, new string(from));
        }

        [Fact]
        public void AllShortBinaryStringsReplayWithMinimumEditCount()
        {
            string[] words = { "", "a", "b", "aa", "ab", "ba", "bb",
                "aaa", "aab", "aba", "abb", "baa", "bab", "bba", "bbb" };
            var solution = new LevenshteinSolution<char>();
            foreach (var source in words)
            foreach (var target in words)
            {
                var from = source.ToCharArray();
                var to = target.ToCharArray();
                var instructions = solution.GetInstructions(from, to);
                int edits = instructions.Count(i => i.Op != LevenshteinSolution<char>.OperationType.Noop);

                Assert.Equal(solution.GetDistance(from, to), edits);
                Assert.Equal(target, new string(solution.ApplyInstructions(from, instructions)));
            }
        }
    }
}
