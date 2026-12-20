using System;
using System.Collections.Generic;
using System.Diagnostics;

namespace IPTables.Net.Supporting
{
    internal class LevenshteinSolution<T>
    {
        private int[,] Matrix(T[] s, T[] t)
        {
            var d = new int[s.Length + 1, t.Length + 1];

            for (var i = 0; i <= d.GetUpperBound(0); i += 1) d[i, 0] = i;

            for (var i = 0; i <= d.GetUpperBound(1); i += 1) d[0, i] = i;

            for (var i = 1; i <= d.GetUpperBound(0); i += 1)
            for (var j = 1; j <= d.GetUpperBound(1); j += 1)
                if (EqualityComparer<T>.Default.Equals(s[i - 1], t[j - 1]))
                    d[i, j] = d[i - 1, j - 1];
                else
                    d[i, j] = Math.Min(Math.Min(d[i - 1, j] + 1, d[i, j - 1] + 1), d[i - 1, j - 1] + 1);

            return d;
        }

        public int GetDistance(T[] s, T[] t)
        {
            var d = Matrix(s, t);
            return d[d.GetUpperBound(0), d.GetUpperBound(1)];
        }

        public enum OperationType
        {
            Insertion,
            Deletion,
            Update,
            Noop
        }

        public List<OperationType> GetOperations(T[] s, T[] t)
        {
            var ops = new List<OperationType>();
            var d = Matrix(s, t);
            var currentY = d.GetUpperBound(0);
            var currentX = d.GetUpperBound(1);
            var currentValue = d[currentY, currentX];

            while (currentX != 0 || currentY != 0)
            {
                int up = int.MaxValue, left = int.MaxValue, diagonal = int.MaxValue;
                var minus1 = currentValue - 1;

                if (currentY != 0) up = d[currentY - 1, currentX];

                if (currentX != 0) left = d[currentY, currentX - 1];

                if (currentY != 0 && currentX != 0) diagonal = d[currentY - 1, currentX - 1];

                if (diagonal <= up && diagonal <= left && (diagonal == currentValue || diagonal == minus1))
                {
                    if (diagonal == minus1)
                        ops.Add(OperationType.Update);
                    else
                        ops.Add(OperationType.Noop);


                    currentY--;
                    currentX--;
                }
                else if (left <= up && (left == currentValue || left == minus1))
                {
                    ops.Add(OperationType.Insertion);
                    currentX--;
                }
                else
                {
                    ops.Add(OperationType.Deletion);
                    currentY--;
                }

                currentValue = d[currentY, currentX];
            }

            return ops;
        }

        public struct Instruction
        {
            public OperationType Op;
            public T Value;

            public Instruction(OperationType op, T val)
            {
                Op = op;
                Value = val;
            }
        }

        public List<Instruction> GetInstructions(T[] s, T[] t)
        {
            var instructions = new List<Instruction>();

            var ops = GetOperations(s, t);
            var iT = t.Length - 1;

            foreach (var o in ops)
            {
                // Backtracking consumes a target element for every operation except deletion.
                var value = o == OperationType.Insertion || o == OperationType.Update ? t[iT] : default;
                instructions.Add(new Instruction(o, value));
                if (o != OperationType.Deletion) iT--;
            }

            Debug.Assert(iT == -1);

            return instructions;
        }

        public T[] ApplyInstructions(T[] source, List<Instruction> instructions)
        {
            var newArray = new List<T>(source);
            var iT = source.Length - 1;
            foreach (var i in instructions)
            {
                switch (i.Op)
                {
                    case OperationType.Noop:
                        break;
                    case OperationType.Deletion:
                        newArray.RemoveAt(iT);
                        break;
                    case OperationType.Insertion:
                        // Insert before the completed suffix without consuming a source element.
                        newArray.Insert(iT + 1, i.Value);
                        continue;
                    case OperationType.Update:
                        newArray[iT] = i.Value;
                        break;
                }

                iT--;
            }

            Debug.Assert(iT == -1);

            return newArray.ToArray();
        }
    }
}