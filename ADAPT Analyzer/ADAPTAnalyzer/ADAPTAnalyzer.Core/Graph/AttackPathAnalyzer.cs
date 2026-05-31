namespace ADAPTAnalyzer.Core.Graph;

public class AttackPathAnalyzer
{
    public List<string> FindPath(
        AttackGraph graph,
        string startNode,
        IEnumerable<string> targetNodes)
    {
        var targets = targetNodes.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var queue = new Queue<string>();
        var previous = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        queue.Enqueue(startNode);
        visited.Add(startNode);

        while (queue.Count > 0)
        {
            var current = queue.Dequeue();

            if (targets.Contains(current))
                return ReconstructPath(previous, current);

            foreach (var next in graph.GetNeighbors(current))
            {
                if (visited.Contains(next))
                    continue;

                visited.Add(next);
                previous[next] = current;
                queue.Enqueue(next);
            }
        }

        return new List<string>();
    }

    private static List<string> ReconstructPath(
        Dictionary<string, string> previous,
        string current)
    {
        var path = new List<string> { current };

        while (previous.ContainsKey(current))
        {
            current = previous[current];
            path.Add(current);
        }

        path.Reverse();
        return path;
    }
}