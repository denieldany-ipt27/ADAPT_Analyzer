namespace ADAPTAnalyzer.Core.Graph;

public class AttackGraph
{
    public Dictionary<string, List<string>> Edges { get; } = new();

    public void AddEdge(string from, string to)
    {
        if (!Edges.ContainsKey(from))
            Edges[from] = new List<string>();

        if (!Edges[from].Contains(to))
            Edges[from].Add(to);
    }

    public IReadOnlyList<string> GetNeighbors(string node)
    {
        return Edges.TryGetValue(node, out var neighbors)
            ? neighbors
            : Array.Empty<string>();
    }
}