using ADAPTAnalyzer.Core.Models;

namespace ADAPTAnalyzer.Core.Graph;

public class AttackGraphBuilder
{
    public AttackGraph Build(
        IReadOnlyList<AdUser> users,
        IReadOnlyList<AdGroup> groups)
    {
        var graph = new AttackGraph();

        foreach (var user in users)
        {
            foreach (var groupDn in user.MemberOf)
            {
                graph.AddEdge(user.DistinguishedName, groupDn);
            }
        }

        foreach (var group in groups)
        {
            foreach (var parentGroupDn in group.MemberOf)
            {
                graph.AddEdge(group.DistinguishedName, parentGroupDn);
            }
        }

        return graph;
    }
}