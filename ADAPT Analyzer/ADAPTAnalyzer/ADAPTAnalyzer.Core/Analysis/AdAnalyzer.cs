using ADAPTAnalyzer.Core.Graph;
using ADAPTAnalyzer.Core.Models;

namespace ADAPTAnalyzer.Core.Analysis;

public class AdAnalyzer
{
    private readonly AttackGraphBuilder _graphBuilder = new();
    private readonly AttackPathAnalyzer _pathAnalyzer = new();
    private readonly RiskEngine _riskEngine = new();

    public IReadOnlyList<AdAnalysisResult> Analyze(
        IReadOnlyList<AdUser> users,
        IReadOnlyList<AdGroup> groups)
    {
        var graph = _graphBuilder.Build(users, groups);

        var criticalTargets = groups
            .Where(g =>
                g.IsPrivilegedGroup ||
                g.Name.Contains("SCADA", StringComparison.OrdinalIgnoreCase))
            .Select(g => g.DistinguishedName)
            .ToList();

        var results = new List<AdAnalysisResult>();

        foreach (var user in users)
        {
            var attackPath = _pathAnalyzer.FindPath(
                graph,
                user.DistinguishedName,
                criticalTargets);

            bool hasAttackPath = attackPath.Count > 0;

            bool hasScadaPath = attackPath.Any(p =>
                p.Contains("SCADA", StringComparison.OrdinalIgnoreCase));

            bool isPrivileged = hasAttackPath;

            var score = _riskEngine.CalculateUserRisk(
                user,
                hasAttackPath,
                isPrivileged,
                hasScadaPath);

            var riskFactors = _riskEngine.GetRiskFactors(
                user,
                hasAttackPath,
                isPrivileged,
                hasScadaPath);

            var displayAttackPath = attackPath
                .Select(ToDisplayName)
                .ToList();

            results.Add(new AdAnalysisResult
            {
                ObjectName = user.SamAccountName,
                ObjectType = "User",
                Category = GetRiskCategory(user, hasScadaPath, hasAttackPath),
                RiskScore = score,
                RiskLevel = _riskEngine.GetRiskLevel(score),
                RiskFactors = riskFactors,
                AttackPath = displayAttackPath
            });
        }

        return results
            .OrderByDescending(r => r.RiskScore)
            .ThenBy(r => r.ObjectName)
            .ToList();
    }

    private static string GetRiskCategory(
        AdUser user,
        bool hasScadaPath,
        bool hasAttackPath)
    {
        if (hasScadaPath)
            return "SCADA Lateral Movement";

        if (user.IsKerberoastable)
            return "Kerberoasting Risk";

        if (hasAttackPath)
            return "Privileged Access Path";

        if (user.IsServiceAccount)
            return "Service Account Risk";

        if (user.PasswordNeverExpires || user.PasswordNotRequired)
            return "Password Policy Risk";

        return "Low Risk";
    }

    private static string ToDisplayName(string distinguishedName)
    {
        if (string.IsNullOrWhiteSpace(distinguishedName))
            return string.Empty;

        if (!distinguishedName.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
            return distinguishedName;

        var commaIndex = distinguishedName.IndexOf(',');

        if (commaIndex < 0)
            return distinguishedName.Replace("CN=", string.Empty);

        return distinguishedName.Substring(3, commaIndex - 3);
    }
}