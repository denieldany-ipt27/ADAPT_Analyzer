namespace ADAPTAnalyzer.Core.Models;

public class AdAnalysisResult
{
    public string ObjectName { get; set; } = string.Empty;
    public string ObjectType { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;

    public double RiskScore { get; set; }
    public RiskLevel RiskLevel { get; set; }

    public List<string> RiskFactors { get; set; } = new();
    public List<string> AttackPath { get; set; } = new();


}