namespace ADAPTAnalyzer.Core.Models;

public class AdComputer
{
    public string Name { get; set; } = string.Empty;
    public string DistinguishedName { get; set; } = string.Empty;

    public bool IsDomainController { get; set; }
    public bool IsCriticalAsset { get; set; }
}