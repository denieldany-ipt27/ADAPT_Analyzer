namespace ADAPTAnalyzer.Core.Models;

public class AdGroup
{
    public string Name { get; set; } = string.Empty;
    public string DistinguishedName { get; set; } = string.Empty;

    public List<string> Members { get; set; } = new();
    public List<string> MemberOf { get; set; } = new();

    public bool IsPrivilegedGroup { get; set; }
}