namespace ADAPTAnalyzer.Core.Models;

public class AdUser
{
    public string SamAccountName { get; set; } = string.Empty;
    public string DistinguishedName { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;

    public bool Enabled { get; set; }
    public bool PasswordNeverExpires { get; set; }
    public bool PasswordNotRequired { get; set; }

    public bool HasSpn { get; set; }
    public bool IsServiceAccount { get; set; }
    public bool IsKerberoastable { get; set; }

    public bool IsPrivileged { get; set; }

    public List<string> MemberOf { get; set; } = new();
    public List<string> ServicePrincipalNames { get; set; } = new();
}