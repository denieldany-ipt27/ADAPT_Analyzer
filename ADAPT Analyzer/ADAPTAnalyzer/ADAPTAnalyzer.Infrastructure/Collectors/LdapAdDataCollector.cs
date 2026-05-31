using System.DirectoryServices;
using ADAPTAnalyzer.Core.Interfaces;
using ADAPTAnalyzer.Core.Models;

namespace ADAPTAnalyzer.Infrastructure.Collectors;

public class LdapAdDataCollector : IAdDataCollector
{
    private readonly string _ldapPath;
    private readonly string _username;
    private readonly string _password;

    public LdapAdDataCollector(string ldapPath, string username, string password)
    {
        _ldapPath = ldapPath;
        _username = username;
        _password = password;
    }

    public Task<IReadOnlyList<AdUser>> GetUsersAsync()
    {
        var users = new List<AdUser>();

        using var root = CreateDirectoryEntry();
        using var searcher = new DirectorySearcher(root);

        searcher.Filter = "(&(objectCategory=person)(objectClass=user))";
        searcher.PageSize = 1000;

        searcher.PropertiesToLoad.Add("sAMAccountName");
        searcher.PropertiesToLoad.Add("distinguishedName");
        searcher.PropertiesToLoad.Add("displayName");
        searcher.PropertiesToLoad.Add("memberOf");
        searcher.PropertiesToLoad.Add("userAccountControl");
        searcher.PropertiesToLoad.Add("servicePrincipalName");

        foreach (SearchResult result in searcher.FindAll())
        {
            var user = new AdUser
            {
                SamAccountName = GetString(result, "sAMAccountName"),
                DistinguishedName = GetString(result, "distinguishedName"),
                DisplayName = GetString(result, "displayName")
            };

            if (IsComputerAccount(user))
                continue;

            var uac = GetInt(result, "userAccountControl");

            user.Enabled = (uac & 0x0002) == 0;
            user.PasswordNotRequired = (uac & 0x0020) != 0;
            user.PasswordNeverExpires = (uac & 0x10000) != 0;

            user.MemberOf = GetStringList(result, "memberOf");
            user.ServicePrincipalNames = GetStringList(result, "servicePrincipalName");

            user.HasSpn = user.ServicePrincipalNames.Count > 0;

            var isKrbtgt =
                string.Equals(user.SamAccountName, "krbtgt", StringComparison.OrdinalIgnoreCase);

            user.IsKerberoastable =
                user.Enabled &&
                user.HasSpn &&
                !isKrbtgt;

            user.IsServiceAccount =
                user.Enabled &&
                !isKrbtgt &&
                (
                    user.HasSpn ||
                    user.SamAccountName.StartsWith("svc_", StringComparison.OrdinalIgnoreCase) ||
                    user.SamAccountName.StartsWith("service_", StringComparison.OrdinalIgnoreCase)
                );

            users.Add(user);
        }

        return Task.FromResult<IReadOnlyList<AdUser>>(users);
    }

    public Task<IReadOnlyList<AdGroup>> GetGroupsAsync()
    {
        var groups = new List<AdGroup>();

        using var root = CreateDirectoryEntry();
        using var searcher = new DirectorySearcher(root);

        searcher.Filter = "(objectClass=group)";
        searcher.PageSize = 1000;

        searcher.PropertiesToLoad.Add("cn");
        searcher.PropertiesToLoad.Add("distinguishedName");
        searcher.PropertiesToLoad.Add("member");
        searcher.PropertiesToLoad.Add("memberOf");

        foreach (SearchResult result in searcher.FindAll())
        {
            var group = new AdGroup
            {
                Name = GetString(result, "cn"),
                DistinguishedName = GetString(result, "distinguishedName"),
                Members = GetStringList(result, "member"),
                MemberOf = GetStringList(result, "memberOf")
            };

            group.IsPrivilegedGroup = IsPrivilegedGroup(group.Name);

            groups.Add(group);
        }

        return Task.FromResult<IReadOnlyList<AdGroup>>(groups);
    }

    public Task<IReadOnlyList<AdComputer>> GetComputersAsync()
    {
        var computers = new List<AdComputer>();

        using var root = CreateDirectoryEntry();
        using var searcher = new DirectorySearcher(root);

        searcher.Filter = "(objectClass=computer)";
        searcher.PageSize = 1000;

        searcher.PropertiesToLoad.Add("cn");
        searcher.PropertiesToLoad.Add("distinguishedName");

        foreach (SearchResult result in searcher.FindAll())
        {
            var computer = new AdComputer
            {
                Name = GetString(result, "cn"),
                DistinguishedName = GetString(result, "distinguishedName")
            };

            computer.IsDomainController =
                computer.DistinguishedName.Contains("OU=Domain Controllers", StringComparison.OrdinalIgnoreCase) ||
                computer.DistinguishedName.Contains("CN=Domain Controllers", StringComparison.OrdinalIgnoreCase);

            computer.IsCriticalAsset =
                computer.Name.Contains("SCADA", StringComparison.OrdinalIgnoreCase) ||
                computer.Name.Contains("ICS", StringComparison.OrdinalIgnoreCase);

            computers.Add(computer);
        }

        return Task.FromResult<IReadOnlyList<AdComputer>>(computers);
    }

    private DirectoryEntry CreateDirectoryEntry()
    {
        return new DirectoryEntry(
            _ldapPath,
            _username,
            _password,
            AuthenticationTypes.Secure);
    }

    private static bool IsComputerAccount(AdUser user)
    {
        if (user.SamAccountName.EndsWith("$", StringComparison.OrdinalIgnoreCase))
            return true;

        if (user.SamAccountName.Equals("DC01", StringComparison.OrdinalIgnoreCase))
            return true;

        if (user.DistinguishedName.Contains("OU=Domain Controllers", StringComparison.OrdinalIgnoreCase))
            return true;

        if (user.DistinguishedName.Contains("CN=Domain Controllers", StringComparison.OrdinalIgnoreCase))
            return true;

        if (user.DistinguishedName.Contains("CN=Computers", StringComparison.OrdinalIgnoreCase))
            return true;

        return false;
    }

    private static string GetString(SearchResult result, string property)
    {
        if (!result.Properties.Contains(property) || result.Properties[property].Count == 0)
            return string.Empty;

        return result.Properties[property][0]?.ToString() ?? string.Empty;
    }

    private static int GetInt(SearchResult result, string property)
    {
        if (!result.Properties.Contains(property) || result.Properties[property].Count == 0)
            return 0;

        var rawValue = result.Properties[property][0];

        if (rawValue is int intValue)
            return intValue;

        return int.TryParse(rawValue?.ToString(), out var parsed)
            ? parsed
            : 0;
    }

    private static List<string> GetStringList(SearchResult result, string property)
    {
        var values = new List<string>();

        if (!result.Properties.Contains(property))
            return values;

        foreach (var value in result.Properties[property])
        {
            if (value != null)
                values.Add(value.ToString() ?? string.Empty);
        }

        return values;
    }

    private static bool IsPrivilegedGroup(string groupName)
    {
        var privilegedGroups = new[]
        {
            "Domain Admins",
            "Enterprise Admins",
            "Schema Admins",
            "Administrators",
            "Backup Operators",
            "Account Operators",
            "Server Operators",
            "Print Operators"
        };

        return privilegedGroups.Any(g =>
            string.Equals(g, groupName, StringComparison.OrdinalIgnoreCase));
    }
}