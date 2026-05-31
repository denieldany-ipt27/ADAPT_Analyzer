using ADAPTAnalyzer.Core.Analysis;
using ADAPTAnalyzer.Core.Models;
using ADAPTAnalyzer.Infrastructure.Collectors;
using ADAPTAnalyzer.Infrastructure.Ldap;
using System.Windows;

namespace ADAPTAnalyzer.UI;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
    }

    private async void TestLdap_Click(object sender, RoutedEventArgs e)
    {
        OutputBox.Text = "Testing LDAP connection...\n";

        try
        {
            var host = LdapHostBox.Text.Trim();
            var username = UsernameBox.Text.Trim();
            var password = PasswordBox.Password;

            var result = await Task.Run(() =>
            {
                var healthCheck = new LdapHealthCheck();
                return healthCheck.Run(host, username, password);
            });

            OutputBox.Text += result;
        }
        catch (Exception ex)
        {
            OutputBox.Text += $"Error: {ex.Message}\n";
        }
    }

    private async void ScanAd_Click(object sender, RoutedEventArgs e)
    {
        OutputBox.Text = "Scanning Active Directory...\n";

        try
        {
            var host = LdapHostBox.Text.Trim();
            var domainDn = DomainDnBox.Text.Trim();
            var username = UsernameBox.Text.Trim();
            var password = PasswordBox.Password;

            var ldapPath = $"LDAP://{host}/{domainDn}";

            OutputBox.Text += $"LDAP path: {ldapPath}\n";

            var collector = new LdapAdDataCollector(
                ldapPath,
                username,
                password);

            var users = await collector.GetUsersAsync();
            OutputBox.Text += $"Users found: {users.Count}\n";

            var groups = await collector.GetGroupsAsync();
            OutputBox.Text += $"Groups found: {groups.Count}\n";

            var computers = await collector.GetComputersAsync();
            OutputBox.Text += $"Computers found: {computers.Count}\n";


            var analyzer = new AdAnalyzer();
            var results = analyzer.Analyze(users, groups);
            var highCount = results.Count(r => r.RiskLevel == RiskLevel.High);
            var criticalCount = results.Count(r => r.RiskLevel == RiskLevel.Critical);
            var scadaPaths = results.Count(r => r.RiskFactors.Any(f => f.Contains("SCADA")));
            var kerberoastable = users.Count(u => u.IsKerberoastable);

            OutputBox.Text += $"High risk objects: {highCount}\n";
            OutputBox.Text += $"Critical risk objects: {criticalCount}\n";
            OutputBox.Text += $"Kerberoastable accounts: {kerberoastable}\n";
            OutputBox.Text += $"SCADA attack paths: {scadaPaths}\n";

            ResultsGrid.ItemsSource = results.Select(r => new
            {
                r.ObjectName,
                r.ObjectType,
                r.RiskScore,
                r.RiskLevel,
                r.Category,
                AttackPath = string.Join(" -> ", r.AttackPath),
                RiskFactors = string.Join("; ", r.RiskFactors)
            }).ToList();

            OutputBox.Text += "Risk analysis completed.\n";
        }
        catch (Exception ex)
        {
            OutputBox.Text += $"Error: {ex.Message}\n";
        }
    }
}