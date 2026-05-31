using System;
using System.DirectoryServices.Protocols;

namespace ADAPTAnalyzer.Infrastructure.Ldap;

public sealed class LdapHealthCheck
{
    public string Run(string host, string user, string pass)
    {
        using var conn = LdapConnectionFactory.Create(host, user, pass);
        conn.Bind();

        return $"LDAP bind OK → {host} ({DateTime.Now:HH:mm:ss})";
    }
}