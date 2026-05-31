using System;
using System.DirectoryServices.Protocols;
using System.Net;

namespace ADAPTAnalyzer.Infrastructure.Ldap;

public static class LdapConnectionFactory
{
    public static LdapConnection Create(string host, string username, string password)
    {
        var identifier = new LdapDirectoryIdentifier(host, 389);

        var credential = new NetworkCredential(username, password);

        var connection = new LdapConnection(identifier, credential)
        {
            AuthType = AuthType.Negotiate,
            Timeout = TimeSpan.FromSeconds(5)
        };

        connection.SessionOptions.ProtocolVersion = 3;

        return connection;
    }
}