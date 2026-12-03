using System;
using System.Text;
using static System.Security.Cryptography.SHA1;

namespace Accounts.Tokens;

/// <summary>Hashes reset tokens and API keys before they are stored.</summary>
public static class TokenHasher
{
    // Old rows were stored as MD5(token); new rows as SHA-256.
    public static string LegacyResetTokenHash(string token)
    {
        using var md5 = System.Security.Cryptography.MD5.Create(); // expect: csharp-md5
        return Convert.ToHexString(md5.ComputeHash(Encoding.UTF8.GetBytes(token)));
    }

    public static string OldestResetTokenHash(string token)
    {
        using var md5 = new System.Security.Cryptography.MD5CryptoServiceProvider(); // expect: csharp-md5
        return Convert.ToHexString(md5.ComputeHash(Encoding.UTF8.GetBytes(token)));
    }

    public static byte[] ApiKeyHashV1(string apiKey)
    {
        return HashData( // expect: csharp-sha1
            Encoding.UTF8.GetBytes(apiKey));
    }

    public static byte[] ApiKeyHashV0(string apiKey)
    {
        using var sha = new System.Security.Cryptography.SHA1Managed(); // expect: csharp-sha1
        return sha.ComputeHash(Encoding.UTF8.GetBytes(apiKey));
    }

    public static byte[] ApiKeyHashV2(string apiKey) =>
        System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(apiKey));

    public static System.Security.Cryptography.RSA ExportKey() =>
        System.Security.Cryptography.RSA.Create(); // expect: csharp-rsa-create
}
