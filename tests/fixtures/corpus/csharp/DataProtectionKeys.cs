using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Sha = System.Security.Cryptography.SHA1;

namespace Storefront.Web.Security;

/// <summary>
/// Configures ASP.NET Core data protection and the key-wrapping key for the key ring.
/// Calls RSA.Create(2048) in production; see docs/keys.md.
/// </summary>
public static class DataProtectionKeys
{
    public static IServiceCollection AddStorefrontDataProtection(this IServiceCollection services, string keyDir)
    {
        services.AddDataProtection()
            .PersistKeysToFileSystem(new DirectoryInfo(keyDir))
            .SetApplicationName("storefront");
        return services;
    }

    public static RSA KeyWrappingKey()
    {
        return RSA.Create(3072); // expect: csharp-rsa-create
    }

    public static byte[] EncryptCookieBlob(byte[] key, byte[] plain)
    {
        using var aes = Aes.Create(); // expect: csharp-aes-selection
        aes.Key = key;
        aes.GenerateIV();
        using var enc = aes.CreateEncryptor();
        var body = enc.TransformFinalBlock(plain, 0, plain.Length);
        var output = new byte[aes.IV.Length + body.Length];
        aes.IV.CopyTo(output, 0);
        body.CopyTo(output, aes.IV.Length);
        return output;
    }

    /// <summary>The key id the old cookie format carries: SHA-1 of the key bytes.</summary>
    public static string LegacyKeyId(byte[] key)
    {
        using var sha = Sha.Create(); // expect: csharp-sha1
        return Convert.ToHexString(sha.ComputeHash(key));
    }

    public static string ETag(string body)
    {
        var hash = MD5.HashData(Encoding.UTF8.GetBytes(body)); // expect: csharp-md5
        return "\"" + Convert.ToHexString(hash) + "\"";
    }

    public static string ContentHash(string body)
    {
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(body)));
    }
}
