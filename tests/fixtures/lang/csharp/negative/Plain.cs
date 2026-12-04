// Uses RSA and MD5 in name only: comments give nothing.
using System;

namespace Shop;

/// <summary>Calls RSA.Create(2048) and MD5.HashData in a doc comment.</summary>
class RSA
{
    public static RSA Create(int bits) => new RSA();
}

class Plain
{
    /* DES.Create() */
    byte[] Run(byte[] key, byte[] data)
    {
        var mine = RSA.Create(2048);
        var digest = System.Security.Cryptography.SHA256.HashData(data);
        using var gcm = new System.Security.Cryptography.AesGcm(key, 16);
        Console.WriteLine(digest.Length);
        return digest;
    }
}
