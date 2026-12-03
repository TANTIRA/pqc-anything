using System;
using System.Security.Cryptography;

namespace Shop;

class Keys
{
    void Make(MLKemAlgorithm chosen)
    {
        using var rsa = RSA.Create(2048);
        var ec = ECDsa.Create();
        byte[] h = MD5.HashData(new byte[] { 1 });
        var tdes = TripleDES.Create();
        var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        var kem2 = MLKem.GenerateKey(chosen);
        var aes = Aes.Create();
        var old = new RSACryptoServiceProvider(1024);
        var sha1 = new SHA1CryptoServiceProvider();
        var des = new DESCryptoServiceProvider();
        var rc2 = new RC2CryptoServiceProvider();
        var dsa = new DSACng(2048);
    }
}
