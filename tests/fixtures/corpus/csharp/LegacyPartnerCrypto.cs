using System.Security.Cryptography;

namespace Partners.Interop;

// The crypto the partner integrations from 2012 still need. Do not use for anything new.
internal class LegacyPartnerCrypto
{
    public byte[] DecryptBankFile(byte[] key, byte[] iv, byte[] data)
    {
        using var des = DES.Create(); // expect: csharp-des
        des.Key = key;
        des.IV = iv;
        return des.CreateDecryptor().TransformFinalBlock(data, 0, data.Length);
    }

    public byte[] DecryptPayroll(byte[] key, byte[] iv, byte[] data)
    {
        using var tdes = TripleDES.Create(); // expect: csharp-3des
        tdes.Key = key;
        tdes.IV = iv;
        return tdes.CreateDecryptor().TransformFinalBlock(data, 0, data.Length);
    }

    public byte[] DecryptOldPayroll(byte[] key, byte[] iv, byte[] data)
    {
        using var tdes = new TripleDESCryptoServiceProvider(); // expect: csharp-3des
        return tdes.CreateDecryptor(key, iv).TransformFinalBlock(data, 0, data.Length);
    }

    public byte[] DecryptCourier(byte[] key, byte[] iv, byte[] data)
    {
        using var rc2 = RC2.Create(); // expect: csharp-rc2
        return rc2.CreateDecryptor(key, iv).TransformFinalBlock(data, 0, data.Length);
    }

    public byte[] WrapForMainframe(byte[] sessionKey, RSAParameters partner)
    {
        using var rsa = new RSACryptoServiceProvider(2048); // expect: csharp-rsa-provider
        rsa.ImportParameters(partner);
        return rsa.Encrypt(sessionKey, false);
    }

    public bool VerifyBankSignature(byte[] data, byte[] sig, DSAParameters bank)
    {
        using var dsa = new DSACryptoServiceProvider(); // expect: csharp-dsa-provider
        dsa.ImportParameters(bank);
        return dsa.VerifyData(data, sig);
    }

    public DSA NewDsaKey() => DSA.Create(2048); // expect: csharp-dsa-create

    public byte[] PartnerSharedSecret(ECDiffieHellmanPublicKey partner)
    {
        using var ecdh = ECDiffieHellman.Create(); // expect: csharp-ecdh-create
        return ecdh.DeriveKeyMaterial(partner);
    }

    public byte[] WindowsPartnerSecret(ECDiffieHellmanPublicKey partner)
    {
        using var ecdh = new ECDiffieHellmanCng(); // expect: csharp-ecdh-create
        return ecdh.DeriveKeyMaterial(partner);
    }

    public RSA WindowsKey() => new RSACng(2048); // expect: csharp-rsa-provider
}
