namespace Shop;

class Signer
{
    byte[] Sign(byte[] d)
    {
        using var rsa = RSA.Create(2048);
        byte[] h = MD5.HashData(d);
        return rsa.SignData(h, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }
}
