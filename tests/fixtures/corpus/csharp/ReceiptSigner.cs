namespace Billing.Receipts;

/// <summary>Signs receipts sent to the partner portal. Relies on the global usings.</summary>
public sealed class ReceiptSigner : IDisposable
{
    private readonly RSA _key = RSA.Create(3072); // expect: csharp-rsa-create

    public byte[] Sign(string receipt)
    {
        var body = Encoding.UTF8.GetBytes(receipt);
        return _key.SignData(body, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
    }

    // The portal still checks a SHA-1 fingerprint of the body.
    public static byte[] Fingerprint(byte[] body) => SHA1.HashData(body); // expect: csharp-sha1

    public void Dispose() => _key.Dispose();
}
