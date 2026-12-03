using System;
using System.Security.Cryptography;
using KemSet = System.Security.Cryptography.MLKemAlgorithm;

namespace Ledger.Signing
{
    /// <summary>Signs ledger checkpoints with ML-DSA and keeps ECDSA for old verifiers.</summary>
    public sealed class MlDsaSigner : IDisposable
    {
        private readonly MLDsa _key;
        private readonly ECDsa _legacy;

        public MlDsaSigner()
        {
            _key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65); // expect: csharp-ml-dsa-65
            _legacy = ECDsa.Create(ECCurve.NamedCurves.nistP256); // expect: csharp-ecdsa-create
        }

        public static MLDsa ForAlgorithm(MLDsaAlgorithm algorithm)
        {
            return MLDsa.GenerateKey(algorithm); // expect: csharp-ml-dsa-selection
        }

        public static MLDsa RootKey()
        {
            return System.Security.Cryptography.MLDsa.GenerateKey( // expect: csharp-ml-dsa-87
                System.Security.Cryptography.MLDsaAlgorithm.MLDsa87);
        }

        public static MLDsa DeviceKey() => MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44); // expect: csharp-ml-dsa-44

        public static SlhDsa ArchiveKey()
        {
            return SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s); // expect: csharp-slh-dsa-sha2-128s
        }

        public static MLKem TransportKey()
        {
            return MLKem.GenerateKey(KemSet.MLKem1024); // expect: csharp-ml-kem-1024
        }

        public static MLKem EdgeKey()
        {
            return MLKem.GenerateKey(MLKemAlgorithm.MLKem512); // expect: csharp-ml-kem-512
        }

        public byte[] Sign(byte[] checkpoint)
        {
            var sig = new byte[_key.Algorithm.SignatureSizeInBytes];
            _key.SignData(checkpoint, sig);
            return sig;
        }

        public byte[] SignLegacy(byte[] checkpoint) =>
            _legacy.SignData(checkpoint, HashAlgorithmName.SHA256);

        public void Dispose()
        {
            _key.Dispose();
            _legacy.Dispose();
        }
    }
}
