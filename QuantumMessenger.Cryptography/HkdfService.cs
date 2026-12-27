using System.Security.Cryptography;

namespace QuantumMessenger.Cryptography;

public class HkdfService
{
    public byte[] DeriveAesKey(byte[] sharedSecret, byte[] salt, byte[] info)
    {
        return HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            sharedSecret,
            32,
            salt,
            info);
    }

}