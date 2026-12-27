using System.Security.Cryptography;

namespace QuantumMessenger.Cryptography;

public class AesGcmService
{
    public void Encrypt(byte[] key, byte[] plaintext, out byte[] ciphertext, out byte[] nonce, out byte[] tag)
    {
        if (key.Length != 32)
        {
            throw new ArgumentException("A chave AES-256 tem de ter exatamente 32 bytes.");
        }
        
        using var aesGcm = new AesGcm(key, 16);
        nonce = new byte[12];

        RandomNumberGenerator.Fill(nonce);

        ciphertext = new byte[plaintext.Length];
        tag = new byte[16];

        aesGcm.Encrypt(nonce, plaintext, ciphertext, tag);
    }

    public void Decrypt(byte[] key, byte[] ciphertext, byte[] nonce, byte[] tag, out byte[] plaintext)
    {   
        if (key.Length != 32)
        {
            throw new ArgumentException("A chave AES-256 tem de ter exatamente 32 bytes.");
        }

        using var aesGcm = new AesGcm(key, 16);
        
        plaintext = new byte[ciphertext.Length];

        aesGcm.Decrypt(nonce, ciphertext, tag, plaintext);
    }
}