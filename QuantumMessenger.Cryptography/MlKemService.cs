
namespace QuantumMessenger.Cryptography;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

public class MlKemService
{
    // 1. Gerar um par de chaves ML-KEM-768
    public void GenerateKeyPair(
        out byte[] publicKey,
        out byte[] privateKey)
    {
        var secureRandom = new SecureRandom();
        var kemGenerator = new MLKemKeyPairGenerator();

        kemGenerator.Init(
            new MLKemKeyGenerationParameters(
                secureRandom,
                MLKemParameters.ml_kem_768));

        var keyPair = kemGenerator.GenerateKeyPair();

        var publicKeyParams =
            (MLKemPublicKeyParameters)keyPair.Public;

        var privateKeyParams =
            (MLKemPrivateKeyParameters)keyPair.Private;

        publicKey = publicKeyParams.GetEncoded();
        privateKey = privateKeyParams.GetEncoded();
    }

    // 2. Encapsular um segredo utilizando a chave pública
    public void Encapsulate(byte[] publicKey, out byte[] ciphertext, out byte[] sharedSecret)
    {
        var publicKeyParams =
            MLKemPublicKeyParameters.FromEncoding(
                MLKemParameters.ml_kem_768,
                publicKey);

        var encapsulator =
            KemUtilities.GetEncapsulator("ML-KEM-768");

        encapsulator.Init(publicKeyParams);

        ciphertext = new byte[encapsulator.EncapsulationLength];
        sharedSecret = new byte[encapsulator.SecretLength];

        encapsulator.Encapsulate(
            ciphertext, 0, ciphertext.Length,
            sharedSecret, 0, sharedSecret.Length);
    }

    public void Decapsulate(byte[] privateKey, byte[] ciphertext, out byte[] sharedSecret)
    {
        var privateKeyParams =
            MLKemPrivateKeyParameters.FromEncoding(
                MLKemParameters.ml_kem_768,
                privateKey);

        var decapsulator =
            KemUtilities.GetDecapsulator("ML-KEM-768");

        decapsulator.Init(privateKeyParams);

        sharedSecret = new byte[decapsulator.SecretLength];

        decapsulator.Decapsulate(
            ciphertext, 0, ciphertext.Length,
            sharedSecret, 0, sharedSecret.Length);
    }
}
