
using QuantumMessenger.Cryptography;
using System.Security.Cryptography;

var mlkemService = new MlKemService();

byte[] publicKey;
byte[] privateKey;

// 1. Gerar o par de chaves
mlkemService.GenerateKeyPair(out publicKey, out privateKey);

Console.WriteLine("=== Geração de chaves ===");
Console.WriteLine($"Chave pública: {publicKey.Length} bytes");
Console.WriteLine($"Chave privada: {privateKey.Length} bytes");

// 2. Verificar os tamanhos esperados de ML-KEM-768
if (publicKey.Length != 1184 || privateKey.Length != 2400)
{
    throw new Exception("Tamanho das chaves inesperado.");
}

Console.WriteLine("Tamanhos das chaves: OK");

// 3. Primeira encapsulação
byte[] ciphertext;
byte[] clientSecret;

mlkemService.Encapsulate(
    publicKey,
    out ciphertext,
    out clientSecret);

Console.WriteLine("\n=== Encapsulação ===");
Console.WriteLine($"Ciphertext: {ciphertext.Length} bytes");
Console.WriteLine($"Segredo do cliente: {clientSecret.Length} bytes");

// 4. Verificar os tamanhos esperados
if (ciphertext.Length != 1088 || clientSecret.Length != 32)
{
    throw new Exception("Tamanho dos dados de encapsulação inesperado.");
}

// 5. Desencapsulação
byte[] serverSecret;

mlkemService.Decapsulate(
    privateKey,
    ciphertext,
    out serverSecret);

// 6. Comparar os segredos
bool secretsMatch =
    CryptographicOperations.FixedTimeEquals(
        clientSecret,
        serverSecret);

Console.WriteLine("\n=== Desencapsulação ===");
Console.WriteLine($"Segredo do servidor: {serverSecret.Length} bytes");
Console.WriteLine($"Os segredos são iguais: {secretsMatch}");

if (!secretsMatch)
{
    throw new Exception("Falha: os segredos são diferentes.");
}

// 7. Segunda encapsulação para testar a aleatoriedade
byte[] ciphertext2;
byte[] clientSecret2;

mlkemService.Encapsulate(
    publicKey,
    out ciphertext2,
    out clientSecret2);

byte[] serverSecret2;

mlkemService.Decapsulate(
    privateKey,
    ciphertext2,
    out serverSecret2);

bool secondMatch =
    CryptographicOperations.FixedTimeEquals(
        clientSecret2,
        serverSecret2);

bool differentCiphertexts =
    !CryptographicOperations.FixedTimeEquals(
        ciphertext,
        ciphertext2);

Console.WriteLine("\n=== Segunda execução ===");
Console.WriteLine($"Segredos correspondem: {secondMatch}");
Console.WriteLine($"Ciphertexts diferentes: {differentCiphertexts}");

if (!secondMatch || !differentCiphertexts)
{
    throw new Exception("Falha na segunda execução.");
}


var hkdfService = new HkdfService();

// Gerar um salt aleatório partilhado
byte[] salt = RandomNumberGenerator.GetBytes(32);

// Definir a finalidade da chave
byte[] info = System.Text.Encoding.UTF8.GetBytes(
    "QuantumMessenger AES-256-GCM v1");

// Cliente deriva a sua chave AES
byte[] clientAesKey = hkdfService.DeriveAesKey(
    clientSecret,
    salt,
    info);

// Servidor deriva a sua chave AES
byte[] serverAesKey = hkdfService.DeriveAesKey(
    serverSecret,
    salt,
    info);

// Comparar as chaves
bool aesKeysMatch =
    CryptographicOperations.FixedTimeEquals(
        clientAesKey,
        serverAesKey);

Console.WriteLine($"Chaves AES iguais: {aesKeysMatch}");
Console.WriteLine($"Tamanho da chave AES: {clientAesKey.Length} bytes");

var aesGcmService = new AesGcmService();
aesGcmService.Encrypt(
    clientAesKey,
    System.Text.Encoding.UTF8.GetBytes("Mensagem secreta"),
    out byte[] ciphertextAes,
    out byte[] nonce,
    out byte[] tag);

aesGcmService.Decrypt(
    serverAesKey,
    ciphertextAes,
    nonce,
    tag,
    out byte[] decryptedMessage);   

if (!CryptographicOperations.FixedTimeEquals(
    System.Text.Encoding.UTF8.GetBytes("Mensagem secreta"),
    decryptedMessage))
{
    throw new Exception("Falha na criptografia AES-GCM.");
}

Console.WriteLine($"Mensagem original: Mensagem secreta");
Console.WriteLine($"Mensagem descriptografada: {System.Text.Encoding.UTF8.GetString(decryptedMessage)}");       

Console.WriteLine($"Tamanho da chave AES: {clientAesKey.Length} bytes");

if (!aesKeysMatch || clientAesKey.Length != 32)
{
    throw new Exception("Falha na derivação das chaves AES.");
}

// Criar uma cópia do ciphertext
byte[] modifiedCiphertext = (byte[])ciphertextAes.Clone();

// Alterar um byte
modifiedCiphertext[0] ^= 0x01;

// Verificar se o AES-GCM deteta a alteração
try
{
    aesGcmService.Decrypt(
        serverAesKey,
        modifiedCiphertext,
        nonce,
        tag,
        out byte[] modifiedMessage);

    throw new Exception("Erro: o AES-GCM aceitou uma mensagem alterada.");
}
catch (CryptographicException)
{
    Console.WriteLine("Integridade da mensagem: OK");
}

// 8. Resultado final
Console.WriteLine("\nTodos os testes passaram!");

// 9. Limpar os dados sensíveis da memória
CryptographicOperations.ZeroMemory(privateKey);
CryptographicOperations.ZeroMemory(clientSecret);
CryptographicOperations.ZeroMemory(serverSecret);
CryptographicOperations.ZeroMemory(clientSecret2);
CryptographicOperations.ZeroMemory(serverSecret2);
CryptographicOperations.ZeroMemory(clientAesKey);
CryptographicOperations.ZeroMemory(serverAesKey);
CryptographicOperations.ZeroMemory(decryptedMessage);