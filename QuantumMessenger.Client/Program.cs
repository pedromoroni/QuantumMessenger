
using System.Buffers.Binary;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.IO;
using System.Threading.Tasks;
using QuantumMessenger.Cryptography;

class QuantumMessengerClient
{
    public static void Main()
    {
        Console.WriteLine("================================");
        Console.WriteLine("     QUANTUM MESSENGER CLIENT");
        Console.WriteLine("================================");
        Console.WriteLine();
        Console.WriteLine("Client started.");
        Console.WriteLine();

        Connect("127.0.0.1");
    }

    static void Connect(string server)
    {
        byte[]? clientSecret = null;
        byte[]? clientToServerKey = null;
        byte[]? serverToClientKey = null;

        try
        {
            int port = 5000;

            using TcpClient client = new TcpClient(server, port);

            Console.WriteLine("Connected to server!");

            NetworkStream stream = client.GetStream();

            // 1. Receber tamanho da chave pública
            byte[] lengthBuffer = new byte[4];

            stream.ReadExactly(lengthBuffer);

            int publicKeyLength =
                BinaryPrimitives.ReadInt32BigEndian(lengthBuffer);

            if (publicKeyLength != 1184)
            {
                throw new InvalidDataException(
                    "Tamanho da chave pública inválido."
                );
            }

            // 2. Receber chave pública
            byte[] publicKey = new byte[publicKeyLength];

            stream.ReadExactly(publicKey);

            Console.WriteLine(
                $"Chave pública recebida: {publicKey.Length} bytes"
            );

            // 3. Executar encapsulamento ML-KEM
            var mlkemService = new MlKemService();

            mlkemService.Encapsulate(
                publicKey,
                out byte[] ciphertext,
                out clientSecret
            );

            // 4. Enviar tamanho do ciphertext
            byte[] ciphertextLengthBuffer = new byte[4];

            BinaryPrimitives.WriteInt32BigEndian(
                ciphertextLengthBuffer,
                ciphertext.Length
            );

            stream.Write(
                ciphertextLengthBuffer,
                0,
                ciphertextLengthBuffer.Length
            );

            // 5. Enviar ciphertext
            stream.Write(ciphertext, 0, ciphertext.Length);

            Console.WriteLine("Ciphertext enviado ao servidor.");

            Console.WriteLine(
                $"Shared secret criado: {clientSecret.Length} bytes"
            );

            // 6. Gerar salt
            byte[] salt = new byte[32];

            RandomNumberGenerator.Fill(salt);

            // 7. Criar identificadores HKDF
            byte[] clientToServerInfo = Encoding.UTF8.GetBytes(
                "QuantumMessenger Client-to-Server v1"
            );

            byte[] serverToClientInfo = Encoding.UTF8.GetBytes(
                "QuantumMessenger Server-to-Client v1"
            );

            // 8. Derivar as duas chaves
            var hkdfService = new HkdfService();

            clientToServerKey = hkdfService.DeriveAesKey(
                clientSecret,
                salt,
                clientToServerInfo
            );

            serverToClientKey = hkdfService.DeriveAesKey(
                clientSecret,
                salt,
                serverToClientInfo
            );

            Console.WriteLine(
                $"Client-to-server key: {clientToServerKey.Length} bytes"
            );

            Console.WriteLine(
                $"Server-to-client key: {serverToClientKey.Length} bytes"
            );

            // 9. Enviar salt
            stream.Write(salt, 0, salt.Length);

            Console.WriteLine("Salt enviado ao servidor.");

            // 10. Executar envio e receção em simultâneo
            Task sendTask = Task.Run(() =>
                SendMessages(client, stream, clientToServerKey)
            );

            ReceiveMessages(stream, serverToClientKey);

            sendTask.GetAwaiter().GetResult();
        }
        catch (ArgumentNullException e)
        {
            Console.WriteLine($"ArgumentNullException: {e.Message}");
        }
        catch (SocketException e)
        {
            Console.WriteLine($"SocketException: {e.Message}");
        }
        catch (IOException e)
        {
            Console.WriteLine($"Erro de comunicação: {e.Message}");
        }
        catch (CryptographicException e)
        {
            Console.WriteLine($"Erro criptográfico: {e.Message}");
        }
        catch (Exception e)
        {
            Console.WriteLine($"Exception: {e.Message}");
        }
        finally
        {
            if (clientSecret != null)
                CryptographicOperations.ZeroMemory(clientSecret);

            if (clientToServerKey != null)
                CryptographicOperations.ZeroMemory(clientToServerKey);

            if (serverToClientKey != null)
                CryptographicOperations.ZeroMemory(serverToClientKey);
        }
    }

    // ENVIAR mensagens para o servidor
    static void SendMessages(
        TcpClient client,
        NetworkStream stream,
        byte[] clientToServerKey)
    {
        var aesGcmService = new AesGcmService();

        while (true)
        {
            Console.Write("Tu (Cliente): ");

            string? message = Console.ReadLine();

            if (message == null ||
                message.Equals("exit", StringComparison.OrdinalIgnoreCase))
            {
                client.Close();
                break;
            }

            if (string.IsNullOrWhiteSpace(message))
                continue;

            byte[] plaintext = Encoding.UTF8.GetBytes(message);

            aesGcmService.Encrypt(
                clientToServerKey,
                plaintext,
                out byte[] ciphertext,
                out byte[] nonce,
                out byte[] tag
            );

            byte[] lengthBuffer = new byte[4];

            BinaryPrimitives.WriteInt32BigEndian(
                lengthBuffer,
                ciphertext.Length
            );

            stream.Write(lengthBuffer);
            stream.Write(nonce);
            stream.Write(ciphertext);
            stream.Write(tag);

            Console.WriteLine("Mensagem enviada!");
        }
    }

    // RECEBER mensagens do servidor
    static void ReceiveMessages(
        NetworkStream stream,
        byte[] serverToClientKey)
    {
        var aesGcmService = new AesGcmService();

        while (true)
        {
            try
            {
                byte[] lengthBuffer = new byte[4];

                stream.ReadExactly(lengthBuffer);

                int ciphertextLength =
                    BinaryPrimitives.ReadInt32BigEndian(lengthBuffer);

                if (ciphertextLength <= 0 || ciphertextLength > 65536)
                {
                    throw new InvalidDataException(
                        "Tamanho da mensagem inválido."
                    );
                }

                byte[] nonce = new byte[12];
                byte[] ciphertext = new byte[ciphertextLength];
                byte[] tag = new byte[16];

                stream.ReadExactly(nonce);
                stream.ReadExactly(ciphertext);
                stream.ReadExactly(tag);

                aesGcmService.Decrypt(
                    serverToClientKey,
                    ciphertext,
                    nonce,
                    tag,
                    out byte[] plaintext
                );

                string message = Encoding.UTF8.GetString(plaintext);

                Console.WriteLine($"\nServidor: {message}");
                Console.Write("Tu (Cliente): ");
            }
            catch (EndOfStreamException)
            {
                Console.WriteLine("\nServidor desligou-se.");
                break;
            }
            catch (IOException)
            {
                Console.WriteLine("\nLigação encerrada.");
                break;
            }
        }
    }
}
