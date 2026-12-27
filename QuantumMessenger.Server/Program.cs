
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.IO;
using System.Threading.Tasks;
using QuantumMessenger.Cryptography;

class QuantumMessengerServer
{
    public static void Main()
    {
        int port = 5000;
        IPAddress localAddr = IPAddress.Loopback;

        TcpListener server = new TcpListener(localAddr, port);

        try
        {
            server.Start();

            Console.WriteLine("================================");
            Console.WriteLine("     QUANTUM MESSENGER SERVER");
            Console.WriteLine("================================");
            Console.WriteLine();
            Console.WriteLine("Server started.");
            Console.WriteLine($"Listening on {localAddr}:{port}");

            while (true)
            {
                Console.Write("Waiting for a connection... ");

                using TcpClient client = server.AcceptTcpClient();

                Console.WriteLine("Connected!");

                try
                {
                    HandleClient(client);
                }
                catch (Exception e)
                {
                    Console.WriteLine($"Erro na sessão: {e.Message}");
                }

                Console.WriteLine("Session ended.");
            }
        }
        catch (SocketException e)
        {
            Console.WriteLine($"SocketException: {e.Message}");
        }
        finally
        {
            server.Stop();
        }
    }

    static void HandleClient(TcpClient client)
    {
        byte[]? privateKey = null;
        byte[]? serverSecret = null;
        byte[]? clientToServerKey = null;
        byte[]? serverToClientKey = null;

        try
        {
            NetworkStream stream = client.GetStream();

            // 1. Gerar par de chaves ML-KEM
            var mlkemService = new MlKemService();

            mlkemService.GenerateKeyPair(
                out byte[] publicKey,
                out privateKey
            );

            // 2. Enviar tamanho da chave pública
            byte[] lengthBuffer = new byte[4];

            BinaryPrimitives.WriteInt32BigEndian(
                lengthBuffer,
                publicKey.Length
            );

            stream.Write(lengthBuffer, 0, lengthBuffer.Length);

            // 3. Enviar chave pública
            stream.Write(publicKey, 0, publicKey.Length);

            Console.WriteLine(
                $"Chave pública enviada: {publicKey.Length} bytes"
            );

            // 4. Receber tamanho do ciphertext
            byte[] ciphertextLengthBuffer = new byte[4];

            stream.ReadExactly(ciphertextLengthBuffer);

            int ciphertextLength =
                BinaryPrimitives.ReadInt32BigEndian(
                    ciphertextLengthBuffer
                );

            if (ciphertextLength != 1088)
            {
                throw new InvalidDataException(
                    "Tamanho do ciphertext inválido."
                );
            }

            // 5. Receber ciphertext
            byte[] ciphertext = new byte[ciphertextLength];

            stream.ReadExactly(ciphertext);

            Console.WriteLine("Ciphertext recebido.");

            // 6. Recuperar shared secret
            mlkemService.Decapsulate(
                privateKey,
                ciphertext,
                out serverSecret
            );

            Console.WriteLine(
                $"Shared secret recuperado: {serverSecret.Length} bytes"
            );

            // 7. Receber salt
            byte[] salt = new byte[32];

            stream.ReadExactly(salt);

            Console.WriteLine("Salt recebido do cliente.");

            // 8. Criar identificadores HKDF
            byte[] clientToServerInfo = Encoding.UTF8.GetBytes(
                "QuantumMessenger Client-to-Server v1"
            );

            byte[] serverToClientInfo = Encoding.UTF8.GetBytes(
                "QuantumMessenger Server-to-Client v1"
            );

            // 9. Derivar chaves direcionais
            var hkdfService = new HkdfService();

            clientToServerKey = hkdfService.DeriveAesKey(
                serverSecret,
                salt,
                clientToServerInfo
            );

            serverToClientKey = hkdfService.DeriveAesKey(
                serverSecret,
                salt,
                serverToClientInfo
            );

            Console.WriteLine(
                $"Client-to-server key: {clientToServerKey.Length} bytes"
            );

            Console.WriteLine(
                $"Server-to-client key: {serverToClientKey.Length} bytes"
            );

            // 10. Executar envio e receção em simultâneo
            Task sendTask = Task.Run(() =>
                SendMessages(client, stream, serverToClientKey)
            );

            ReceiveMessages(stream, clientToServerKey);

            sendTask.GetAwaiter().GetResult();
        }
        finally
        {
            if (privateKey != null)
                CryptographicOperations.ZeroMemory(privateKey);

            if (serverSecret != null)
                CryptographicOperations.ZeroMemory(serverSecret);

            if (clientToServerKey != null)
                CryptographicOperations.ZeroMemory(clientToServerKey);

            if (serverToClientKey != null)
                CryptographicOperations.ZeroMemory(serverToClientKey);
        }
    }

    // ENVIAR mensagens para o cliente
    static void SendMessages(
        TcpClient client,
        NetworkStream stream,
        byte[] serverToClientKey)
    {
        var aesGcmService = new AesGcmService();

        while (true)
        {
            Console.Write("Tu (Servidor): ");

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
                serverToClientKey,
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

    // RECEBER mensagens do cliente
    static void ReceiveMessages(
        NetworkStream stream,
        byte[] clientToServerKey)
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
                    clientToServerKey,
                    ciphertext,
                    nonce,
                    tag,
                    out byte[] plaintext
                );

                string message = Encoding.UTF8.GetString(plaintext);

                Console.WriteLine($"\nCliente: {message}");
                Console.Write("Tu (Servidor): ");
            }
            catch (EndOfStreamException)
            {
                Console.WriteLine("\nCliente desligou-se.");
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
