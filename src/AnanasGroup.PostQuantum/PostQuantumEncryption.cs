using System.Buffers.Binary;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace AnanasGroup.PostQuantum;

/// <summary>Unaudited prototype API for authenticated envelope encryption.</summary>
public static class PostQuantumEncryption
{
    private static readonly byte[] Magic = "ANAPQ"u8.ToArray();
    private const byte Version = 1;
    private const byte Algorithm = 1; // ML-KEM-768 + HKDF-SHA256 + AES-256-GCM.
    private const int SaltSize = 32;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int HeaderSize = 5 + 1 + 1 + 4 + 4 + 2 + SaltSize + NonceSize;
    private const int MaxPlaintextSize = 16 * 1024 * 1024;
    private const int MaxEnvelopeSize = HeaderSize + 2048 + MaxPlaintextSize + TagSize;

    /// <summary>Maximum supported plaintext length in bytes (16 MiB).</summary>
    public const int MaximumPlaintextSize = MaxPlaintextSize;

    /// <summary>Generates an ML-KEM-768 key pair.</summary>
    public static KeyPair GenerateKeyPair()
    {
        var generator = new MLKemKeyPairGenerator();
        generator.Init(new MLKemKeyGenerationParameters(new SecureRandom(), MLKemParameters.ml_kem_768));
        var pair = generator.GenerateKeyPair();
        return new KeyPair(((MLKemPublicKeyParameters)pair.Public).GetEncoded(),
            ((MLKemPrivateKeyParameters)pair.Private).GetEncoded());
    }

    /// <summary>Encrypts bytes to an ML-KEM-768 public key.</summary>
    public static byte[] Encrypt(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> publicKey)
    {
        if (plaintext.Length > MaxPlaintextSize) throw new ArgumentOutOfRangeException(nameof(plaintext));
        var publicParameters = MLKemPublicKeyParameters.FromEncoding(MLKemParameters.ml_kem_768, publicKey.ToArray());
        var encapsulator = new MLKemEncapsulator(MLKemParameters.ml_kem_768);
        encapsulator.Init(publicParameters);
        var encapsulationBytes = new byte[1088];
        var secret = new byte[32];
        encapsulator.Encapsulate(encapsulationBytes, secret);
        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var header = CreateHeader(encapsulationBytes.Length, plaintext.Length, salt, nonce);
        var key = DeriveKey(secret, salt);
        var output = new byte[header.Length + encapsulationBytes.Length + plaintext.Length + TagSize];
        header.CopyTo(output, 0);
        encapsulationBytes.CopyTo(output, header.Length);
        try
        {
            using var aes = new AesGcm(key, TagSize);
            aes.Encrypt(nonce, plaintext, output.AsSpan(header.Length + encapsulationBytes.Length, plaintext.Length),
                output.AsSpan(output.Length - TagSize), header);
            return output;
        }
        finally { CryptographicOperations.ZeroMemory(key); CryptographicOperations.ZeroMemory(secret); }
    }

    /// <summary>Decrypts and authenticates an envelope with an ML-KEM-768 private key.</summary>
    public static byte[] Decrypt(ReadOnlySpan<byte> envelope, ReadOnlySpan<byte> privateKey)
    {
        if (envelope.Length < HeaderSize + TagSize || envelope.Length > MaxEnvelopeSize)
            throw new FormatException("Envelope size is invalid.");
        if (!envelope[..5].SequenceEqual(Magic) || envelope[5] != Version || envelope[6] != Algorithm)
            throw new FormatException("Envelope magic, version, or algorithm is invalid.");
        var kemLength = BinaryPrimitives.ReadUInt32BigEndian(envelope[7..]);
        var plaintextLength = BinaryPrimitives.ReadUInt32BigEndian(envelope[11..]);
        var headerLength = BinaryPrimitives.ReadUInt16BigEndian(envelope[15..]);
        if (headerLength != HeaderSize || kemLength is < 1 or > 2048 || plaintextLength > MaxPlaintextSize)
            throw new FormatException("Envelope lengths are invalid.");
        var expectedLength = HeaderSize + checked((int)kemLength) + checked((int)plaintextLength) + TagSize;
        if (expectedLength != envelope.Length) throw new FormatException("Envelope is truncated or has trailing data.");
        var privateParameters = MLKemPrivateKeyParameters.FromEncoding(MLKemParameters.ml_kem_768, privateKey.ToArray());
        var ciphertext = envelope.Slice(HeaderSize, (int)kemLength).ToArray();
        var decapsulator = new MLKemDecapsulator(MLKemParameters.ml_kem_768);
        decapsulator.Init(privateParameters);
        var secret = new byte[32];
        decapsulator.Decapsulate(ciphertext, secret);
        var salt = envelope.Slice(17, SaltSize);
        var nonce = envelope.Slice(17 + SaltSize, NonceSize);
        var key = DeriveKey(secret, salt);
        var plaintext = new byte[(int)plaintextLength];
        try
        {
            using var aes = new AesGcm(key, TagSize);
            aes.Decrypt(nonce, envelope.Slice(HeaderSize + (int)kemLength, (int)plaintextLength),
                envelope[^TagSize..], plaintext, envelope[..HeaderSize]);
            return plaintext;
        }
        catch (CryptographicException ex) { throw new CryptographicException("Envelope authentication failed.", ex); }
        finally { CryptographicOperations.ZeroMemory(key); CryptographicOperations.ZeroMemory(secret); }
    }

    private static byte[] CreateHeader(int kemLength, int plaintextLength, byte[] salt, byte[] nonce)
    {
        var header = new byte[HeaderSize];
        Magic.CopyTo(header, 0); header[5] = Version; header[6] = Algorithm;
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(7), (uint)kemLength);
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(11), (uint)plaintextLength);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(15), HeaderSize);
        salt.CopyTo(header, 17); nonce.CopyTo(header, 17 + SaltSize);
        return header;
    }

    private static byte[] DeriveKey(byte[] secret, ReadOnlySpan<byte> salt)
    {
        var hkdf = new Org.BouncyCastle.Crypto.Generators.HkdfBytesGenerator(new Org.BouncyCastle.Crypto.Digests.Sha256Digest());
        hkdf.Init(new Org.BouncyCastle.Crypto.Parameters.HkdfParameters(secret, salt.ToArray(), "AnanasGroup.PostQuantum/v1"u8.ToArray()));
        var key = new byte[32]; hkdf.GenerateBytes(key, 0, key.Length); return key;
    }
}

/// <summary>Raw ML-KEM-768 key material. Protect the private key like a password.</summary>
public sealed class KeyPair
{
    /// <summary>Copies raw public and private ML-KEM-768 key encodings.</summary>
    public KeyPair(byte[] publicKey, byte[] privateKey)
    {
        PublicKey = publicKey.ToArray();
        PrivateKey = privateKey.ToArray();
    }

    /// <summary>Raw ML-KEM-768 public key bytes.</summary>
    public byte[] PublicKey { get; }
    /// <summary>Raw ML-KEM-768 private key bytes. Protect this value.</summary>
    public byte[] PrivateKey { get; }
}
