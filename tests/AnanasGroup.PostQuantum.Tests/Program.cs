using System.Security.Cryptography;
using AnanasGroup.PostQuantum;

var tests = new (string Name, Action Run)[]
{
    ("round trip", RoundTrip),
    ("wrong key", WrongKey),
    ("tampering", Tampering),
    ("malformed inputs", MalformedInputs),
};

foreach (var test in tests)
{
    test.Run();
    Console.WriteLine($"PASS {test.Name}");
}

static void RoundTrip()
{
    var keys = PostQuantumEncryption.GenerateKeyPair();
    var plaintext = new byte[4096];
    RandomNumberGenerator.Fill(plaintext);
    var envelope = PostQuantumEncryption.Encrypt(plaintext, keys.PublicKey);
    Assert(plaintext.SequenceEqual(PostQuantumEncryption.Decrypt(envelope, keys.PrivateKey)), "round trip mismatch");
}

static void WrongKey()
{
    var keys = PostQuantumEncryption.GenerateKeyPair();
    var other = PostQuantumEncryption.GenerateKeyPair();
    var envelope = PostQuantumEncryption.Encrypt("secret"u8, keys.PublicKey);
    AssertThrows<CryptographicException>(() => PostQuantumEncryption.Decrypt(envelope, other.PrivateKey));
}

static void Tampering()
{
    var keys = PostQuantumEncryption.GenerateKeyPair();
    var envelope = PostQuantumEncryption.Encrypt("secret"u8, keys.PublicKey);
    envelope[^1] ^= 1;
    AssertThrows<CryptographicException>(() => PostQuantumEncryption.Decrypt(envelope, keys.PrivateKey));
}

static void MalformedInputs()
{
    var keys = PostQuantumEncryption.GenerateKeyPair();
    AssertThrows<ArgumentOutOfRangeException>(() => PostQuantumEncryption.Encrypt(new byte[PostQuantumEncryption.MaximumPlaintextSize + 1], keys.PublicKey));
    AssertThrows<FormatException>(() => PostQuantumEncryption.Decrypt(new byte[PostQuantumEncryption.MaximumPlaintextSize], keys.PrivateKey));
    var envelope = PostQuantumEncryption.Encrypt("secret"u8, keys.PublicKey);
    AssertThrows<FormatException>(() => PostQuantumEncryption.Decrypt(envelope[..^1], keys.PrivateKey));
}

static void Assert(bool condition, string message) { if (!condition) throw new InvalidOperationException(message); }
static void AssertThrows<T>(Action action) where T : Exception
{
    try { action(); throw new InvalidOperationException($"Expected {typeof(T).Name}"); }
    catch (T) { }
}
