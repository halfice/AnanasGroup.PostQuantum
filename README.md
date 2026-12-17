# AnanasGroup.PostQuantum

An unaudited .NET 8 prototype for encrypting byte arrays with a versioned authenticated envelope:

`ML-KEM-768` → `HKDF-SHA256` → `AES-256-GCM`

This library is **not production-ready**. It has not received a security audit, formal review, interoperability testing, or a production key-management review. Do not use it for high-value, regulated, or safety-critical data without an independent cryptographic review.

## Installation and reference

Build or pack the project locally with the .NET 8 SDK. The project references exactly `BouncyCastle.Cryptography` version `2.6.2`. For an application that consumes the packed artifact:

```bash
dotnet add package AnanasGroup.PostQuantum --version 0.1.0
```

The package is intended for `net8.0`. This repository does not select a software license; add the licensing terms required by your organization before redistribution.

## Basic use

```csharp
using AnanasGroup.PostQuantum;

var keys = PostQuantumEncryption.GenerateKeyPair();

// Store keys using an established secret-management system. Do not log them.
var message = "Confidential message"u8.ToArray();
var envelope = PostQuantumEncryption.Encrypt(message, keys.PublicKey);
var recovered = PostQuantumEncryption.Decrypt(envelope, keys.PrivateKey);

Console.WriteLine(System.Text.Encoding.UTF8.GetString(recovered));
```

`GenerateKeyPair` creates a fresh ML-KEM-768 key pair. `Encrypt` uses the public key and returns a self-contained envelope. `Decrypt` requires the matching private key. The envelope includes a random salt and nonce, and its header is authenticated as AES-GCM associated data.

## File example

The API is bounded to 16 MiB per byte-array operation. For a file that fits that bound, this example keeps the plaintext and envelope in memory:

```csharp
using AnanasGroup.PostQuantum;

var keys = PostQuantumEncryption.GenerateKeyPair();
var input = await File.ReadAllBytesAsync("input.bin");
var envelope = PostQuantumEncryption.Encrypt(input, keys.PublicKey);
await File.WriteAllBytesAsync("input.bin.anapq", envelope);

var sealedFile = await File.ReadAllBytesAsync("input.bin.anapq");
var output = PostQuantumEncryption.Decrypt(sealedFile, keys.PrivateKey);
await File.WriteAllBytesAsync("input.recovered.bin", output);
```

For larger files, use a separately reviewed streaming or chunked design. Do not split and encrypt chunks ad hoc: nonce uniqueness, chunk ordering, per-chunk authentication, replay handling, and failure cleanup all need a defined protocol.

## Key protection and sender authentication

The private key is returned as raw bytes and must be protected by the application. Use an HSM, OS key store, or a managed secret store where appropriate; restrict access, avoid logs and crash dumps, and rotate or revoke keys according to the application threat model. Clear temporary secret buffers where practical. The `KeyPair` object exposes byte arrays for interoperability and cannot prevent an application from copying them.

ML-KEM encryption provides confidentiality to the holder of the private key, but it does **not** authenticate the sender. Anyone with the public key can create a valid envelope. If sender identity or authorization matters, add a separately reviewed digital-signature scheme and authenticate the envelope/signature binding, or use an established authenticated protocol.

## Envelope and limitations

The current version uses a fixed format beginning with `ANAPQ`, version `1`, and algorithm identifier `1`. It contains authenticated length fields, a 32-byte HKDF salt, a 12-byte AES-GCM nonce, an ML-KEM-768 ciphertext, the ciphertext payload, and a 16-byte GCM tag. Malformed sizes, unsupported versions/algorithms, truncated data, trailing data, wrong keys, and authentication failures are rejected.

The maximum plaintext is 16 MiB. Ciphertext expands by the ML-KEM encapsulation plus envelope metadata and a 16-byte tag. The format does not provide compression, deduplication protection, replay protection, key rotation, sender authentication, secure deletion, or metadata confidentiality beyond the payload encryption. Callers should treat envelope bytes as attacker-controlled input and handle `FormatException`, `ArgumentOutOfRangeException`, and `CryptographicException` without exposing sensitive details.

## Local validation

From the repository root:

```bash
~/.dotnet/dotnet run --project tests/AnanasGroup.PostQuantum.Tests/AnanasGroup.PostQuantum.Tests.csproj --no-restore
~/.dotnet/dotnet build --no-restore
~/.dotnet/dotnet pack src/AnanasGroup.PostQuantum/AnanasGroup.PostQuantum.csproj --no-restore -o artifacts
```

The test project is a dependency-free offline test harness, so `dotnet run` executes the checks directly. These commands are intended to use the already-cached SDK and BouncyCastle package only.
