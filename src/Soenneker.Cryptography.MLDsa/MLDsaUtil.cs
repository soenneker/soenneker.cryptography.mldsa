using System;
using System.Buffers;
using System.Security.Cryptography;
using NativeKey = System.Security.Cryptography.MLDsa;

namespace Soenneker.Cryptography.MLDsa;

/// <summary>Creates and verifies detached, pure ML-DSA signatures using the platform cryptography provider.</summary>
/// <remarks>Use the exact message bytes and the same context on both sides. Contexts may contain up to 255 bytes.
/// Callers own any key handle they supply. Provider failures propagate to the caller.</remarks>
public static class MLDsaUtil
{
    /// <summary>Gets whether the platform has a native ML-DSA provider.</summary>
    public static bool IsSupported => NativeKey.IsSupported;

    /// <summary>Signs a message using a caller-owned private key and returns the detached signature.</summary>
    public static byte[] Sign(NativeKey privateKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context = default)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        var signature = new byte[privateKey.Algorithm.SignatureSizeInBytes];
        privateKey.SignData(message, signature, context);
        return signature;
    }

    /// <summary>Signs the message and returns a standard padded Base64 signature.</summary>
    public static string SignBase64(NativeKey privateKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context = default)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        int size = privateKey.Algorithm.SignatureSizeInBytes;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(size);
        try
        {
            Span<byte> signature = buffer.AsSpan(0, size);
            privateKey.SignData(message, signature, context);
            return Convert.ToBase64String(signature);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    /// <summary>Verifies a detached signature using an existing key handle. Returns false for a mismatch or an incorrect signature length.</summary>
    public static bool Verify(NativeKey publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(context.Length, 255, nameof(context));
        return signature.Length == publicKey.Algorithm.SignatureSizeInBytes && publicKey.VerifyData(message, signature, context);
    }

    /// <summary>Verifies a detached signature against a raw FIPS 204 public key and an explicitly selected parameter set.</summary>
    /// <returns>False for incorrect key or signature lengths, or if verification fails.</returns>
    public static bool Verify(MLDsaAlgorithm algorithm, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message,
                              ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(context.Length, 255, nameof(context));
        if (publicKey.Length != algorithm.PublicKeySizeInBytes || signature.Length != algorithm.SignatureSizeInBytes)
            return false;

        using NativeKey key = NativeKey.ImportMLDsaPublicKey(algorithm, publicKey);
        return key.VerifyData(message, signature, context);
    }

    /// <summary>Verifies a Base64-encoded raw public key and detached signature against the original message bytes.</summary>
    /// <remarks>Expects standard padded Base64 without whitespace. Malformed encodings and mismatches return false.
    /// The caller must select the expected parameter set and obtain the public key from a trusted source.</remarks>
    public static bool VerifyBase64(MLDsaAlgorithm algorithm, ReadOnlySpan<char> publicKeyBase64, ReadOnlySpan<byte> message,
                                    ReadOnlySpan<char> signatureBase64, ReadOnlySpan<byte> context = default)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(context.Length, 255, nameof(context));

        int keySize = algorithm.PublicKeySizeInBytes;
        int signatureSize = algorithm.SignatureSizeInBytes;
        if (publicKeyBase64.Length != ((keySize + 2) / 3) * 4 || signatureBase64.Length != ((signatureSize + 2) / 3) * 4)
            return false;

        byte[] buffer = ArrayPool<byte>.Shared.Rent(keySize + signatureSize);
        try
        {
            Span<byte> publicKey = buffer.AsSpan(0, keySize);
            Span<byte> signature = buffer.AsSpan(keySize, signatureSize);
            return Convert.TryFromBase64Chars(publicKeyBase64, publicKey, out int keyBytes) && keyBytes == keySize
                && Convert.TryFromBase64Chars(signatureBase64, signature, out int signatureBytes) && signatureBytes == signatureSize
                && Verify(algorithm, publicKey, message, signature, context);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }
}
