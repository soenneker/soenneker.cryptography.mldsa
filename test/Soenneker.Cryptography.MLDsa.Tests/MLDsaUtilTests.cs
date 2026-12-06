using System;
using System.IO;
using System.Threading.Tasks;
using System.Security.Cryptography;
using NativeKey = System.Security.Cryptography.MLDsa;

namespace Soenneker.Cryptography.MLDsa.Tests;

public sealed class MLDsaUtilTests
{
    [Test]
    [Arguments(44)]
    [Arguments(65)]
    [Arguments(87)]
    public async Task SignsAndVerifiesAcrossNativeAndEncodedApis(int parameterSet)
    {
        MLDsaAlgorithm algorithm = parameterSet switch
        {
            44 => MLDsaAlgorithm.MLDsa44,
            65 => MLDsaAlgorithm.MLDsa65,
            87 => MLDsaAlgorithm.MLDsa87,
            _ => throw new ArgumentOutOfRangeException(nameof(parameterSet))
        };

        using NativeKey signer = NativeKey.GenerateKey(algorithm);
        byte[] publicKey = signer.ExportMLDsaPublicKey();
        using NativeKey verifier = NativeKey.ImportMLDsaPublicKey(algorithm, publicKey);
        using NativeKey otherKey = NativeKey.GenerateKey(algorithm);
        byte[] message = [0, 255, 128, 0];
        byte[] context = new byte[255];
        byte[] signed = MLDsaUtil.Sign(signer, message, context);
        await Assert.That(verifier.VerifyData(message, signed, context)).IsTrue();
        await Assert.That(MLDsaUtil.Verify(otherKey, message, signed, context)).IsFalse();
        await Assert.That(MLDsaUtil.Verify(algorithm, publicKey, message, signed, context)).IsTrue();
        await Assert.That(MLDsaUtil.Verify(verifier, message, signed, "different"u8)).IsFalse();
        await Assert.That(MLDsaUtil.Verify(verifier, "modified"u8, signed, context)).IsFalse();

        signed[0] ^= 1;
        await Assert.That(MLDsaUtil.Verify(verifier, message, signed, context)).IsFalse();

        string keyText = Convert.ToBase64String(publicKey);
        string signatureText = MLDsaUtil.SignBase64(signer, [], context);
        await Assert.That(MLDsaUtil.VerifyBase64(algorithm, keyText, [], signatureText, context)).IsTrue();
        await Assert.That(MLDsaUtil.VerifyBase64(algorithm, keyText, [], "!" + signatureText[1..], context)).IsFalse();
        await Assert.That(MLDsaUtil.VerifyBase64(algorithm, keyText + " ", [], signatureText, context)).IsFalse();
        await Assert.That(MLDsaUtil.VerifyBase64(algorithm, "!" + keyText[1..], [], signatureText, context)).IsFalse();
    }

    [Test]
    public async Task RejectsMalformedInputBeforeImport()
    {
        MLDsaAlgorithm algorithm = MLDsaAlgorithm.MLDsa65;
        await Assert.That(MLDsaUtil.Verify(algorithm, [], [], [])).IsFalse();
        await Assert.That(MLDsaUtil.Verify(algorithm, new byte[algorithm.PublicKeySizeInBytes], [], [])).IsFalse();
        await Assert.That(() => MLDsaUtil.Verify(algorithm, [], [], [], new byte[256])).Throws<ArgumentOutOfRangeException>();
        await Assert.That(() => MLDsaUtil.VerifyBase64(algorithm, "", [], "", new byte[256])).Throws<ArgumentOutOfRangeException>();
    }

    [Test]
    public async Task VerifiesOpenSslSignature()
    {
        string vectors = Path.Combine(AppContext.BaseDirectory, "Vectors");
        using NativeKey key = NativeKey.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa65, await File.ReadAllBytesAsync(Path.Combine(vectors, "openssl-65.pub")));
        byte[] signature = await File.ReadAllBytesAsync(Path.Combine(vectors, "openssl-65.sig"));
        await Assert.That(MLDsaUtil.Verify(key, "ML-DSA interoperability"u8, signature, "interop"u8)).IsTrue();
        await Assert.That(MLDsaUtil.Verify(key, "ML-DSA interoperability"u8, signature)).IsFalse();
        await Assert.That(MLDsaUtil.Verify(key, [], [])).IsFalse();
        await Assert.That(() => MLDsaUtil.Sign(key, [])).Throws<CryptographicException>();
    }
}
