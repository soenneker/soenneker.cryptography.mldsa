[![](https://img.shields.io/nuget/v/soenneker.cryptography.mldsa.svg?style=for-the-badge)](https://www.nuget.org/packages/soenneker.cryptography.mldsa/)
[![](https://img.shields.io/github/actions/workflow/status/soenneker/soenneker.cryptography.mldsa/build-and-test.yml?style=for-the-badge)](https://github.com/soenneker/soenneker.cryptography.mldsa/actions/workflows/build-and-test.yml)
[![](https://img.shields.io/nuget/dt/soenneker.cryptography.mldsa.svg?style=for-the-badge)](https://www.nuget.org/packages/soenneker.cryptography.mldsa/)
[![](https://img.shields.io/github/actions/workflow/status/soenneker/soenneker.cryptography.mldsa/codeql.yml?style=for-the-badge)](https://github.com/soenneker/soenneker.cryptography.mldsa/actions/workflows/codeql.yml)

# ![](https://user-images.githubusercontent.com/4441470/224455560-91ed3ee7-f510-4041-a8d2-3fc093025112.png) Soenneker.Cryptography.MLDsa
### ML-DSA digital signatures using the native .NET cryptography provider.

## Installation

```
dotnet add package Soenneker.Cryptography.MLDsa
```

## Signing and verification

The library targets .NET 10 and supports ML-DSA-44, ML-DSA-65, and ML-DSA-87. Choose the parameter set required by your protocol. Check native support at application startup on each deployment target. On Linux the .NET provider requires OpenSSL 3.5 or later.

```csharp
using System;
using System.Security.Cryptography;
using Soenneker.Cryptography.MLDsa;

if (!MLDsaUtil.IsSupported)
    throw new PlatformNotSupportedException("This host requires a native ML-DSA provider.");

var algorithm = MLDsaAlgorithm.MLDsa65;
using var signingKey = MLDsa.GenerateKey(algorithm);
var message = "payment approved"u8;
var context = "payments/approval/v1"u8;
string signature = MLDsaUtil.SignBase64(signingKey, message, context);

// Provision this public key to the verifier through a trusted channel.
string publicKey = Convert.ToBase64String(signingKey.ExportMLDsaPublicKey());
bool valid = MLDsaUtil.VerifyBase64(algorithm, publicKey, message, signature, context);
```

- **Key ownership.** Generate a key once for its intended lifetime. Signing accepts an existing .NET private key handle. The caller disposes the handle. A verifier can import a trusted raw public key with `MLDsa.ImportMLDsaPublicKey` and reuse the handle with `MLDsaUtil.Verify`.
- **Wire format.** Signatures are detached pure ML-DSA signatures. The Base64 overload accepts standard padded Base64 for the raw public key and signature. Pass the original message bytes, including for empty or binary messages.
- **Context.** Both sides must use identical context bytes (0–255 bytes). Omit the context on both sides for protocols that use the empty context.
- **Failure handling.** A signature mismatch or a malformed transport length or encoding returns `false`. Invalid programming arguments, unavailable native providers, disposed handles, and operational cryptography errors can throw. Obtain the expected algorithm and verification key from trusted configuration.

See [.NET platform support](https://learn.microsoft.com/dotnet/standard/security/cross-platform-cryptography#ml-dsa) and [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204).
