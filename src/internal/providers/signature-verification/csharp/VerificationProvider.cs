using System;
using System.Security.Cryptography;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.EC;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;

namespace Abc.Cryptography.Internal.SignatureVerification;

internal static class VerificationProvider
{
    private static readonly BigInteger Exponent = BigInteger.ValueOf(65537);
    private static readonly byte[] PublicExponentBytes = [0x01, 0x00, 0x01];
    private static readonly ECDomainParameters P256 = Domain("secp256r1");
    private static readonly ECDomainParameters P384 = Domain("secp384r1");
    private static readonly ECDomainParameters P521 = Domain("secp521r1");
    private static readonly ECDomainParameters Secp256k1 = Domain("secp256k1");
    private static readonly byte[] Sha256DigestInfo = Convert.FromHexString("3031300d060960864801650304020105000420");
    private static readonly byte[] Sha384DigestInfo = Convert.FromHexString("3041300d060960864801650304020205000430");
    private static readonly byte[] Sha512DigestInfo = Convert.FromHexString("3051300d060960864801650304020305000440");

    private enum Hash { Sha256, Sha384, Sha512 }
    private enum Scheme { Pkcs1, Pss, Ecdsa }
    private readonly record struct Profile(Scheme Scheme, Hash Hash, int Width, ECDomainParameters? Domain = null);

    private static readonly Profile[] Profiles =
    [
        new(Scheme.Pkcs1, Hash.Sha256, 256),
        new(Scheme.Pkcs1, Hash.Sha384, 256),
        new(Scheme.Pkcs1, Hash.Sha512, 256),
        new(Scheme.Pss, Hash.Sha256, 256),
        new(Scheme.Pss, Hash.Sha384, 256),
        new(Scheme.Pss, Hash.Sha512, 256),
        new(Scheme.Pkcs1, Hash.Sha256, 384),
        new(Scheme.Pkcs1, Hash.Sha384, 384),
        new(Scheme.Pkcs1, Hash.Sha512, 384),
        new(Scheme.Pss, Hash.Sha256, 384),
        new(Scheme.Pss, Hash.Sha384, 384),
        new(Scheme.Pss, Hash.Sha512, 384),
        new(Scheme.Pkcs1, Hash.Sha256, 512),
        new(Scheme.Pss, Hash.Sha512, 512),
        new(Scheme.Ecdsa, Hash.Sha256, 48, P384),
        new(Scheme.Ecdsa, Hash.Sha384, 48, P384),
        new(Scheme.Ecdsa, Hash.Sha512, 48, P384),
        new(Scheme.Ecdsa, Hash.Sha512, 66, P521),
        new(Scheme.Ecdsa, Hash.Sha256, 32, Secp256k1),
        new(Scheme.Ecdsa, Hash.Sha384, 32, P256),
    ];

    internal static bool Verify(int id, ReadOnlySpan<byte> key, ReadOnlySpan<byte> message,
                                ReadOnlySpan<byte> signature)
    {
        if (id < 1 || id > Profiles.Length) return false;
        var profile = Profiles[id - 1];
        try
        {
            if (profile.Scheme == Scheme.Ecdsa)
                return VerifyEc(profile, key, message, signature);
            if (key.Length != profile.Width || signature.Length != profile.Width
                || (key[0] & 0x80) == 0 || (key[^1] & 1) == 0)
                return false;

            if (signature.SequenceCompareTo(key) >= 0) return false;
            return profile.Scheme == Scheme.Pss
                ? VerifyPss(profile.Hash, key, message, signature)
                : VerifyPkcs1(profile, new BigInteger(1, key), new BigInteger(1, signature), message);
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (CryptoException)
        {
            return false;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static bool VerifyPkcs1(Profile profile, BigInteger modulus, BigInteger signature,
                                    ReadOnlySpan<byte> message)
    {
        // RFC 8017 requires the complete DER DigestInfo, including the NULL parameters.
        byte[] digest = HashMessage(profile.Hash, message);
        byte[] digestInfo = profile.Hash switch
        {
            Hash.Sha256 => Sha256DigestInfo,
            Hash.Sha384 => Sha384DigestInfo,
            Hash.Sha512 => Sha512DigestInfo,
            _ => throw new ArgumentOutOfRangeException(nameof(profile)),
        };
        Span<byte> encoded = stackalloc byte[profile.Width];
        int digestStart = encoded.Length - digest.Length - digestInfo.Length;
        encoded[0] = 0;
        encoded[1] = 1;
        encoded[2..(digestStart - 1)].Fill(0xff);
        encoded[digestStart - 1] = 0;
        digestInfo.CopyTo(encoded[digestStart..]);
        digest.CopyTo(encoded[(digestStart + digestInfo.Length)..]);
        // At the fixed modulus width, integer equality is equivalent to equality of I2OSP outputs.
        return signature.ModPow(Exponent, modulus).Equals(new BigInteger(1, encoded));
    }

    private static bool VerifyPss(Hash hash, ReadOnlySpan<byte> modulus, ReadOnlySpan<byte> message,
                                  ReadOnlySpan<byte> signature)
    {
        using var rsa = RSA.Create(new RSAParameters { Modulus = modulus.ToArray(), Exponent = PublicExponentBytes });
        var digest = hash switch
        {
            Hash.Sha256 => HashAlgorithmName.SHA256,
            Hash.Sha384 => HashAlgorithmName.SHA384,
            Hash.Sha512 => HashAlgorithmName.SHA512,
            _ => throw new ArgumentOutOfRangeException(nameof(hash)),
        };
        return rsa.VerifyData(message, signature, digest, RSASignaturePadding.Pss);
    }

    private static bool VerifyEc(Profile profile, ReadOnlySpan<byte> key, ReadOnlySpan<byte> message,
                                 ReadOnlySpan<byte> signature)
    {
        int width = profile.Width;
        if (key.Length != 1 + 2 * width || key[0] != 4 || signature.Length != 2 * width)
            return false;
        var domain = profile.Domain!;
        var point = domain.Curve.DecodePoint(key.ToArray());
        var signer = new ECDsaSigner();
        signer.Init(false, new ECPublicKeyParameters(point, domain));
        return signer.VerifySignature(HashMessage(profile.Hash, message),
            new BigInteger(1, signature[..width]), new BigInteger(1, signature[width..]));
    }

    private static ECDomainParameters Domain(string name)
    {
        X9ECParameters named = CustomNamedCurves.GetByName(name);
        return new ECDomainParameters(named.Curve, named.G, named.N, named.H);
    }

    private static IDigest CreateDigest(Hash hash) => hash switch
    {
        Hash.Sha256 => new Sha256Digest(),
        Hash.Sha384 => new Sha384Digest(),
        Hash.Sha512 => new Sha512Digest(),
        _ => throw new ArgumentOutOfRangeException(nameof(hash)),
    };

    private static byte[] HashMessage(Hash hash, ReadOnlySpan<byte> message)
    {
        var digest = CreateDigest(hash);
        var result = new byte[digest.GetDigestSize()];
        digest.BlockUpdate(message);
        digest.DoFinal(result, 0);
        return result;
    }
}
