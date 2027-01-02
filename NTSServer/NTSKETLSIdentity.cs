/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of NTSServer <https://github.com/OpenChargingCloud/NTSServer>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#region Usings

using System.Net;
using System.Text;
using System.Security.Cryptography;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography.X509Certificates;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;

using BCX509Certificate = Org.BouncyCastle.X509.X509Certificate;

using cloud.charging.open.protocols.WWCP.Node;

#endregion

namespace cloud.charging.open.NTSServer
{

    /// <summary>
    /// The certificate NTS-KE over TLS 1.3 and NTP over TLS show, with its
    /// intermediate chain and its private key, in the form Norn's TLS stack
    /// takes them.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Either read directly from configured PEM file(s) - certbot's
    /// fullchain.pem and privkey.pem, say (--ntske-cert / --ntske-key, or
    /// "tls" of the "ntsServer" section) -, or a TLS server identity of the
    /// node's certificate store - put in on the Server identities page or with
    /// --import-certificate tlsServerIdentity=&lt;file&gt; -, or, where
    /// neither is given, one made here once and kept: self-signed, which a
    /// client has to be told to trust, by its fingerprint or as a root of its
    /// own.
    /// </para>
    /// <para>
    /// Kept rather than made at every start, and that is the point of having
    /// one at all: a client that pinned it would otherwise lose this server at
    /// the next start. Norn, given none, makes a new one for every connection,
    /// which no client can pin.
    /// </para>
    /// <para>
    /// Supported keys are ECDSA (P-256, P-384, P-521), Ed25519, Ed448 and RSA,
    /// matching what Norn's TLS 1.3 and NTP-over-TLS listeners can present.
    /// </para>
    /// </remarks>
    /// <param name="Certificate">The leaf certificate, as Norn takes it.</param>
    /// <param name="PrivateKey">Its private key, as Norn takes it.</param>
    /// <param name="Chain">The intermediate CA certificates presented after the leaf, from its issuer upwards.</param>
    /// <param name="Subject">Whom it is made out to.</param>
    /// <param name="Names">The names and addresses it is valid for.</param>
    /// <param name="Fingerprint">The SHA-256 fingerprint of the leaf certificate, as a client pins it.</param>
    /// <param name="NotAfter">Until when it is valid.</param>
    /// <param name="Source">Where it came from, as a sentence says it.</param>
    /// <param name="IsSelfSigned">Whether it was made here.</param>
    public sealed record NTSKETLSIdentity(BCX509Certificate                 Certificate,
                                          AsymmetricKeyParameter            PrivateKey,
                                          IReadOnlyList<BCX509Certificate>  Chain,
                                          String                            Subject,
                                          IReadOnlyList<String>             Names,
                                          String                            Fingerprint,
                                          DateTimeOffset                    NotAfter,
                                          String                            Source,
                                          Boolean                           IsSelfSigned)
    {

        #region CertificatePEM

        /// <summary>
        /// The leaf certificate (and any intermediate CA certificates presented
        /// with it), in PEM, as a client is told to trust it - chrony's
        /// ntstrustedcerts - and never the private key with it.
        /// </summary>
        public String CertificatePEM
        {
            get
            {

                var builder = new StringBuilder();

                builder.Append(PemEncoding.WriteString("CERTIFICATE", Certificate.GetEncoded())).Append('\n');

                foreach (var intermediate in Chain)
                    builder.Append(PemEncoding.WriteString("CERTIFICATE", intermediate.GetEncoded())).Append('\n');

                return builder.ToString();

            }
        }

        /// <summary>
        /// Export this TLS server identity (leaf certificate + private key) as a
        /// .NET <see cref="X509Certificate2"/> suitable for Hermod's TLS HTTP server
        /// (used when <c>ntsServer.tsa.tls</c> is switched on).
        /// </summary>
        public X509Certificate2 ToX509Certificate2()
        {

            var certPem = PemEncoding.WriteString("CERTIFICATE", Certificate.GetEncoded());
            var keyDer  = PrivateKeyInfoFactory.CreatePrivateKeyInfo(PrivateKey).GetDerEncoded();
            var keyPem  = PemEncoding.WriteString("PRIVATE KEY", keyDer);

            using var ephemeral = X509Certificate2.CreateFromPem(certPem, keyPem);

            // Round-trip through PKCS#12 so Schannel on Windows can use the private key
            // inside SslStream without "No credentials are available in the security package".
            var pfx = ephemeral.Export(X509ContentType.Pkcs12);
            return X509CertificateLoader.LoadPkcs12(pfx, password: null, X509KeyStorageFlags.Exportable);

        }

        #endregion

        #region SameChainAs(Other)

        /// <summary>
        /// Whether this identity presents the exact same leaf certificate and
        /// ordered intermediate CA chain as <paramref name="Other"/>.
        /// </summary>
        public Boolean SameChainAs(NTSKETLSIdentity? Other)
        {

            if (Other is null ||
                !String.Equals(Fingerprint, Other.Fingerprint, StringComparison.Ordinal) ||
                Chain.Count != Other.Chain.Count)
            {
                return false;
            }

            for (var i = 0; i < Chain.Count; i++)
                if (!Chain[i].GetEncoded().AsSpan().SequenceEqual(Other.Chain[i].GetEncoded()))
                    return false;

            return true;

        }

        #endregion

        #region Data

        /// <summary>
        /// The file the self-signed identity is kept in, beside the master keys.
        /// </summary>
        public const           String    SelfSignedFileName  = "ntske-tls.pem";

        /// <summary>
        /// How long a self-signed identity is made for.
        /// </summary>
        public static readonly TimeSpan  SelfSignedLifetime  = TimeSpan.FromDays(3 * 365);

        /// <summary>
        /// How long before it ends one is made anew.
        /// </summary>
        public static readonly TimeSpan  RenewBefore         = TimeSpan.FromDays(30);

        #endregion


        #region (internal static) ReadSharedBytes(FilePath)

        /// <summary>
        /// Read a file another program may write or delete at any time.
        /// </summary>
        /// <remarks>
        /// File.ReadAllBytes(...) shares a file for reading only. On Windows that
        /// turns away an ACME client that renews the certificate in the very moment
        /// it is looked at. What is read here may therefore be half written: such a
        /// file is refused or, at the latest, read again at the next check, as its
        /// digest has changed by then. Moving another file over this one is still
        /// refused by Windows while it is read, whatever is shared: the file is
        /// therefore closed as soon as its content is known.
        /// </remarks>
        internal static Byte[] ReadSharedBytes(String FilePath)
        {

            using var file    = new FileStream(
                                    FilePath,
                                    FileMode.Open,
                                    FileAccess.Read,
                                    FileShare.ReadWrite | FileShare.Delete
                                );

            using var content = new MemoryStream();

            file.CopyTo(content);

            return content.ToArray();

        }

        #endregion

        #region (static) TryFromFile(FilePath, Source, out Identity, out Error)

        /// <summary>
        /// Read a TLS server identity - its leaf certificate, its private key
        /// (ECDSA P-256/P-384/P-521, Ed25519, Ed448 or RSA) and any intermediate
        /// CA certificates stored alongside it - from a PKCS#12 or PEM file in
        /// the certificate store.
        /// </summary>
        public static Boolean TryFromFile(String                                      FilePath,
                                          String                                      Source,
                                          [NotNullWhen(true)]  out NTSKETLSIdentity?  Identity,
                                          [NotNullWhen(false)] out String?            Error)
        {

            Identity = null;

            Byte[] content;

            try
            {
                content = ReadSharedBytes(FilePath);
            }
            catch (Exception e)
            {
                Error = $"its file could not be read: {e.Message}";
                return false;
            }

            if (content.Length == 0)
            {
                Error = "its file is empty";
                return false;
            }

            // PEM starts with printable text ("-----BEGIN ..."); PKCS#12 is ASN.1 DER (0x30).
            if (LooksLikePem(content))
                return TryFromPem(Encoding.UTF8.GetString(content), Source, IsSelfSigned: false, out Identity, out Error);

            return TryFromPkcs12(content, Source, out Identity, out Error);

        }

        #endregion

        #region (static) TryFromFiles(CertificatePath, KeyPath, out Identity, out Error, out Digest)

        /// <summary>
        /// Read a TLS server identity from one combined PEM (or unencrypted
        /// PKCS#12) file, or from a certificate-chain PEM file paired with a
        /// separate private-key PEM file (such as certbot's fullchain.pem and
        /// privkey.pem).
        /// </summary>
        public static Boolean TryFromFiles(String                                      CertificatePath,
                                           String?                                     KeyPath,
                                           [NotNullWhen(true)]  out NTSKETLSIdentity?  Identity,
                                           [NotNullWhen(false)] out String?            Error)

            => TryFromFiles(CertificatePath, KeyPath, out Identity, out Error, out _);

        /// <summary>
        /// Read a TLS server identity from configured file path(s), returning
        /// the SHA-256 content digest of the raw file bytes alongside it so
        /// renewals can be detected by content rather than by file timestamps.
        /// </summary>
        public static Boolean TryFromFiles(String                                      CertificatePath,
                                           String?                                     KeyPath,
                                           [NotNullWhen(true)]  out NTSKETLSIdentity?  Identity,
                                           [NotNullWhen(false)] out String?            Error,
                                           out String?                                 Digest)
        {

            Identity  = null;
            Digest    = null;

            Byte[]  certBytes;
            Byte[]? keyBytes = null;

            try
            {
                certBytes = ReadSharedBytes(CertificatePath);
            }
            catch (Exception e)
            {
                Error = $"'{CertificatePath}' could not be read: {e.Message}";
                return false;
            }

            if (KeyPath is not null)
            {
                try
                {
                    keyBytes = ReadSharedBytes(KeyPath);
                }
                catch (Exception e)
                {
                    Error = $"'{KeyPath}' could not be read: {e.Message}";
                    return false;
                }
            }

            Digest = DigestOf(certBytes, keyBytes);

            return TryFromOctets(certBytes, keyBytes, CertificatePath, KeyPath, out Identity, out Error);

        }

        /// <summary>
        /// Parse a TLS server identity from the already-read octets of a
        /// certificate file and an optional separate private-key file.
        /// </summary>
        public static Boolean TryFromOctets(Byte[]                                      CertificateContent,
                                            Byte[]?                                     KeyContent,
                                            String                                      CertificatePath,
                                            String?                                     KeyPath,
                                            [NotNullWhen(true)]  out NTSKETLSIdentity?  Identity,
                                            [NotNullWhen(false)] out String?            Error)
        {

            Identity = null;

            if (CertificateContent.Length == 0)
            {
                Error = $"'{CertificatePath}' is empty";
                return false;
            }

            var source = KeyPath is not null
                             ? $"'{CertificatePath}' and '{KeyPath}'"
                             : $"'{CertificatePath}'";

            if (KeyContent is null)
            {

                if (LooksLikePem(CertificateContent))
                    return TryFromPem(Encoding.UTF8.GetString(CertificateContent), source, IsSelfSigned: false, out Identity, out Error);

                return TryFromPkcs12(CertificateContent, source, out Identity, out Error);

            }

            if (KeyContent.Length == 0)
            {
                Error = $"'{KeyPath}' is empty";
                return false;
            }

            if (!LooksLikePem(CertificateContent))
            {
                Error = $"'{CertificatePath}' is not a PEM certificate file";
                return false;
            }

            if (!LooksLikePem(KeyContent))
            {
                Error = $"'{KeyPath}' is not a PEM private-key file";
                return false;
            }

            return TryFromSeparatePem(Encoding.UTF8.GetString(CertificateContent),
                                      Encoding.UTF8.GetString(KeyContent),
                                      CertificatePath,
                                      KeyPath!,
                                      source,
                                      out Identity,
                                      out Error);

        }

        /// <summary>
        /// Length-framed SHA-256 over the certificate file octets and optional
        /// private-key file octets.
        /// </summary>
        public static String DigestOf(ReadOnlySpan<Byte>  CertificateContent,
                                      ReadOnlySpan<Byte>  KeyContent)
        {

            using var sha   = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            Span<Byte> len  = stackalloc Byte[8];

            System.Buffers.Binary.BinaryPrimitives.WriteInt64LittleEndian(len, CertificateContent.Length);
            sha.AppendData(len);
            sha.AppendData(CertificateContent);

            System.Buffers.Binary.BinaryPrimitives.WriteInt64LittleEndian(len, KeyContent.Length);
            sha.AppendData(len);
            sha.AppendData(KeyContent);

            return Convert.ToHexString(sha.GetHashAndReset());

        }

        #endregion

        #region (static) TryFrom(Certificate, Source, out Identity, out Error)

        /// <summary>
        /// The identity of a certificate with its private key, as .NET has it,
        /// plus any intermediate CA certificates that travel with it.
        /// </summary>
        public static Boolean TryFrom(X509Certificate2                            Certificate,
                                      String                                      Source,
                                      [NotNullWhen(true)]  out NTSKETLSIdentity?  Identity,
                                      [NotNullWhen(false)] out String?            Error,
                                      IEnumerable<X509Certificate2>?              Intermediates  = null)
        {

            Identity = null;

            if (!Certificate.HasPrivateKey)
            {
                Error = "it has no private key";
                return false;
            }

            Byte[]? pkcs8 = null;

            try
            {

                using var ecdsa = Certificate.GetECDsaPrivateKey();
                if (ecdsa is not null)
                    pkcs8 = ecdsa.ExportPkcs8PrivateKey();

                if (pkcs8 is null)
                {
                    using var rsa = Certificate.GetRSAPrivateKey();
                    if (rsa is not null)
                        pkcs8 = rsa.ExportPkcs8PrivateKey();
                }

            }
            catch (CryptographicException e)
            {
                Error = $"its private key cannot be read out to hand it to the TLS stack: {e.Message}";
                return false;
            }

            if (pkcs8 is null)
            {
                Error = $"its key is {Certificate.PublicKey.Oid.FriendlyName ?? Certificate.PublicKey.Oid.Value}, which could not be exported from X509Certificate2";
                return false;
            }

            AsymmetricKeyParameter bcKey;

            try
            {
                bcKey = PrivateKeyFactory.CreateKey(pkcs8);
            }
            catch (Exception e)
            {
                Error = $"its private key could not be read: {e.Message}";
                return false;
            }

            var parser         = new Org.BouncyCastle.X509.X509CertificateParser();
            var bcLeaf         = parser.ReadCertificate(Certificate.RawData);
            var bcChain        = (Intermediates ?? []).Select(cert => parser.ReadCertificate(cert.RawData)).ToArray();

            return TryBuild(bcLeaf, Certificate, bcKey, bcChain, Source, IsSelfSigned: false, out Identity, out Error);

        }

        #endregion

        #region (private static) TryFromPkcs12 / TryFromPem / TryBuild

        private static Boolean LooksLikePem(ReadOnlySpan<Byte> Content)
        {

            var text = Encoding.ASCII.GetString(Content[..Math.Min(Content.Length, 256)]);

            return text.Contains("-----BEGIN ", StringComparison.Ordinal);

        }

        private static Boolean TryFromPkcs12(Byte[]                                      Content,
                                             String                                      Source,
                                             [NotNullWhen(true)]  out NTSKETLSIdentity?  Identity,
                                             [NotNullWhen(false)] out String?            Error)
        {

            Identity = null;

            try
            {

                var store = new Pkcs12StoreBuilder().Build();

                using (var stream = new MemoryStream(Content, writable: false))
                    store.Load(stream, []);

                var keyAlias = store.Aliases.FirstOrDefault(store.IsKeyEntry);

                if (keyAlias is null)
                {
                    Error = "it has no private key";
                    return false;
                }

                var keyEntry  = store.GetKey(keyAlias);
                var leafEntry = store.GetCertificate(keyAlias);

                if (keyEntry?.Key is null || !keyEntry.Key.IsPrivate)
                {
                    Error = "it has no private key";
                    return false;
                }

                var allCerts = new List<BCX509Certificate>();

                if (store.GetCertificateChain(keyAlias) is { Length: > 0 } chainEntries)
                    allCerts.AddRange(chainEntries.Select(entry => entry.Certificate));

                foreach (var alias in store.Aliases)
                    if (store.GetCertificate(alias)?.Certificate is BCX509Certificate cert &&
                        !allCerts.Any(known => known.GetEncoded().AsSpan().SequenceEqual(cert.GetEncoded())))
                    {
                        allCerts.Add(cert);
                    }

                var bcLeaf = leafEntry?.Certificate
                                 ?? allCerts.FirstOrDefault(cert => PublicKeyMatches(cert, keyEntry.Key))
                                 ?? allCerts.FirstOrDefault();

                if (bcLeaf is null)
                {
                    Error = "it holds no certificate";
                    return false;
                }

                using var dotNetLeaf = X509CertificateLoader.LoadCertificate(bcLeaf.GetEncoded());

                return TryBuild(bcLeaf, dotNetLeaf, keyEntry.Key, allCerts, Source, IsSelfSigned: false, out Identity, out Error);

            }
            catch (Exception e)
            {
                Error = $"its PKCS#12 container could not be read: {e.Message}";
                return false;
            }

        }

        private static Boolean TryFromPem(String                                      Pem,
                                          String                                      Source,
                                          Boolean                                     IsSelfSigned,
                                          [NotNullWhen(true)]  out NTSKETLSIdentity?  Identity,
                                          [NotNullWhen(false)] out String?            Error)
        {

            Identity = null;

            try
            {

                var certificates  = new List<BCX509Certificate>();
                AsymmetricKeyParameter? privateKey = null;

                using (var reader = new StringReader(Pem))
                {

                    var pemReader = new PemReader(reader);

                    while (pemReader.ReadObject() is Object item)
                    {
                        switch (item)
                        {

                            case BCX509Certificate cert:
                                certificates.Add(cert);
                                break;

                            case AsymmetricCipherKeyPair pair when pair.Private is not null:
                                privateKey ??= pair.Private;
                                break;

                            case AsymmetricKeyParameter key when key.IsPrivate:
                                privateKey ??= key;
                                break;

                        }
                    }

                }

                // PemReader handles PKCS#8 and traditional OpenSSL keys; fall back
                // to .NET's PEM import where a key block was not read.
                privateKey ??= TryImportDotNetPrivateKeyFromPem(Pem);

                if (certificates.Count == 0)
                {
                    Error = "it holds no certificate";
                    return false;
                }

                if (privateKey is null)
                {
                    Error = "it has no private key";
                    return false;
                }

                var bcLeaf = certificates.FirstOrDefault(cert => PublicKeyMatches(cert, privateKey))
                                 ?? certificates[0];

                using var dotNetLeaf = X509CertificateLoader.LoadCertificate(bcLeaf.GetEncoded());

                return TryBuild(bcLeaf, dotNetLeaf, privateKey, certificates, Source, IsSelfSigned, out Identity, out Error);

            }
            catch (Exception e)
            {
                Error = $"its PEM content could not be read: {e.Message}";
                return false;
            }

        }

        private static Boolean TryFromSeparatePem(String                                      CertificatePem,
                                                  String                                      KeyPem,
                                                  String                                      CertificatePath,
                                                  String                                      KeyPath,
                                                  String                                      Source,
                                                  [NotNullWhen(true)]  out NTSKETLSIdentity?  Identity,
                                                  [NotNullWhen(false)] out String?            Error)
        {

            Identity = null;

            List<BCX509Certificate> certificates;

            try
            {

                certificates = [];

                using var certReader = new StringReader(CertificatePem);
                var       pemReader  = new PemReader(certReader);

                while (pemReader.ReadObject() is Object item)
                    if (item is BCX509Certificate cert)
                        certificates.Add(cert);

            }
            catch (Exception e)
            {
                Error = $"'{CertificatePath}' could not be read as PEM: {e.Message}";
                return false;
            }

            if (certificates.Count == 0)
            {
                Error = $"'{CertificatePath}' holds no certificate";
                return false;
            }

            AsymmetricKeyParameter? privateKey = null;

            try
            {

                using var keyReader = new StringReader(KeyPem);
                var       pemReader = new PemReader(keyReader);

                while (pemReader.ReadObject() is Object item)
                {
                    switch (item)
                    {

                        case AsymmetricCipherKeyPair pair when pair.Private is not null:
                            privateKey ??= pair.Private;
                            break;

                        case AsymmetricKeyParameter key when key.IsPrivate:
                            privateKey ??= key;
                            break;

                    }
                }

            }
            catch (Exception e)
            {
                Error = $"'{KeyPath}' could not be read as PEM: {e.Message}";
                return false;
            }

            privateKey ??= TryImportDotNetPrivateKeyFromPem(KeyPem);

            if (privateKey is null)
            {
                Error = $"'{KeyPath}' holds no private key";
                return false;
            }

            var bcLeaf = certificates.FirstOrDefault(cert => PublicKeyMatches(cert, privateKey))
                             ?? certificates[0];

            using var dotNetLeaf = X509CertificateLoader.LoadCertificate(bcLeaf.GetEncoded());

            return TryBuild(bcLeaf, dotNetLeaf, privateKey, certificates, Source, IsSelfSigned: false, out Identity, out Error);

        }

        private static AsymmetricKeyParameter? TryImportDotNetPrivateKeyFromPem(String Pem)
        {

            try
            {
                using var ecdsa = ECDsa.Create();
                ecdsa.ImportFromPem(Pem);
                return PrivateKeyFactory.CreateKey(ecdsa.ExportPkcs8PrivateKey());
            }
            catch
            { }

            try
            {
                using var rsa = RSA.Create();
                rsa.ImportFromPem(Pem);
                return PrivateKeyFactory.CreateKey(rsa.ExportPkcs8PrivateKey());
            }
            catch
            { }

            return null;

        }

        private static Boolean TryBuild(BCX509Certificate                           Leaf,
                                        X509Certificate2                            DotNetLeaf,
                                        AsymmetricKeyParameter                      PrivateKey,
                                        IEnumerable<BCX509Certificate>              OtherCertificates,
                                        String                                      Source,
                                        Boolean                                     IsSelfSigned,
                                        [NotNullWhen(true)]  out NTSKETLSIdentity?  Identity,
                                        [NotNullWhen(false)] out String?            Error)
        {

            Identity = null;

            if (!IsSupportedPrivateKey(PrivateKey, out Error))
                return false;

            if (!PublicKeyMatches(Leaf, PrivateKey))
            {
                Error = "its private key does not match the certificate's public key";
                return false;
            }

            try
            {

                var chain = OrderIntermediates(Leaf, OtherCertificates);

                Identity  = new NTSKETLSIdentity(
                                Leaf,
                                PrivateKey,
                                chain,
                                DotNetLeaf.Subject,
                                NamesOf(DotNetLeaf),
                                Convert.ToHexString(SHA256.HashData(DotNetLeaf.RawData)),
                                DotNetLeaf.NotAfter.ToUniversalTime(),
                                Source,
                                IsSelfSigned
                            );

                Error = null;
                return true;

            }
            catch (Exception e)
            {
                Error = $"it could not be handed to the TLS stack: {e.Message}";
                return false;
            }

        }

        private static Boolean IsSupportedPrivateKey(AsymmetricKeyParameter            Key,
                                                     [NotNullWhen(false)] out String?  Error)
        {

            Error = null;

            if (!Key.IsPrivate)
            {
                Error = "it is no private key";
                return false;
            }

            switch (Key)
            {

                case ECPrivateKeyParameters ec:
                    if (IsSupportedCurve(ec.Parameters))
                        return true;
                    Error = $"its elliptic curve ({ec.Parameters.Curve.FieldSize}-bit) is not one TLS 1.3 supports (P-256, P-384 or P-521)";
                    return false;

                case RsaKeyParameters rsa:
                    if (rsa.Modulus.BitLength >= 2048)
                        return true;
                    Error = $"its RSA key has {rsa.Modulus.BitLength} bits, and at least 2048 are required";
                    return false;

                case Ed25519PrivateKeyParameters:
                case Ed448PrivateKeyParameters:
                    return true;

                default:
                    Error = $"its key type '{Key.GetType().Name}' is not supported (use ECDSA P-256/P-384/P-521, Ed25519, Ed448 or RSA)";
                    return false;

            }

        }

        private static Boolean IsSupportedCurve(ECDomainParameters Parameters)
        {

            if (Parameters is ECNamedDomainParameters named &&
                (SecObjectIdentifiers.SecP256r1.Equals(named.Name) ||
                 SecObjectIdentifiers.SecP384r1.Equals(named.Name) ||
                 SecObjectIdentifiers.SecP521r1.Equals(named.Name)))
            {
                return true;
            }

            foreach (var oid in (DerObjectIdentifier[]) [ SecObjectIdentifiers.SecP256r1,
                                                          SecObjectIdentifiers.SecP384r1,
                                                          SecObjectIdentifiers.SecP521r1 ])
            {

                var curve = SecNamedCurves.GetByOid(oid);

                if (curve is not null &&
                    Parameters.Curve.Equals(curve.Curve) &&
                    Parameters.G.    Equals(curve.G)     &&
                    Parameters.N.    Equals(curve.N))
                {
                    return true;
                }

            }

            return false;

        }

        private static Boolean PublicKeyMatches(BCX509Certificate       Certificate,
                                                AsymmetricKeyParameter  PrivateKey)
        {

            try
            {

                var certPublic = Certificate.GetPublicKey();

                return (certPublic, PrivateKey) switch {
                    (ECPublicKeyParameters pub, ECPrivateKeyParameters priv)
                        => pub.Parameters.Curve.Equals(priv.Parameters.Curve) &&
                           pub.Q.Equals(priv.Parameters.G.Multiply(priv.D).Normalize()),

                    (RsaKeyParameters pub, RsaKeyParameters priv)
                        => pub.Modulus.Equals(priv.Modulus),

                    (Ed25519PublicKeyParameters pub, Ed25519PrivateKeyParameters priv)
                        => pub.GetEncoded().AsSpan().SequenceEqual(priv.GeneratePublicKey().GetEncoded()),

                    (Ed448PublicKeyParameters pub, Ed448PrivateKeyParameters priv)
                        => pub.GetEncoded().AsSpan().SequenceEqual(priv.GeneratePublicKey().GetEncoded()),

                    _ => false
                };

            }
            catch
            {
                return false;
            }

        }

        /// <summary>
        /// The intermediate CA certificates above the leaf, ordered from the
        /// leaf's issuer upwards, without duplicating the leaf and without a
        /// self-signed root anchor at the top.
        /// </summary>
        private static IReadOnlyList<BCX509Certificate> OrderIntermediates(BCX509Certificate               Leaf,
                                                                           IEnumerable<BCX509Certificate>  Candidates)
        {

            var leafBytes  = Leaf.GetEncoded();
            var remaining  = Candidates.Where(cert => cert is not null && !cert.GetEncoded().AsSpan().SequenceEqual(leafBytes)).
                                        ToList();

            if (remaining.Count == 0)
                return [];

            var ordered    = new List<BCX509Certificate>();
            var current    = Leaf;

            while (!current.SubjectDN.Equivalent(current.IssuerDN) && remaining.Count > 0)
            {

                var issuer = remaining.FirstOrDefault(candidate => candidate.SubjectDN.Equivalent(current.IssuerDN) && VerifiedBy(current, candidate))
                                 ?? remaining.FirstOrDefault(candidate => candidate.SubjectDN.Equivalent(current.IssuerDN));

                if (issuer is null)
                    break;

                remaining.Remove(issuer);

                // A self-signed root anchor is trusted out-of-band by the client
                // and need not bloat the handshake's certificate_list.
                if (issuer.SubjectDN.Equivalent(issuer.IssuerDN) && VerifiedBy(issuer, issuer))
                    break;

                ordered.Add(issuer);
                current = issuer;

            }

            // Any further non-self-signed certificates the bundle explicitly
            // carried are kept in their original order rather than silently lost.
            foreach (var extra in remaining)
                if (!extra.SubjectDN.Equivalent(extra.IssuerDN))
                    ordered.Add(extra);

            return ordered;

        }

        private static Boolean VerifiedBy(BCX509Certificate Child,
                                          BCX509Certificate Issuer)
        {
            try
            {
                Child.Verify(Issuer.GetPublicKey());
                return true;
            }
            catch
            {
                return false;
            }
        }

        #endregion


        #region (static) SelfSigned(Directory, Names, TimeProvider, out Made)

        /// <summary>
        /// The self-signed identity kept in the given directory - made anew
        /// where there is none, where it is about to end, or where it is not
        /// made out to the names wanted now.
        /// </summary>
        /// <param name="Directory">Where it is kept.</param>
        /// <param name="Names">The names and addresses it is to be valid for, the first its subject.</param>
        /// <param name="TimeProvider">The clock its validity is measured by.</param>
        /// <param name="Made">Why it was made anew, or null where the one kept was taken.</param>
        public static NTSKETLSIdentity SelfSigned(String                Directory,
                                                  IReadOnlyList<String> Names,
                                                  TimeProvider          TimeProvider,
                                                  out String?           Made)
        {

            var file   = Path.Combine(Directory, SelfSignedFileName);
            var now    = TimeProvider.GetUtcNow();
            var wanted = Names.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

            Made = "there was none yet";

            if (File.Exists(file))
            {
                try
                {

                    var pem        = File.ReadAllText(file);
                    using var cert = X509Certificate2.CreateFromPem(pem);
                    var names      = NamesOf(cert);

                    if (cert.NotAfter.ToUniversalTime() - now < RenewBefore)
                        Made = $"the one kept ends on {cert.NotAfter.ToUniversalTime():yyyy-MM-dd}";

                    else if (!wanted.All(name => names.Contains(name, StringComparer.OrdinalIgnoreCase)))
                        Made = $"the one kept is made out to {String.Join(", ", names)}, and not to {String.Join(", ", wanted.Except(names, StringComparer.OrdinalIgnoreCase))}";

                    else if (TryFromPem(pem, $"self-signed, kept in '{file}'", IsSelfSigned: true, out var kept, out var error))
                    {
                        Made = null;
                        return kept;
                    }

                    else
                        Made = $"the one kept could not be used: {error}";

                }
                catch (Exception e)
                {
                    Made = $"the one kept could not be read: {e.Message}";
                }
            }

            OwnerOnly.Directory(Directory);

            using var key      = ECDsa.Create(ECCurve.NamedCurves.nistP256);

            var request        = new CertificateRequest($"CN={wanted.FirstOrDefault() ?? "localhost"}", key, HashAlgorithmName.SHA256);

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid("1.3.6.1.5.5.7.3.1") ], false));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

            var san            = new SubjectAlternativeNameBuilder();

            foreach (var name in wanted)
            {
                if (IPAddress.TryParse(name, out var address))
                    san.AddIpAddress(address);
                else
                    san.AddDnsName(name);
            }

            request.CertificateExtensions.Add(san.Build());

            using var made     = request.CreateSelfSigned(now - TimeSpan.FromMinutes(5), now + SelfSignedLifetime);
            var pemContent     = made.ExportCertificatePem() + "\n" + key.ExportPkcs8PrivateKeyPem() + "\n";

            WriteOwnerOnlyAtomically(file, pemContent);

            if (!TryFromPem(pemContent, $"self-signed, made now and kept in '{file}'", IsSelfSigned: true, out var identity, out var madeError))
                throw new InvalidOperationException($"The self-signed TLS identity of NTS-KE could not be made: {madeError}");

            return identity;

        }

        /// <summary>
        /// Write a file holding a private key by way of a temporary sibling
        /// created owner-only (0600) before any key material enters it, then
        /// moved into place atomically.
        /// </summary>
        private static void WriteOwnerOnlyAtomically(String FilePath,
                                                     String Content)
        {

            var next = FilePath + ".next";

            File.Delete(next);

            var options = new FileStreamOptions {
                              Mode    = FileMode.CreateNew,
                              Access  = FileAccess.Write,
                              Share   = FileShare.None
                          };

            if (!OperatingSystem.IsWindows())
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

            using (new FileStream(next, options)) { }

            if (OperatingSystem.IsWindows())
                OwnerOnly.File(next);

            File.WriteAllText(next, Content);

            File.Move(next, FilePath, overwrite: true);

        }

        #endregion

        #region (static) NamesOf(Certificate)

        /// <summary>
        /// The DNS names and addresses of a certificate's subject alternative names.
        /// </summary>
        public static IReadOnlyList<String> NamesOf(X509Certificate2 Certificate)
        {

            var names = new List<String>();

            foreach (var extension in Certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>())
            {
                names.AddRange(extension.EnumerateDnsNames());
                names.AddRange(extension.EnumerateIPAddresses().Select(address => address.ToString()));
            }

            return names;

        }

        #endregion

    }

}
