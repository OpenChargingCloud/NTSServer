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

using System.Text;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Urdr.Asn1;
using org.GraphDefined.Vanaheimr.Urdr.Crypto;

using cloud.charging.open.protocols.WWCP.Node;

#endregion

namespace cloud.charging.open.NTSServer
{

    /// <summary>
    /// The signing certificate and private key the co-located RFC 3161 Time Stamp
    /// Authority signs tokens with (carrying the critical Extended Key Usage
    /// <c>id-kp-timeStamping</c>, RFC 3161 § 2.3).
    /// </summary>
    /// <remarks>
    /// Kept in <c>ntsServer/tsa-signing.pfx</c> beside the master keys and signing
    /// keys, owner-only. An operator may replace it via the JSON API, the web UI,
    /// or by dropping a CA-issued PKCS#12 bundle (including intermediate CA
    /// certificates) into <c>tsa-signing.pfx</c>; without one, a persistent
    /// self-signed ECDSA P-256 TSA certificate is made once so clients can pin it
    /// across restarts.
    /// </remarks>
    public sealed class TSASigningIdentity : IDisposable
    {

        #region Data

        public const           String    FileName            = "tsa-signing.pfx";
        public static readonly TimeSpan  SelfSignedLifetime  = TimeSpan.FromDays(5 * 365);

        private Boolean disposed;

        #endregion

        #region Properties

        public X509Certificate2                Certificate   { get; }
        public AsymmetricAlgorithm             PrivateKey    { get; }
        public CertificateInfo                 Info          { get; }
        public IReadOnlyList<CertificateInfo>  Chain         { get; }
        public String                          Subject       { get; }
        public String                          Issuer        { get; }
        public String                          Fingerprint   { get; }
        public DateTimeOffset                  NotAfter      { get; }
        public String                          Source        { get; }
        public Boolean                         IsSelfSigned  { get; }

        /// <summary>
        /// The public TSA signing certificate (and any intermediate CA certificates),
        /// in PEM — never the private key — so clients can pin or verify against it.
        /// </summary>
        public String CertificatePEM
        {
            get
            {
                var sb = new StringBuilder();
                sb.Append(PemEncoding.WriteString("CERTIFICATE", Info.RawDer)).Append('\n');
                foreach (var intermediate in Chain)
                    sb.Append(PemEncoding.WriteString("CERTIFICATE", intermediate.RawDer)).Append('\n');
                return sb.ToString();
            }
        }

        #endregion

        #region Constructor(s)

        private TSASigningIdentity(X509Certificate2                Certificate,
                                   AsymmetricAlgorithm             PrivateKey,
                                   CertificateInfo                 Info,
                                   IReadOnlyList<CertificateInfo>  Chain,
                                   String                          Source,
                                   Boolean                         IsSelfSigned)
        {
            this.Certificate   = Certificate;
            this.PrivateKey    = PrivateKey;
            this.Info          = Info;
            this.Chain         = Chain;
            this.Subject       = Certificate.Subject;
            this.Issuer        = Certificate.Issuer;
            this.Fingerprint   = Convert.ToHexString(SHA256.HashData(Info.RawDer));
            this.NotAfter      = new DateTimeOffset(Certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero);
            this.Source        = Source;
            this.IsSelfSigned  = IsSelfSigned;
        }

        #endregion


        #region (static) LoadOrCreate(Directory, Hostname, Clock, OnWarning = null)

        /// <summary>
        /// Load the TSA signing identity from <c>tsa-signing.pfx</c> in
        /// <paramref name="Directory"/>, or create a persistent self-signed ECDSA P-256
        /// TSA identity on first use. When <paramref name="Directory"/> is null, creates
        /// an in-memory identity.
        /// </summary>
        public static TSASigningIdentity LoadOrCreate(String?          Directory,
                                                      String?          Hostname,
                                                      TimeProvider     Clock,
                                                      Action<String>?  OnWarning = null)
        {

            var filePath = Directory is not null
                               ? Path.Combine(Directory, FileName)
                               : null;

            if (filePath is not null && File.Exists(filePath))
            {
                try
                {
                    var rawBytes = File.ReadAllBytes(filePath);
                    if (TryFromPkcs12(rawBytes, Password: null, $"read from '{filePath}'", out var loaded, out var error))
                        return loaded;

                    OnWarning?.Invoke($"The TSA signing certificate '{filePath}' could not be used ({error}); making a new in-memory identity instead.");
                }
                catch (Exception e)
                {
                    OnWarning?.Invoke($"The TSA signing certificate '{filePath}' could not be read ({e.Message}); making a new in-memory identity instead.");
                }
            }

            return CreateSelfSigned(Directory, Hostname, Clock, OnWarning);

        }

        #endregion

        #region (static) CreateSelfSigned(Directory, Hostname, Clock, OnWarning = null)

        /// <summary>
        /// Create a new self-signed ECDSA P-256 TSA signing certificate (with the
        /// critical <c>id-kp-timeStamping</c> EKU), optionally persisting it to
        /// <c>tsa-signing.pfx</c> in <paramref name="Directory"/>.
        /// </summary>
        public static TSASigningIdentity CreateSelfSigned(String?          Directory,
                                                          String?          Hostname,
                                                          TimeProvider     Clock,
                                                          Action<String>?  OnWarning = null)
        {

            var cn        = $"{(String.IsNullOrWhiteSpace(Hostname) ? Environment.MachineName : Hostname.Trim())} TSA";
            var now       = Clock.GetUtcNow();
            var ecdsa     = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var dn        = new X500DistinguishedName($"CN={cn}, O=OpenChargingCloud");
            var request   = new CertificateRequest(dn, ecdsa, HashAlgorithmName.SHA256);

            request.CertificateExtensions.Add(
                new X509BasicConstraintsExtension(
                    certificateAuthority:    false,
                    hasPathLengthConstraint: false,
                    pathLengthConstraint:    0,
                    critical:                true));

            request.CertificateExtensions.Add(
                new X509KeyUsageExtension(
                    X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation,
                    critical: true));

            request.CertificateExtensions.Add(
                new X509EnhancedKeyUsageExtension(
                    [ new Oid(OIDMap.EkuTimeStamping, "Time Stamping") ],
                    critical: true));

            request.CertificateExtensions.Add(
                new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));

            var cert      = request.CreateSelfSigned(now.AddMinutes(-5), now.Add(SelfSignedLifetime));
            var info      = CertificateInfo.Parse(cert.RawData);
            var source    = "self-signed (in memory)";

            if (Directory is not null)
            {
                var filePath = Path.Combine(Directory, FileName);
                try
                {
                    WritePkcs12Bundle(filePath, Directory, cert, [], OnWarning);
                    source = $"self-signed, kept in '{filePath}'";
                }
                catch (Exception e)
                {
                    OnWarning?.Invoke($"The self-signed TSA signing certificate could not be written to '{filePath}': {e.Message}");
                }
            }

            return new TSASigningIdentity(
                       cert,
                       ecdsa,
                       info,
                       [],
                       source,
                       IsSelfSigned: true);

        }

        #endregion

        #region (static) TryFromPem(CertificateChainPem, PrivateKeyPem, Source, out Identity, out Error)

        /// <summary>
        /// Parse a TSA signing identity from PEM: a leaf certificate plus any
        /// intermediate CA certificates in <paramref name="CertificateChainPem"/>,
        /// and its matching ECDSA (P-256/384/521) or RSA private key in
        /// <paramref name="PrivateKeyPem"/> (or inline inside
        /// <paramref name="CertificateChainPem"/> when <paramref name="PrivateKeyPem"/>
        /// is null or empty).
        /// </summary>
        public static Boolean TryFromPem(String                                       CertificateChainPem,
                                         String?                                      PrivateKeyPem,
                                         String                                       Source,
                                         [NotNullWhen(true)]  out TSASigningIdentity? Identity,
                                         [NotNullWhen(false)] out String?             Error)
        {

            Identity = null;
            Error    = null;

            if (String.IsNullOrWhiteSpace(CertificateChainPem))
            {
                Error = "The PEM certificate input is empty.";
                return false;
            }

            var certs = new List<X509Certificate2>();
            AsymmetricAlgorithm? privateKey = null;

            try
            {

                var certSpan = CertificateChainPem.AsSpan();
                while (PemEncoding.TryFind(certSpan, out var fields))
                {
                    var label = certSpan[fields.Label];
                    if (label.Equals("CERTIFICATE", StringComparison.Ordinal))
                    {
                        var der = Convert.FromBase64String(certSpan[fields.Base64Data].ToString());
                        certs.Add(X509CertificateLoader.LoadCertificate(der));
                    }
                    certSpan = certSpan[fields.Location.End..];
                }

                if (certs.Count == 0)
                {
                    Error = "No '-----BEGIN CERTIFICATE-----' block was found in the PEM input.";
                    return false;
                }

                var keySource = String.IsNullOrWhiteSpace(PrivateKeyPem)
                                    ? CertificateChainPem
                                    : PrivateKeyPem;

                if (!TryParsePrivateKeyPem(keySource, out privateKey, out Error))
                    return false;

                X509Certificate2? leaf = null;
                foreach (var candidate in certs)
                {
                    if (KeyMatchesCertificate(candidate, privateKey))
                    {
                        leaf = candidate;
                        break;
                    }
                }

                if (leaf is null)
                {
                    Error = "The private key does not match any certificate in the provided PEM chain.";
                    return false;
                }

                if (!ValidateTSALeafCertificate(leaf, out Error))
                    return false;

                var orderedIntermediates = OrderIntermediates(leaf, certs.Where(c => !ReferenceEquals(c, leaf)));
                var isSelfSigned         = leaf.SubjectName.RawData.SequenceEqual(leaf.IssuerName.RawData);
                var info                 = CertificateInfo.Parse(leaf.RawData);

                // Detach non-leaf handles after copying their raw DER bytes.
                foreach (var c in certs)
                    if (!ReferenceEquals(c, leaf))
                        c.Dispose();

                Identity = new TSASigningIdentity(
                               leaf,
                               privateKey,
                               info,
                               orderedIntermediates,
                               isSelfSigned && !Source.StartsWith("self-signed", StringComparison.OrdinalIgnoreCase)
                                   ? $"self-signed, {Source}"
                                   : Source,
                               isSelfSigned);

                return true;

            }
            catch (Exception e)
            {
                privateKey?.Dispose();
                foreach (var c in certs)
                    c.Dispose();
                Error = $"Could not parse the PEM TSA signing certificate: {e.Message}";
                return false;
            }

        }

        #endregion

        #region (static) TryFromPkcs12(Pkcs12Bytes, Password, Source, out Identity, out Error)

        /// <summary>
        /// Parse a TSA signing identity from PKCS#12 (.pfx / .p12) bytes,
        /// optionally protected by <paramref name="Password"/>.
        /// </summary>
        public static Boolean TryFromPkcs12(Byte[]                                       Pkcs12Bytes,
                                            String?                                      Password,
                                            String                                       Source,
                                            [NotNullWhen(true)]  out TSASigningIdentity? Identity,
                                            [NotNullWhen(false)] out String?             Error)
        {

            Identity = null;
            Error    = null;

            if (Pkcs12Bytes is null || Pkcs12Bytes.Length == 0)
            {
                Error = "The PKCS#12 bundle is empty.";
                return false;
            }

            X509Certificate2Collection? collection = null;
            AsymmetricAlgorithm?        key        = null;

            try
            {

                collection = X509CertificateLoader.LoadPkcs12Collection(
                                 Pkcs12Bytes,
                                 String.IsNullOrEmpty(Password) ? null : Password,
                                 X509KeyStorageFlags.Exportable);

                var leaf = collection.FirstOrDefault(c => c.HasPrivateKey);
                if (leaf is null)
                {
                    Error = "The PKCS#12 bundle contains no certificate with a private key.";
                    return false;
                }

                key = (AsymmetricAlgorithm?) leaf.GetECDsaPrivateKey()
                          ?? leaf.GetRSAPrivateKey();

                if (key is null)
                {
                    Error = "The PKCS#12 bundle contains neither an ECDSA nor an RSA private key.";
                    return false;
                }

                if (!ValidateSupportedKey(key, out Error))
                    return false;

                if (!ValidateTSALeafCertificate(leaf, out Error))
                    return false;

                var orderedIntermediates = OrderIntermediates(leaf, collection.Where(c => !c.RawData.SequenceEqual(leaf.RawData)));
                var isSelfSigned         = leaf.SubjectName.RawData.SequenceEqual(leaf.IssuerName.RawData);
                var info                 = CertificateInfo.Parse(leaf.RawData);

                foreach (var c in collection)
                    if (!ReferenceEquals(c, leaf))
                        c.Dispose();

                Identity = new TSASigningIdentity(
                               leaf,
                               key,
                               info,
                               orderedIntermediates,
                               isSelfSigned && !Source.StartsWith("self-signed", StringComparison.OrdinalIgnoreCase)
                                   ? $"self-signed, {Source}"
                                   : Source,
                               isSelfSigned);

                return true;

            }
            catch (CryptographicException e)
            {
                key?.Dispose();
                if (collection is not null)
                    foreach (var c in collection)
                        c.Dispose();
                Error = $"Could not open the PKCS#12 bundle: {e.Message}";
                return false;
            }
            catch (Exception e)
            {
                key?.Dispose();
                if (collection is not null)
                    foreach (var c in collection)
                        c.Dispose();
                Error = $"Could not read the PKCS#12 TSA signing certificate: {e.Message}";
                return false;
            }

        }

        #endregion

        #region SaveToPkcs12(Directory, OnWarning = null)

        /// <summary>
        /// Persist this TSA signing identity (leaf certificate, private key, and
        /// every intermediate CA certificate in <see cref="Chain"/>) atomically
        /// into <c>tsa-signing.pfx</c> inside <paramref name="Directory"/>.
        /// </summary>
        public String SaveToPkcs12(String           Directory,
                                   Action<String>?  OnWarning = null)
        {

            var filePath = Path.Combine(Directory, FileName);

            X509Certificate2? leafWithKey = null;
            var ownsLeafWithKey = false;

            try
            {
                if (Certificate.HasPrivateKey)
                {
                    leafWithKey = Certificate;
                }
                else
                {
                    leafWithKey = PrivateKey switch {
                        ECDsa ecdsa => Certificate.CopyWithPrivateKey(ecdsa),
                        RSA   rsa   => Certificate.CopyWithPrivateKey(rsa),
                        _           => throw new InvalidOperationException($"Unsupported private key type '{PrivateKey.GetType().Name}'.")
                    };
                    ownsLeafWithKey = true;
                }

                WritePkcs12Bundle(filePath, Directory, leafWithKey, Chain, OnWarning);
                return filePath;
            }
            finally
            {
                if (ownsLeafWithKey)
                    leafWithKey?.Dispose();
            }

        }

        /// <summary>
        /// Return a copy of this identity with an updated <see cref="Source"/> label
        /// (after persisting an uploaded identity to <c>tsa-signing.pfx</c>).
        /// </summary>
        internal TSASigningIdentity WithSource(String NewSource)
        {
            var leafCopy = X509CertificateLoader.LoadCertificate(Info.RawDer);
            var keyCopy  = ClonePrivateKey(PrivateKey);
            return new TSASigningIdentity(
                       leafCopy,
                       keyCopy,
                       Info,
                       Chain,
                       IsSelfSigned && !NewSource.StartsWith("self-signed", StringComparison.OrdinalIgnoreCase)
                           ? $"self-signed, {NewSource}"
                           : NewSource,
                       IsSelfSigned);
        }

        #endregion

        #region (private static) Helpers

        private static void WritePkcs12Bundle(String                          FilePath,
                                              String                          Directory,
                                              X509Certificate2                LeafWithKey,
                                              IReadOnlyList<CertificateInfo>  Intermediates,
                                              Action<String>?                 OnWarning)
        {

            OwnerOnly.Directory(Directory, OnWarning);

            var bundle = new X509Certificate2Collection();
            var extras = new List<X509Certificate2>(Intermediates.Count);

            try
            {
                bundle.Add(LeafWithKey);

                foreach (var intermediate in Intermediates)
                {
                    var cert = X509CertificateLoader.LoadCertificate(intermediate.RawDer);
                    extras.Add(cert);
                    bundle.Add(cert);
                }

                var pfxBytes = bundle.Export(X509ContentType.Pkcs12)
                                   ?? throw new InvalidOperationException("PKCS#12 export produced no bytes.");

                var next = $"{FilePath}.new";
                File.WriteAllBytes(next, pfxBytes);
                OwnerOnly.File(next, OnWarning);
                File.Move(next, FilePath, overwrite: true);
            }
            finally
            {
                foreach (var extra in extras)
                    extra.Dispose();
            }

        }

        private static AsymmetricAlgorithm ClonePrivateKey(AsymmetricAlgorithm Key)
        {
            var pkcs8 = Key.ExportPkcs8PrivateKey();
            try
            {
                if (Key is ECDsa)
                {
                    var copy = ECDsa.Create();
                    copy.ImportPkcs8PrivateKey(pkcs8, out _);
                    return copy;
                }
                if (Key is RSA)
                {
                    var copy = RSA.Create();
                    copy.ImportPkcs8PrivateKey(pkcs8, out _);
                    return copy;
                }
                throw new InvalidOperationException($"Unsupported private key type '{Key.GetType().Name}'.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pkcs8);
            }
        }

        private static Boolean TryParsePrivateKeyPem(String                                       Pem,
                                                     [NotNullWhen(true)]  out AsymmetricAlgorithm? Key,
                                                     [NotNullWhen(false)] out String?             Error)
        {

            Key   = null;
            Error = null;

            var span = Pem.AsSpan();
            while (PemEncoding.TryFind(span, out var fields))
            {

                var label = span[fields.Label];

                if (label.Equals("ENCRYPTED PRIVATE KEY", StringComparison.Ordinal))
                {
                    Error = "Encrypted PEM private keys are not supported here; provide an unencrypted PEM private key or a password-protected PKCS#12 (.pfx/.p12) bundle.";
                    return false;
                }

                if (label.Equals("PRIVATE KEY", StringComparison.Ordinal))
                {
                    var der = Convert.FromBase64String(span[fields.Base64Data].ToString());
                    try
                    {
                        var ecdsa = ECDsa.Create();
                        try
                        {
                            ecdsa.ImportPkcs8PrivateKey(der, out _);
                            if (!ValidateSupportedKey(ecdsa, out Error))
                            {
                                ecdsa.Dispose();
                                return false;
                            }
                            Key = ecdsa;
                            return true;
                        }
                        catch (CryptographicException)
                        {
                            ecdsa.Dispose();
                        }

                        var rsa = RSA.Create();
                        try
                        {
                            rsa.ImportPkcs8PrivateKey(der, out _);
                            Key = rsa;
                            return true;
                        }
                        catch (CryptographicException)
                        {
                            rsa.Dispose();
                            Error = "The PKCS#8 private key is neither a supported ECDSA (P-256/384/521) nor an RSA key.";
                            return false;
                        }
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(der);
                    }
                }

                if (label.Equals("EC PRIVATE KEY", StringComparison.Ordinal))
                {
                    var der = Convert.FromBase64String(span[fields.Base64Data].ToString());
                    try
                    {
                        var ecdsa = ECDsa.Create();
                        ecdsa.ImportECPrivateKey(der, out _);
                        if (!ValidateSupportedKey(ecdsa, out Error))
                        {
                            ecdsa.Dispose();
                            return false;
                        }
                        Key = ecdsa;
                        return true;
                    }
                    catch (CryptographicException e)
                    {
                        Error = $"Could not read the EC private key: {e.Message}";
                        return false;
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(der);
                    }
                }

                if (label.Equals("RSA PRIVATE KEY", StringComparison.Ordinal))
                {
                    var der = Convert.FromBase64String(span[fields.Base64Data].ToString());
                    try
                    {
                        var rsa = RSA.Create();
                        rsa.ImportRSAPrivateKey(der, out _);
                        Key = rsa;
                        return true;
                    }
                    catch (CryptographicException e)
                    {
                        Error = $"Could not read the RSA private key: {e.Message}";
                        return false;
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(der);
                    }
                }

                span = span[fields.Location.End..];

            }

            Error = "No private key ('PRIVATE KEY', 'EC PRIVATE KEY', or 'RSA PRIVATE KEY') was found in the PEM input.";
            return false;

        }

        private static Boolean ValidateSupportedKey(AsymmetricAlgorithm               Key,
                                                    [NotNullWhen(false)] out String?  Error)
        {
            Error = null;
            if (Key is ECDsa ecdsa)
            {
                var keySize = ecdsa.KeySize;
                if (keySize is not (256 or 384 or 521))
                {
                    Error = $"Unsupported ECDSA curve size {keySize} bits (RFC 3161 TSA supports P-256, P-384, P-521, and RSA).";
                    return false;
                }
                return true;
            }
            if (Key is RSA rsa)
            {
                if (rsa.KeySize < 2048)
                {
                    Error = $"RSA key size {rsa.KeySize} bits is too small (minimum 2048 bits).";
                    return false;
                }
                return true;
            }
            Error = $"Unsupported private key algorithm '{Key.GetType().Name}'.";
            return false;
        }

        private static Boolean KeyMatchesCertificate(X509Certificate2     Certificate,
                                                     AsymmetricAlgorithm  PrivateKey)
        {
            try
            {
                if (PrivateKey is ECDsa ecdsa)
                {
                    using var pub = Certificate.GetECDsaPublicKey();
                    if (pub is null)
                        return false;
                    return pub.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(ecdsa.ExportSubjectPublicKeyInfo());
                }

                if (PrivateKey is RSA rsa)
                {
                    using var pub = Certificate.GetRSAPublicKey();
                    if (pub is null)
                        return false;
                    return pub.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(rsa.ExportSubjectPublicKeyInfo());
                }

                return false;
            }
            catch
            {
                return false;
            }
        }

        private static Boolean ValidateTSALeafCertificate(X509Certificate2                  Leaf,
                                                          [NotNullWhen(false)] out String?  Error)
        {
            Error = null;

            var ekuExtensions = Leaf.Extensions.OfType<X509EnhancedKeyUsageExtension>().ToArray();
            if (ekuExtensions.Length == 0)
            {
                Error = "The TSA signing certificate must contain a critical Extended Key Usage extension with id-kp-timeStamping (1.3.6.1.5.5.7.3.8, RFC 3161 § 2.3).";
                return false;
            }

            if (ekuExtensions.Length > 1)
            {
                Error = "The TSA signing certificate must contain only a single Extended Key Usage extension (RFC 3161 § 2.3).";
                return false;
            }

            var eku = ekuExtensions[0];
            if (!eku.Critical)
            {
                Error = "The Extended Key Usage extension of a TSA signing certificate must be marked critical (RFC 3161 § 2.3).";
                return false;
            }

            var oids = eku.EnhancedKeyUsages.Cast<Oid>().Select(o => o.Value).ToArray();
            if (oids.Length != 1 || !String.Equals(oids[0], OIDMap.EkuTimeStamping, StringComparison.Ordinal))
            {
                Error = $"The TSA signing certificate Extended Key Usage must contain only id-kp-timeStamping ({OIDMap.EkuTimeStamping}, RFC 3161 § 2.3).";
                return false;
            }

            return true;
        }

        private static IReadOnlyList<CertificateInfo> OrderIntermediates(X509Certificate2               Leaf,
                                                                         IEnumerable<X509Certificate2>  Others)
        {

            var remaining = Others.ToList();
            if (remaining.Count == 0)
                return [];

            var ordered        = new List<CertificateInfo>(remaining.Count);
            var currentIssuer  = Leaf.IssuerName.RawData;

            while (remaining.Count > 0)
            {
                var nextIndex = remaining.FindIndex(c => c.SubjectName.RawData.SequenceEqual(currentIssuer));
                if (nextIndex < 0)
                    break;

                var next = remaining[nextIndex];
                remaining.RemoveAt(nextIndex);
                ordered.Add(CertificateInfo.Parse(next.RawData));

                if (next.SubjectName.RawData.SequenceEqual(next.IssuerName.RawData))
                    break;

                currentIssuer = next.IssuerName.RawData;
            }

            // Append any remaining certificates so nothing provided by the operator is silently dropped.
            foreach (var extra in remaining)
                ordered.Add(CertificateInfo.Parse(extra.RawData));

            return ordered;

        }

        #endregion


        #region Dispose()

        public void Dispose()
        {
            if (disposed)
                return;

            disposed = true;
            Certificate.Dispose();
            PrivateKey.Dispose();
        }

        #endregion

    }

}
