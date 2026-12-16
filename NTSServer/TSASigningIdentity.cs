/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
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
    /// keys, owner-only. An operator may replace that file with a CA-issued PKCS#12
    /// bundle (including intermediate CA certificates); without one, a persistent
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
                    return LoadFromPkcs12(filePath);
                }
                catch (Exception e)
                {
                    OnWarning?.Invoke($"The TSA signing certificate '{filePath}' could not be read ({e.Message}); making a new in-memory identity instead.");
                }
            }

            var cn        = $"{(String.IsNullOrWhiteSpace(Hostname) ? Environment.MachineName : Hostname.Trim())} TSA";
            var now       = Clock.GetUtcNow();
            var ecdsa     = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var dn        = new X500DistinguishedName($"CN={cn}, O=OpenChargingCloud");
            var request   = new CertificateRequest(dn, ecdsa, HashAlgorithmName.SHA256);

            request.CertificateExtensions.Add(
                new X509BasicConstraintsExtension(
                    certificateAuthority:   false,
                    hasPathLengthConstraint: false,
                    pathLengthConstraint:   0,
                    critical:               true));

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

            if (filePath is not null && Directory is not null)
            {
                try
                {
                    OwnerOnly.Directory(Directory, OnWarning);
                    var pfxBytes = cert.Export(X509ContentType.Pkcs12);
                    var next     = $"{filePath}.new";
                    File.WriteAllBytes(next, pfxBytes);
                    OwnerOnly.File(next, OnWarning);
                    File.Move(next, filePath, overwrite: true);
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

        private static TSASigningIdentity LoadFromPkcs12(String FilePath)
        {

            var collection = X509CertificateLoader.LoadPkcs12CollectionFromFile(
                                 FilePath,
                                 password: null,
                                 X509KeyStorageFlags.Exportable);

            var leaf = collection.FirstOrDefault(c => c.HasPrivateKey)
                           ?? throw new InvalidOperationException("PFX contains no certificate with a private key.");

            AsymmetricAlgorithm key = (AsymmetricAlgorithm?) leaf.GetECDsaPrivateKey()
                                          ?? leaf.GetRSAPrivateKey()
                                          ?? throw new InvalidOperationException("PFX contains neither an ECDSA nor an RSA private key.");

            var chain = collection
                            .Where(c => !c.RawData.SequenceEqual(leaf.RawData))
                            .Select(c => CertificateInfo.Parse(c.RawData))
                            .ToArray();

            var isSelfSigned = leaf.SubjectName.RawData.SequenceEqual(leaf.IssuerName.RawData);
            var source       = isSelfSigned
                                   ? $"self-signed, read from '{FilePath}'"
                                   : $"read from '{FilePath}'";

            // Dispose extra X509Certificate2 handles after copying their raw DER bytes.
            foreach (var c in collection)
                if (!ReferenceEquals(c, leaf))
                    c.Dispose();

            return new TSASigningIdentity(
                       leaf,
                       key,
                       CertificateInfo.Parse(leaf.RawData),
                       chain,
                       source,
                       isSelfSigned);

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
