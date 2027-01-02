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

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Norn.NTS;

using cloud.charging.open.protocols.WWCP.Node.Web;
using cloud.charging.open.protocols.WWCP.Node.Logging;

#endregion

namespace cloud.charging.open.NTSServer
{

    /// <summary>
    /// The JSON API of an NTS server: what every node's has, and the time
    /// server at "/api/v1/ntsServer".
    /// </summary>
    /// <remarks>
    /// <list type="bullet">
    ///   <item>GET  /api/v1/ntsServer             - how the time server stands: what it listens on, where its time comes from, how far that was from the upstream servers, and how much it answered.</item>
    ///   <item>GET  /api/v1/ntsServer/settings    - the "ntsServer" section as it is in effect.</item>
    ///   <item>PUT  /api/v1/ntsServer/settings    - the section or any part of it but "ssh": in effect at once, and saved - answered with { "settings", "changed", "notes" }.</item>
    ///   <item>POST /api/v1/ntsServer/sync        - ask the upstream servers now, in upstream mode.</item>
    ///   <item>GET  /api/v1/ntsServer/ssh         - NTS-KE over SSH, the NTS clients with their keys, and what each login made of it since the start.</item>
    ///   <item>PUT  /api/v1/ntsServer/ssh         - { "enabled", "clients": [ { "name", "keys", "enabled" } ] }: NTS-KE over SSH, and who may use it.</item>
    ///   <item>POST /api/v1/ntsServer/masterKeys/rotate - { "forget" }: seal the cookies with a new master key from now on, and forget the earlier ones at once where asked.</item>
    ///   <item>POST /api/v1/ntsServer/signingKeys        - { "atOnce" }: a new key to sign the responses with, beginning a day from now or at once.</item>
    ///   <item>POST /api/v1/ntsServer/signingKeys/retire - { "id" }: the signing key signs nothing from now on.</item>
    ///   <item>GET  /api/v1/ntsServer/tsa/certificate.pem         - download the public TSA signing certificate chain in PEM (never the private key).</item>
    ///   <item>PUT  /api/v1/ntsServer/tsa/certificate             - install a CA-issued or custom TSA signing certificate (PEM chain + key or PKCS#12 bundle), live without restarting NTP/NTS-KE.</item>
    ///   <item>POST /api/v1/ntsServer/tsa/certificate/self-signed - generate and activate a fresh self-signed ECDSA P-256 TSA signing certificate.</item>
    /// </list>
    /// </remarks>
    public class NTSServerHTTPAPI : NodeHTTPAPI
    {

        #region Properties

        /// <summary>
        /// The NTS server this API speaks for.
        /// </summary>
        public NTSServerNode  NTSServer  { get; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create and register the JSON API within the given HTTP server.
        /// </summary>
        public NTSServerHTTPAPI(HTTPServer     HTTPServer,
                                NTSServerNode  Node,
                                HTTPExtAPI     ExtAPI,
                                EventLog       Log,
                                HTTPPath?      APIPath   = null,
                                String?        Version   = null)

            : base(HTTPServer,
                   Node,
                   ExtAPI,
                   Log,
                   APIPath,
                   Version ?? typeof(NTSServerHTTPAPI).Assembly.GetName().Version?.ToString(3) ?? "0.0.0")

        {

            this.NTSServer = Node;

            var root = HTTPPath.Root + "v1/ntsServer";

            AddHandler(root,                GetStatus,    HTTPMethod.GET);
            AddHandler(root + "/settings",  GetSettings,  HTTPMethod.GET);
            AddHandler(root + "/settings",  PutSettings,  HTTPMethod.PUT);
            AddHandler(root + "/sync",      PostSync,     HTTPMethod.POST);
            AddHandler(root + "/ssh",       GetSSH,       HTTPMethod.GET);
            AddHandler(root + "/ssh",       PutSSH,       HTTPMethod.PUT);
            AddHandler(root + "/masterKeys/rotate", PostRotateMasterKey, HTTPMethod.POST);
            AddHandler(root + "/signingKeys",        PostNewSigningKey,    HTTPMethod.POST);
            AddHandler(root + "/signingKeys/retire", PostRetireSigningKey, HTTPMethod.POST);
            AddHandler(root + "/tsa/certificate.pem",         GetTSACertificatePEM,          HTTPMethod.GET);
            AddHandler(root + "/tsa/certificate",             PutTSACertificate,             HTTPMethod.PUT);
            AddHandler(root + "/tsa/certificate/self-signed", PostSelfSignedTSACertificate,  HTTPMethod.POST);

        }

        #endregion


        #region (private) GetStatus(Request)

        private Task<HTTPResponse> GetStatus(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Read(NTSServerAccess.TimeServer), false, out _, out var refused))
                return Task.FromResult(refused);

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, NTSServer.StatusJSON()));

        }

        #endregion

        #region (private) GetSettings(Request)

        private Task<HTTPResponse> GetSettings(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Read(NTSServerAccess.TimeServer), false, out _, out var refused))
                return Task.FromResult(refused);

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, NTSServer.Settings.ToJSON()));

        }

        #endregion

        #region (private) PutSettings(Request)

        /// <summary>
        /// The time server's own settings, changed: in effect at once, and kept
        /// in the configuration file - see <see cref="NTSServerNode.ChangeSettingsAsync"/>.
        /// </summary>
        private async Task<HTTPResponse> PutSettings(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(NTSServerAccess.TimeServer), true, out var user, out var refused))
                return refused;

            if (!TryParseJSONObject(Request, out var json, out var badRequest))
                return badRequest;

            var change = await NTSServer.ChangeSettingsAsync(json, user.Id.ToString());

            if (change.Refused    is String invalid)
                return ErrorJSON(Request, HTTPStatusCode.BadRequest,          invalid);

            if (change.NotApplied is String notApplied)
                return ErrorJSON(Request, HTTPStatusCode.Conflict,            $"Nothing was changed: {notApplied}");

            if (change.NotSaved   is String notSaved)
                return ErrorJSON(Request, HTTPStatusCode.InternalServerError, $"Nothing was changed, since it could not be saved: {notSaved}");

            return JSONResponse(Request, HTTPStatusCode.OK, change.ToJSON());

        }

        #endregion

        #region (private) PostSync(Request)

        private async Task<HTTPResponse> PostSync(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Run(NodeResources.NTS), true, out var user, out var refused))
                return refused;

            if (NTSServer.Upstream is not UpstreamDiscipline upstream)
                return ErrorJSON(Request, HTTPStatusCode.Conflict, "This NTS server hands out the time of this machine: there are no upstream servers to ask.");

            Log.Info($"'{user.Id}' asked the upstream time servers now.", "ntsserver", "upstream");

            var status = await upstream.PollAsync();

            return JSONResponse(Request, HTTPStatusCode.OK, status.ToJSON(NTSServer.Clock.Base.GetUtcNow()));

        }

        #endregion

        #region (private) GetSSH(Request)

        /// <summary>
        /// NTS-KE over SSH and the NTS clients, each key with its fingerprint:
        /// what the NTS clients page shows.
        /// </summary>
        private Task<HTTPResponse> GetSSH(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Read(NTSServerAccess.TimeServer), false, out _, out var refused))
                return Task.FromResult(refused);

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, NTSServer.SSHJSON()));

        }

        #endregion

        #region (private) PutSSH(Request)

        private async Task<HTTPResponse> PutSSH(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(NTSServerAccess.TimeServer), true, out var user, out var refused))
                return refused;

            if (!TryParseJSONObject(Request, out var json, out var badRequest))
                return badRequest;

            foreach (var property in json.Properties())
            {
                if (property.Name is not ("enabled" or "port" or "ntp" or "clients"))
                    return ErrorJSON(Request, HTTPStatusCode.BadRequest, $"'{property.Name}' is not a known SSH setting.");
            }

            if (json["port"] is JToken portToken && portToken.Type != JTokenType.Null)
            {

                if (portToken.Type != JTokenType.Integer)
                    return ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"port\" is a port from 1 to 65535.");

                var rawPort = portToken.Value<Int64>();
                if (rawPort is < 1 or > 65535)
                    return ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"port\" is a port from 1 to 65535.");

                var newPort = org.GraphDefined.Vanaheimr.Hermod.IPPort.Parse((Int32) rawPort);

                if (newPort != NTSServer.Settings.SSHPort)
                {
                    var (ok, portTaken, error) = await NTSServer.TrySetSSHPortAsync(newPort);
                    if (!ok)
                        return ErrorJSON(Request, portTaken ? HTTPStatusCode.Conflict : HTTPStatusCode.BadRequest, error ?? "Could not change the NTS-SSH port.");
                }

            }

            if (json["enabled"] is JToken enabledToken && enabledToken.Type != JTokenType.Null)
            {

                if (enabledToken.Type != JTokenType.Boolean)
                    return ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"enabled\" is true or false.");

                if (enabledToken.Value<Boolean>() != NTSServer.Settings.SSHEnabled)
                {
                    var (ok, notSaved) = await NTSServer.TrySetSSHEnabledAsync(enabledToken.Value<Boolean>());
                    if (!ok)
                        return ErrorJSON(Request, HTTPStatusCode.Conflict, notSaved ?? "Could not update NTS-KE over SSH.");
                }

            }

            if (json["ntp"] is JToken ntpToken && ntpToken.Type != JTokenType.Null)
            {

                if (ntpToken.Type != JTokenType.Boolean)
                    return ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"ntp\" is true or false.");

                if (ntpToken.Value<Boolean>() != NTSServer.Settings.SSHNTP)
                {
                    var (ok, notSaved) = await NTSServer.TrySetSSHNTPAsync(ntpToken.Value<Boolean>());
                    if (!ok)
                        return ErrorJSON(Request, HTTPStatusCode.Conflict, notSaved ?? "Could not update NTP over SSH.");
                }

            }

            if (json["clients"] is JToken clientsToken && clientsToken.Type != JTokenType.Null)
            {

                if (clientsToken is not JArray clientsArray)
                    return ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"clients\" is a list of { \"name\", \"keys\", \"enabled\" }.");

                var clients = new List<NTSClientEntry>();

                foreach (var clientToken in clientsArray)
                {

                    if (!TimeServerSettings.TryParseClient(clientToken, out var client, out var error))
                        return ErrorJSON(Request, HTTPStatusCode.BadRequest, error);

                    if (clients.Any(known => String.Equals(known.Name, client.Name, StringComparison.OrdinalIgnoreCase)))
                        return ErrorJSON(Request, HTTPStatusCode.BadRequest, $"The NTS client '{client.Name}' is listed twice.");

                    clients.Add(client);

                }

                if (!NTSServer.TrySetSSHClients(clients, out var notSaved))
                    return ErrorJSON(Request, HTTPStatusCode.InternalServerError, notSaved);

                Log.Notice($"'{user.Id}' set the NTS clients that may make key exchanges over SSH: {(clients.Count == 0 ? "none" : String.Join(", ", clients.Select(client => client.Name)))}.",
                           "ntsserver", "ssh", "auth");

            }

            return JSONResponse(Request, HTTPStatusCode.OK, NTSServer.SSHJSON());

        }

        #endregion

        #region (private) PostRotateMasterKey(Request)

        /// <summary>
        /// Seal the cookies with a new master key from now on - the "rotate the
        /// cookie master key" of section 8.2 of the white paper "NTS Key
        /// Establishment over SSH", as the command line's "masterKeys rotate".
        /// The earlier keys still open their cookies until their grace period
        /// is over; with { "forget": true } they are forgotten at once, for a
        /// key that may have been read, and every client makes a new key
        /// exchange. Answered with the new key and every key kept - never a
        /// value.
        /// </summary>
        private Task<HTTPResponse> PostRotateMasterKey(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(NTSServerAccess.TimeServer), true, out var user, out var refused))
                return Task.FromResult(refused);

            var forget = false;

            if (!String.IsNullOrWhiteSpace(Request.HTTPBodyAsUTF8String))
            {

                if (!TryParseJSONObject(Request, out var json, out var badRequest))
                    return Task.FromResult(badRequest);

                if (json["forget"] is JToken forgetToken && forgetToken.Type != JTokenType.Null)
                {

                    if (forgetToken.Type != JTokenType.Boolean)
                        return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"forget\" is true or false."));

                    forget = forgetToken.Value<Boolean>();

                }

            }

            if (NTSServer.Host.RotateMasterKey(ForgetTheOthers: forget) is not MasterKeyInfo rotated)
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.Conflict, "Nothing is answered at the moment, so no cookie is sealed: there is no master key to rotate."));

            Log.Notice(forget
                           ? $"'{user.Id}' sealed the cookies with the new master key {rotated.Id} and forgot every earlier key: their cookies are refused, and every client makes a new key exchange."
                           : $"'{user.Id}' sealed the cookies with the new master key {rotated.Id}. The earlier keys still open their cookies until their grace period is over.",
                       "ntsserver", "keys");

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, new JObject(
                                                                                new JProperty("rotated",     NTSServerNode.MasterKeyJSON(rotated)),
                                                                                new JProperty("forgotten",   forget),
                                                                                new JProperty("masterKeys",  NTSServer.MasterKeysJSON())
                                                                            )));

        }

        #endregion

        #region (private) PostNewSigningKey(Request)

        /// <summary>
        /// A new key to sign the responses with, as the command line's
        /// "signingKeys new": beginning a day from now, so that the clients
        /// learn its public key from a key exchange before it signs - or, with
        /// { "atOnce": true }, signing from now on, for a key that may have been
        /// read. Answered with the new key and every key kept - never a private
        /// key.
        /// </summary>
        private async Task<HTTPResponse> PostNewSigningKey(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(NTSServerAccess.TimeServer), true, out var user, out var refused))
                return refused;

            var atOnce = false;

            if (!String.IsNullOrWhiteSpace(Request.HTTPBodyAsUTF8String))
            {

                if (!TryParseJSONObject(Request, out var json, out var badRequest))
                    return badRequest;

                if (json["atOnce"] is JToken atOnceToken && atOnceToken.Type != JTokenType.Null)
                {

                    if (atOnceToken.Type != JTokenType.Boolean)
                        return ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"atOnce\" is true or false.");

                    atOnce = atOnceToken.Value<Boolean>();

                }

            }

            if (await NTSServer.Host.NewSigningKeyAsync(atOnce) is not KeyPair made)
                return ErrorJSON(Request, HTTPStatusCode.Conflict, $"The signing keys in '{NTSServer.Host.SigningKeys.File}' could not be read, so no key is added to them.");

            Log.Notice($"'{user.Id}' made {NTSServer.SigningKeySaid(made)}.", "ntsserver", "keys");

            return JSONResponse(Request, HTTPStatusCode.OK, new JObject(
                                                                new JProperty("made",         NTSServer.SigningKeyJSON(made)),
                                                                new JProperty("signingKeys",  NTSServer.SigningKeysJSON())
                                                            ));

        }

        #endregion

        #region (private) PostRetireSigningKey(Request)

        /// <summary>
        /// Let a signing key sign nothing from now on, and its public key no
        /// longer be handed out - { "id": 3 } - as the command line's
        /// "signingKeys retire 3". Answered with the key and every key kept.
        /// </summary>
        private async Task<HTTPResponse> PostRetireSigningKey(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(NTSServerAccess.TimeServer), true, out var user, out var refused))
                return refused;

            if (!TryParseJSONObject(Request, out var json, out var badRequest))
                return badRequest;

            if (json["id"] is not JToken idToken || idToken.Type != JTokenType.Integer ||
                idToken.Value<Int64>() is var id && (id < 1 || id > UInt16.MaxValue))
                return ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"id\" is the id of a signing key, from 1 to 65535.");

            if (await NTSServer.Host.RetireSigningKeyAsync((UInt16) id) is not KeyPair retired)
                return ErrorJSON(Request, HTTPStatusCode.NotFound, $"There is no signing key {id} that is not retired already.");

            Log.Notice($"'{user.Id}' retired the signing key {retired.Id}: it signs nothing from now on, and its public key is no longer handed out.", "ntsserver", "keys");

            return JSONResponse(Request, HTTPStatusCode.OK, new JObject(
                                                                new JProperty("retired",      NTSServer.SigningKeyJSON(retired)),
                                                                new JProperty("signingKeys",  NTSServer.SigningKeysJSON())
                                                            ));

        }

        #endregion

        #region (private) GetTSACertificatePEM(Request)

        /// <summary>
        /// Download the public RFC 3161 TSA signing certificate (and any
        /// intermediate CA certificates) in PEM — never the private key.
        /// </summary>
        private Task<HTTPResponse> GetTSACertificatePEM(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Read(NTSServerAccess.TimeServer), false, out _, out var refused))
                return Task.FromResult(refused);

            if (NTSServer.Host.TSAIdentity is not TSASigningIdentity signing)
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.NotFound, "No RFC 3161 TSA signing certificate is loaded yet."));

            return Task.FromResult(
                new HTTPResponse.Builder(Request) {
                    HTTPStatusCode  = HTTPStatusCode.OK,
                    ContentType     = TimeServerHost.PEMContentType,
                    Content         = System.Text.Encoding.UTF8.GetBytes(signing.CertificatePEM),
                    CacheControl    = "no-store"
                }.Set("Content-Disposition", "attachment; filename=\"tsa-signing.pem\"").
                  WithCommonSecurityHeaders(Node.CommonSecurityHeaders).
                  AsImmutable
            );

        }

        #endregion

        #region (private) PutTSACertificate(Request)

        /// <summary>
        /// Install a CA-issued or custom RFC 3161 TSA signing certificate
        /// (either PEM certificate chain + optional separate privateKey, or a
        /// base64-encoded PKCS#12 bundle + optional password), persisted to
        /// <c>ntsServer/tsa-signing.pfx</c> and activated live.
        /// </summary>
        private async Task<HTTPResponse> PutTSACertificate(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(NTSServerAccess.TimeServer), true, out var user, out var refused))
                return refused;

            if (!TryParseJSONObject(Request, out var json, out var badRequest))
                return badRequest;

            foreach (var property in json.Properties())
            {
                if (property.Name is not ("pem" or "privateKey" or "pkcs12" or "password"))
                    return ErrorJSON(Request, HTTPStatusCode.BadRequest, $"'{property.Name}' is not a known TSA certificate field.");
            }

            var hasPem    = json["pem"]    is JToken pemToken    && pemToken.Type    != JTokenType.Null;
            var hasPkcs12 = json["pkcs12"] is JToken pkcs12Token && pkcs12Token.Type != JTokenType.Null;

            if (hasPem && hasPkcs12)
                return ErrorJSON(Request, HTTPStatusCode.BadRequest, "Give either \"pem\" or \"pkcs12\", not both.");

            if (!hasPem && !hasPkcs12)
                return ErrorJSON(Request, HTTPStatusCode.BadRequest, "Give \"pem\" (certificate chain + private key) or \"pkcs12\" (base64 PKCS#12 bundle).");

            TSASigningIdentity? parsed = null;
            String?             error  = null;

            if (hasPem)
            {
                if (json["pem"]!.Type != JTokenType.String)
                    return ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"pem\" must be a PEM string.");

                String? privateKey = null;
                if (json["privateKey"] is JToken keyToken && keyToken.Type != JTokenType.Null)
                {
                    if (keyToken.Type != JTokenType.String)
                        return ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"privateKey\" must be a PEM string.");
                    privateKey = keyToken.Value<String>();
                }

                if (!TSASigningIdentity.TryFromPem(json["pem"]!.Value<String>()!, privateKey, $"uploaded by '{user.Id}'", out parsed, out error))
                    return ErrorJSON(Request, HTTPStatusCode.BadRequest, error);
            }
            else
            {
                if (json["pkcs12"]!.Type != JTokenType.String)
                    return ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"pkcs12\" must be a base64 string.");

                String? password = null;
                if (json["password"] is JToken pwdToken && pwdToken.Type != JTokenType.Null)
                {
                    if (pwdToken.Type != JTokenType.String)
                        return ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"password\" must be a string.");
                    password = pwdToken.Value<String>();
                }

                Byte[] pfxBytes;
                try
                {
                    pfxBytes = Convert.FromBase64String(json["pkcs12"]!.Value<String>()!.Trim());
                }
                catch (FormatException)
                {
                    return ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"pkcs12\" is not valid base64.");
                }

                if (!TSASigningIdentity.TryFromPkcs12(pfxBytes, password, $"uploaded by '{user.Id}'", out parsed, out error))
                    return ErrorJSON(Request, HTTPStatusCode.BadRequest, error);
            }

            try
            {
                var installed = await NTSServer.Host.ReplaceTSAIdentityAsync(parsed!, Persist: true);

                Log.Notice($"'{user.Id}' installed a new RFC 3161 TSA signing certificate: {installed.Subject} (issuer {installed.Issuer}), " +
                           $"valid until {installed.NotAfter:yyyy-MM-dd}, SHA-256 {installed.Fingerprint}" +
                           (installed.Chain.Count > 0 ? $", with {installed.Chain.Count} intermediate certificate(s)" : "") + ".",
                           "ntsserver", "tsa", "security");

                return JSONResponse(Request, HTTPStatusCode.OK, new JObject(
                                                                    new JProperty("certificate", NTSServerNode.TSACertificateJSON(installed))
                                                                ));
            }
            catch (Exception e)
            {
                parsed?.Dispose();
                return ErrorJSON(Request, HTTPStatusCode.InternalServerError, $"The TSA signing certificate could not be installed: {e.Message}");
            }

        }

        #endregion

        #region (private) PostSelfSignedTSACertificate(Request)

        /// <summary>
        /// Generate and activate a fresh self-signed ECDSA P-256 RFC 3161 TSA
        /// signing certificate, persisted to <c>ntsServer/tsa-signing.pfx</c>.
        /// </summary>
        private async Task<HTTPResponse> PostSelfSignedTSACertificate(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(NTSServerAccess.TimeServer), true, out var user, out var refused))
                return refused;

            try
            {
                var created = await NTSServer.Host.RegenerateTSAIdentityAsync();

                Log.Notice($"'{user.Id}' generated a new self-signed RFC 3161 TSA signing certificate: {created.Subject}, " +
                           $"valid until {created.NotAfter:yyyy-MM-dd}, SHA-256 {created.Fingerprint}.",
                           "ntsserver", "tsa", "security");

                return JSONResponse(Request, HTTPStatusCode.OK, new JObject(
                                                                    new JProperty("certificate", NTSServerNode.TSACertificateJSON(created))
                                                                ));
            }
            catch (Exception e)
            {
                return ErrorJSON(Request, HTTPStatusCode.InternalServerError, $"A new self-signed TSA signing certificate could not be created: {e.Message}");
            }

        }

        #endregion

    }

}
