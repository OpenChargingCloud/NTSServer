# Working on NTSServer

This repository is the time server of the OpenChargingCloud: a WWCP_Node that
hands out time over NTS and NTP, with a JSON API, a web interface, commands and
an optional RFC 3161 Time Stamp Authority. It is a library. The program that
runs it is [NTSServerCLI](https://github.com/OpenChargingCloud/NTSServerCLI).
Use English for code, comments, documentation and commit messages.

## Find the right file

| Area | Where |
| --- | --- |
| The node: how it is made, started, reloaded, and how its settings are changed while it runs | `NTSServer/NTSServerNode.cs` |
| Norn's server: made, started, made anew | `NTSServer/TimeServerHost.cs` |
| The `ntsServer` section of the configuration file | `NTSServer/Settings/TimeServerSettings.cs` |
| The clock handed out | `NTSServer/Clock/ServedClock.cs` |
| Following upstream servers | `NTSServer/Clock/UpstreamDiscipline.cs` |
| Leap seconds, and what the answers say of the clock | `NTSServer/Clock/LeapSecond.cs`, `NTSServer/Clock/ClockDescription.cs` |
| The certificate of NTS-KE and NTP over TLS | `NTSServer/NTSKETLSIdentity.cs` |
| The keys responses are signed with | `NTSServer/SigningKeys.cs` |
| The certificate of the Time Stamp Authority | `NTSServer/TSASigningIdentity.cs` |
| NTS-KE and NTP over SSH, and who may use them | `NTSServer/SecureShell/` |
| Resources and roles | `NTSServer/NTSServerAccess.cs` |
| JSON API below `/api/v1/ntsServer` | `NTSServer/HTTPAPI/NTSServerHTTPAPI.cs` |
| Commands (`timeServer`, `masterKeys`, `signingKeys`, `ntsClients`) | `NTSServer/CommandLine/` |
| Web interface (TypeScript, SCSS) | `NTSServer/Frontend/src/`, its tests beside the pages |
| Tests of the node | `NTSServerTests/` |

Much of what it does is not here. Fix it where it is:

| What | Repository |
| --- | --- |
| Switches of the program, the systemd units, what the console says at a start | NTSServerCLI |
| Accounts, log, certificate store, name servers, NTS groups, the SSH server | WWCP_Node, and the shared part of the web interface in its `Frontend/` |
| The protocols: NTS-KE, NTP, cookies, AEAD | Norn |
| Time stamps | Urdr |
| HTTP, TLS, SSH, DNS, sockets | Hermod |

## Build and test

This repository has no solution, no CI and no submodules. It refers to Hermod,
Norn, Styx, Urdr and WWCP_Node as folders beside it, and those need more. The
easy way is a checkout of NTSServerCLI with its submodules, where this is
`libs/NTSServer`. You need the .NET 11 SDK and Node 22 or newer. From here:

```sh
dotnet build NTSServerTests/NTSServerTests.csproj --configuration Release
dotnet test NTSServerTests/NTSServerTests.csproj --configuration Release --no-build
```

- Run one test class with `--filter FullyQualifiedName~SettingsTests`.
- The build runs `npm ci` and `npm run build` when the inputs of the web
  interface changed, those in WWCP_Node among them.
  `-p:SkipFrontendBuild=true` embeds what is in `dist/` instead.
- For a change of the web interface, run in `NTSServer/Frontend`:

  ```sh
  npm run typecheck
  npm run typecheck:test
  npm test
  ```

- The CI of NTSServerCLI runs all of this on Windows and Debian 13, with the
  commit it pins. A change here is not tested there before the pin is moved.

## Rules to keep

- **Nothing unsynchronized is handed out.** In upstream mode no server runs
  before the first usable round and after the holdover. Clients find nobody and
  ask another server.
- **The clock of the machine is never set.** The time handed out is corrected on
  top of it, and slewed. It jumps only for a difference too large to slew away.
- **A change of the settings takes effect completely or not at all.** It is
  applied, then written to the file. When one of them fails, the settings before
  it are put back, and the answer says why. Keep that order.
- **Unknown keys and values of a wrong type are refused**, also in nested
  objects. A typo must not become a default.
- **A new setting has many places**: `TryParse`, `ToJSON`,
  `ApplyAsync` in `NTSServerNode.cs`, the settings page of the web interface, the
  tests, and the README of NTSServerCLI. Changes are found by comparing what
  `ToJSON` says: a setting missing there is one whose change nobody notices.
- **What Norn can take while it runs is handed to the running server**: the
  description of the clock and the TLS identity. Make the server anew only for
  what it reads when it is made, such as ports. Cookies, signing keys and
  counters have to survive that.
- **Keys and certificates survive a restart.** Clients pin them. A signing key is
  retired and never deleted, and a new one begins a day later, unless it is to
  replace one that may have been read.
- **Private keys stay in files only the owner may read**, written to a new file
  that then replaces the old one. They never go into the log, the JSON API or an
  error message. Name a key by its id or fingerprint.
- **Paths of files are not changed over HTTP.** The PEM files of NTS-KE are named
  on the command line or in the configuration file.
- **Every route asks for a permission** of `NTSServerAccess`. An NTS client that
  signs in over SSH gets the time subsystems, and no command line and no SFTP.
- **`NTSServerKind` stays as it is.** Its organization is written into the
  accounts file at the first start.
- **A command is a new file** in `NTSServer/CommandLine/` and is found by itself.
  It is there at the console and over SSH.

## Write tests

- Add a test that fails without the change.
- Tests stay on this machine. The upstream server of a test is a second server
  started by it.
- Start a node with `Started(…)` of `NTSServerNodeTests`, which gives it a
  directory and ports of its own. Take UDP ports from `UDPPorts`.
- `NTSServerConformance.cs` runs the tests every kind of node has to pass. They
  come from `WWCP_Node_TestKit`, so a failure may belong there.

## Style

Follow the code around you: block-scoped namespaces, `#region` sections, framework
type names (`String`, `Int32`, `Boolean`), aligned declarations, parameters in
PascalCase, and XML documentation. New files start with the AGPL header of the
existing ones. A comment says why, not what. Keep the line endings a file has.

## Prepare the change

- Update [README.md](README.md) here when a file or an area is added, and the
  README of NTSServerCLI for what an operator configures or sees.
- Do not commit or push unless you are asked to. Never force-push.
- As a submodule this may be on a detached HEAD: check out `master` and fetch
  before you commit. Push here first, to every remote that is configured, and
  move the pin in NTSServerCLI afterwards.
- Vulnerabilities are reported privately. See [SECURITY.md](SECURITY.md).
- State which checks you ran and which you left out.
