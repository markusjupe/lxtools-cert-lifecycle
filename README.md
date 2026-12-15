# LXTools Certificate Lifecycle

*Certificate expiry, chain & SSL profile mapping*

**Web UI for the TLS certificate lifecycle of an F5 BIG-IP: expiry, chain check, mapping of certificates to client-ssl / server-ssl profiles and virtual servers, Installed as an iApps LX package directly on the device.**

> **For lab / debug use only.** Community tool – not an F5 product and not supported by F5.

## About

It reads all certificates from the filestore, resolves where each one is used (client-ssl cert-key-chain, chain, CA file, client-cert-CA, server-ssl, HTTPS monitors → virtual servers) and shows what expires when and which TLS configurations have chain or configuration problems.

- **Runs on:** BIG-IP with iApps LX / restnoded, opened from *Applications LX*
- **Uses:** the existing GUI session of the logged-in user. No separate login, no stored credentials
- **Does not change the BIG-IP configuration.** Renewal commands are generated for review only.
- **Status:** version 1.1.0, tested against a simulated iControl REST API with a lab PKI. Not yet tested on a real BIG-IP

| | |
|---|---|
| Version | 1.1.0 |
| Package | `lxtools-cert-lifecycle-1.1.0-1.noarch.rpm` |
| Type | iApps LX / iControl LX extension (presentation + Node.js worker) |
| User interface | English, embedded in the BIG-IP GUI (iApps › Application Services › Applications LX) |
| Authentication | existing session of the BIG-IP GUI (no separate login) |

---

## Features

### Certificates view
- **KPI tiles** (clickable filters): expired, ≤ critical, ≤ warning, ≤ notice, valid, not referenced, chain/config issues
- **Expiry timeline** for the next 12 months, split into *in use* and *not referenced*; click a month to filter
- **Table** with certificate, CN, issuer, expiry date, days left, key (RSA size / EC curve), usage (objects · virtual servers) and status badges
- Filter by text (name, CN, SAN, issuer, serial, fingerprint), partition, state, *in use only*, *show bundles*
- **Thresholds** (default 14 / 30 / 90 days) adjustable, stored in the browser

### SSL Profiles view
One row per cert-key-chain entry (e.g. RSA and ECDSA in the same profile), server-ssl profile and HTTPS monitor, with certificate, chain, expiry, attached virtual servers and the result of the **quick chain check**:

| Check | Severity |
|---|---|
| Certificate or chain object not found | error |
| Certificate expired / ≤ critical | error |
| RSA key < 2048 bit | error |
| Configured chain does not contain the issuer of the certificate | error |
| Chain certificate expired | error |
| Certificate ≤ warning threshold | warn |
| No chain configured although the issuer is an intermediate (client-ssl) | warn |
| Chain certificate expires before the leaf | warn |
| SNI server name not covered by SAN/CN | warn |
| No DNS SAN on a client-ssl leaf | warn |
| Self-signed certificate on client-ssl | warn |
| Client certificate authentication without ca-file, server-ssl `require` without ca-file | warn |
| ca-file / client-cert-ca expiring | warn / error |
| Root included in the chain, chain contains unrelated certificates or the leaf | info |
| server-ssl `peer-cert-mode ignore`, missing `authenticate-name`, expired/untrusted response control `ignore` | info |
| Profile not attached to a virtual server (or parent profile) | info |

### Details panel
- Certificate details (subject, issuer, SAN, key, serial, SHA-256 fingerprint), bundle members
- **Used by:** every object with role (`cert`, `chain`, `ca-file`, `client-cert-ca`) and its virtual servers
- **Deep verify (openssl on the device)** via the worker:
  - trust path to a selectable trust bundle (default `/Common/ca-bundle.crt`), with purpose `sslserver` (client-ssl) or `sslclient` (server-ssl, monitor)
  - *chain-only* verification: is the leaf signed by the configured chain (`-partial_chain`)
  - order of the chain file, SHA-1/MD5 signatures, chain embedded in the certificate file
- **Renewal record** (Markdown change record with affected objects, preconditions and commands) and **tmsh** (import, switch, verify with `openssl s_client`, save/config-sync, rollback, clean-up)

### Export / Import
- CSV certificates, CSV profile/virtual server mapping, Markdown report with findings, JSON (re-importable)
- Import of this tool's JSON export (full analysis offline, e.g. on a consultant laptop) or of `GET /mgmt/tm/sys/file/ssl-cert`
- Exports contain no private keys and no passphrases (only the flag that a passphrase is set)

## Architecture

```
Browser (BIG-IP GUI session)
   │  same origin, session cookie
   ▼
https://<bigip>/iapps/lxtools-cert-lifecycle/index.html     ← presentation (static HTML/CSS/JS)
   │
   ├── GET  /mgmt/tm/sys/file/ssl-cert?expandSubcollections=true   ← certificates, bundles
   ├── GET  /mgmt/tm/ltm/profile/client-ssl?expandSubcollections=true
   ├── GET  /mgmt/tm/ltm/profile/server-ssl
   ├── GET  /mgmt/tm/ltm/monitor/https
   ├── GET  /mgmt/tm/ltm/virtual?expandSubcollections=true         ← profile assignment
   ├── GET  /mgmt/tm/sys/global-settings, /sys/version             ← hostname, version
   └── /mgmt/shared/lxtools/cert-lifecycle                                 ← own iControl LX worker
          GET    status, openssl version, registration
          POST   {"action":"verify", cert, chain, trust, purpose}  → openssl x509 / verify
          DELETE remove the Applications LX entry
```

- The worker **does not change the BIG-IP configuration** and **does not read private keys**. It writes no files of its own.
- File paths are never taken from the request. The worker validates the object path, looks the object up via iControl REST and only uses the returned `cachePath` if it lies in `/config/filestore/files_d/<partition>_d/certificate_d/`. openssl runs via `execFile` (no shell) with a timeout.
- On start, the worker registers an iApps LX block "LXTools Certificate Lifecycle" (noop processor) so the UI appears under *Applications LX*.

## Installation

### Option A – GUI
1. Enable the menu once (Bash on the BIG-IP): `touch /var/config/rest/iapps/enable`
2. **iApps › Package Management LX › Import** → select the RPM → **Upload**
3. After about 10 seconds, **iApps › Application Services › Applications LX › LXTools Certificate Lifecycle** appears

### Option B – CLI
```bash
scp lxtools-cert-lifecycle-1.1.0-1.noarch.rpm root@<bigip>:/var/config/rest/downloads/

curl -sku admin -H "Content-Type: application/json" -X POST \
  https://localhost/mgmt/shared/iapp/package-management-tasks \
  -d '{"operation":"INSTALL","packageFilePath":"/var/config/rest/downloads/lxtools-cert-lifecycle-1.1.0-1.noarch.rpm"}'

curl -sku admin https://localhost/mgmt/shared/iapp/package-management-tasks/<id>   # expect "FINISHED"
curl -sku admin https://localhost/mgmt/shared/lxtools/cert-lifecycle                       # expect "verify": true
```

Open via GUI → *Applications LX* → **LXTools Certificate Lifecycle**, or directly at `https://<bigip>/iapps/lxtools-cert-lifecycle/index.html`.

## Update and uninstall

```bash
# remove the Applications LX entry (only for a final uninstall)
curl -sku admin -X DELETE https://localhost/mgmt/shared/lxtools/cert-lifecycle

# remove the package
curl -sku admin -H "Content-Type: application/json" -X POST \
  https://localhost/mgmt/shared/iapp/package-management-tasks \
  -d '{"operation":"UNINSTALL","packageName":"lxtools-cert-lifecycle-1.1.0-1.noarch"}'
```

**HA:** the package is not distributed by config sync. Install it on each peer (the data shown is identical after sync).

## Limitations

- **"Not referenced"** only covers client-ssl, server-ssl and HTTPS monitors. Certificates can also be used by APM / SSO / SAML, OCSP and CRL objects, remote logging (TLS), LDAP / RADIUS server SSL, iRules, ASM/Advanced WAF, device trust and others. Check before deleting.
- The management GUI certificate (`/config/httpd/conf/ssl.crt/server.crt`) and device trust certificates are not in the filestore and are not shown.
- The quick chain check compares names returned by iControl REST. Signatures are only checked by *Deep verify*.
- Bundle members are read from the `bundle-certificates` sub-collection where TMOS returns it. Otherwise use *Deep verify*.
- Certificate/key match (modulus) is not checked, because the worker does not read private keys.
- Profile inheritance: iControl REST returns effective values; parent profiles without virtual servers are marked as *info*.

## Security

- No credentials stored; all REST calls run with the session and role of the logged-in user
- The worker endpoint runs restjavad-internally with local admin rights to read certificate objects. Certificates are public data, but in multi-tenant setups (partitions with separate administrators), restrict access to `/mgmt/shared/lxtools/cert-lifecycle` or do not install the package
- Exports describe the TLS configuration (names, addresses, issuers) – classify and store them accordingly
- Generated tmsh commands are proposals: `replace-all-with` rewrites **all** cert-key-chain entries of a profile, and entries with a key passphrase get a `<PASSPHRASE>` placeholder

## Build from source

```bash
./build.sh            # requires rpmbuild; output: dist/*.rpm + SHA256SUMS
```

## Project structure

```
lxtools-cert-lifecycle.spec
build.sh
src/nodejs/certLifecycleWorker.js       iControl LX worker (status, verify, Applications LX)
src/presentation/index.html             UI (single file, no external dependencies)
```

## Disclaimer

Provided "as is" without warranty. Not affiliated with or supported by F5, Inc. F5 and BIG-IP are trademarks of F5, Inc. Test in a lab before any production use.
