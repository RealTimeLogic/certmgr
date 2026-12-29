# Certificate Manager

Certificate Manager is a free, local web application for issuing private server certificates. Use it for a development server, a laboratory network or an embedded device when you control which clients trust the certificate.

You can [run Certificate Manager from this repository](#quick-start) on **any platform supported by Mako Server**, including Linux, macOS and Windows. On Windows, you can also install the desktop app from the Microsoft Store.

[<img src="https://get.microsoft.com/images/en-us%20dark.svg" width="200" alt="Download Certificate Manager for Windows from the Microsoft Store" />](https://get.microsoft.com/installer/download/9npwppl20w1f?referrer=appbadge)

[Mako Server](https://makoserver.net/) can generate and store a new server key or [sign a request from a device](#sign-a-certificate-request-from-a-device) that keeps its own key. For keys created here, you can run a **hybrid post-quantum connection test** before deployment. The test works without installing a root certificate on your computer.

For an introduction to private certificates, see [How to act as a Certificate Authority (the Easy Way)](https://realtimelogic.com/articles/How-to-act-as-a-Certificate-Authority-the-Easy-Way).

## Quick start

You need [Mako Server](https://makoserver.net/download/overview/) with Barracuda App Server library version **7194 or later**, a writable data directory and a browser on the same computer. The hybrid test also needs a build with hybrid key exchange enabled for both the client and server. The library version alone does not guarantee that feature.

With `mako` on your command path, open a terminal in the repository root and run

```powershell
# Use the included local configuration and serve the contents of www at /.
mako -c mako.conf -l::www
```

Open [Certificate Manager on this computer](http://127.0.0.1:9357/). If Mako Server reports a different port, use the address from its startup log.

**Use a trusted computer.** Anyone with access to the local service can issue certificates and download server keys. There is no login. Keep the application and test listener on loopback and do not forward their ports.

### Issue and test your first certificate

1. Open **Certificate authorities**. Enter `Lab` for the authority name and `Lab Root` for the common name. The first is your label. The second appears in the public certificate. Keep the P-256 default and select **Create authority**.
2. On the authority page, select **Issue certificate**. Enter `localhost` as the primary name and `127.0.0.1` as an additional address. Select **Issue certificate**.
3. On the certificate page, select **Test hybrid connection**. Mako Server starts a temporary local listener and connects to it. Look for **Hybrid key exchange verified** and the negotiated group, such as `X25519MLKEM768`.
4. Select **Stop listener** when you finish. You can repeat the test from **Test certificate**. Starting another test replaces the running one.

For a device or service, enter the name clients actually use, such as `gateway.example.internal`. Include every additional name and Internet Protocol version 4 (IPv4) address clients use. The primary name goes into the certificate’s Subject Alternative Name field automatically. The built-in test connects locally even if the device name resolves elsewhere.

The list can contain up to 16 distinct entries and 255 characters after normalization, including the separators and the `IP:` prefix added to addresses. Separate entries with commas, semicolons or new lines. The server certificate must expire before its authority.

### Sign a certificate request from a device

Choose **Sign Certificate** when a device already has a private key. The device creates a certificate signing request (CSR) containing its public key, identity and requested names. **Keep the private key on the device.**

1. Open **Sign Certificate** in the left menu or on the authority page. Choose a signing authority in the same key family as the device and set the validity in days.
2. Drop one text-format (PEM) request on the page, select **Choose file**, or paste the entire request including the `BEGIN CERTIFICATE REQUEST` and `END CERTIFICATE REQUEST` lines. With JavaScript disabled, use the paste box.
3. Select **Review request**. Check the subject, public key type, authority, dates and every host name and address against the device’s enrollment information. A valid request signature proves possession of the key. You decide which names the device may use.
4. Confirm the identity and select **Sign and download (.pem)**. Install the downloaded certificate on the device with its original key. Give clients the issuing public root from the authority page.

The review lasts 10 minutes. A new review in the same session replaces the previous one. Review alone consumes no serial number. Signing reserves a unique number from the same sequence as **Issue certificate**. The audit log records the authority, number, outcome and, on success, the issued certificate’s SHA-256 fingerprint.

**Save the download.** Certificate Manager keeps the request temporarily in memory. It saves neither the request nor the resulting certificate in SQLite. These certificates do not appear under **Certificates**. If you lose the download, signing again issues a new certificate with a new serial. Testing and combined SharkSSL certificate and key downloads require the server key and are available only for certificates generated here.

Use a [PKCS #10 request](https://www.rfc-editor.org/rfc/rfc2986.html) in a single [PEM block](https://www.rfc-editor.org/rfc/rfc7468.html#section-7) up to 8 KB.

- Include a subject, such as a common name, and 1 to 16 host names or IPv4 addresses in Subject Alternative Names. The common name alone is insufficient.
- Use a P-256 or P-384 key with an elliptic-curve authority, or an RSA-2048 or RSA-3072 key with an RSA authority.
- Use standard, single-valued subject fields with simple text. The signer’s directory string format excludes characters such as `&` and accented letters. Omit challenge passwords, wildcards, unsupported name types and critical extension requests. The authority sets the server permissions.

## What the hybrid test verifies

Transport Layer Security (TLS) uses a certificate to authenticate a server and a key exchange to establish the connection’s secret. Hybrid post-quantum cryptography (PQC) combines an elliptic-curve exchange with the [Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final).

Certificate Manager opens a fresh connection, trusts the issuing root for that check, verifies the primary server name and certificate validity, and requests a local resource. It reports success only for TLS 1.3 with a confirmed [hybrid group](https://www.rfc-editor.org/rfc/rfc10024.html#section-4.2).

| Group | Traditional component | Post-quantum component |
| --- | --- | --- |
| `X25519MLKEM768` | X25519 | ML-KEM-768 |
| `SecP256r1MLKEM768` | P-256 | ML-KEM-768 |
| `SecP384r1MLKEM1024` | P-384 | ML-KEM-1024 |

The result applies to that connection. Your browser and deployed clients negotiate their own connections and can use a traditional exchange. The listener does not enforce hybrid-only access. The certificate keeps its original signature algorithm. Certificate Manager does not issue hybrid-signed certificates.

If the result is **Hybrid key exchange unconfirmed**, read the message on the test page. Check the computer’s clock, the certificate’s validity and the Mako Server build. A running listener alone does not prove that a hybrid exchange occurred. Stop the listener when you are done, including after an unsuccessful check.

### Open the test in a browser

Click either copy of the listening address on **Test a server certificate**. Your browser checks the certificate independently. It can warn even after Mako Server reports success. The browser must trust the issuing root, and the [name or address in the link must match the certificate](https://www.rfc-editor.org/rfc/rfc9525.html#section-6).

Expand **How to avoid a certificate warning** for instructions specific to the running test. For example, if the certificate covers `device.test` and the listener is on `127.0.0.1:9000`, follow these steps on a test computer you control.

1. Download the public root from the test page. Compare its SHA-256 fingerprint with the one on the authority page. If they match and you trust this authority, install the root in the trusted certificate store your browser uses. On Windows, select [Current User](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/local-machine-and-current-user-certificate-stores) and **Trusted Root Certification Authorities**.
2. As an administrator, add `127.0.0.1 device.test` on a new line in your hosts file. On [Windows](https://learn.microsoft.com/en-us/windows/powertoys/hosts-file-editor), the file is usually `C:\Windows\System32\drivers\etc\hosts`. On macOS and [Linux](https://man7.org/linux/man-pages/man5/hosts.5.html), use `/etc/hosts`. Save the file before clicking the name link. Otherwise the name may lead to a different server.
3. Open the `device.test:9000` link. The browser checks `device.test` even though the connection goes to `127.0.0.1`. If a warning remains, check the name, root and validity dates before continuing.

For the [first certificate](#issue-and-test-your-first-certificate), both `localhost` and `127.0.0.1` are on the certificate, so you can skip the hosts file step. Remove any temporary hosts entry and trusted root when you finish. The built-in check needs neither change.

## Deploy a server certificate

A private certificate authority signs certificates for your clients to trust. Install its **public root** only on clients that should accept certificates from that authority. Check the root fingerprint against the authority page before trusting it. Remove the root from test clients when you no longer need it.

Choose files according to the destination software. Privacy-Enhanced Mail (PEM) files contain text. A `.cer` file contains the same public certificate in binary form.

| Where to look | File | Use |
| --- | --- | --- |
| Authority | Root certificate, PEM or binary `.cer` | Configure trust on a client. |
| Authority | SharkSSL trust list (binary) | Load the public root on a SharkSSL client. |
| Authority | SharkSSL CA header (.h) | Compile the same public trust list into a C client. |
| Certificate | Server certificate, PEM or binary `.cer` | Install the server identity. |
| Certificate | Complete certificate chain, PEM | Supply the server certificate followed by the root when the destination requests both. |
| Certificate | Private key, PEM | Install alongside the corresponding server certificate. |
| Certificate | SharkSSL certificate and key (.bin) | Load the server certificate and its private key together from a binary file. |
| Certificate | SharkSSL server certificate header (.h) | Compile the server certificate and its private key into a C server. |

**Every file under Downloads with a private key contains the unencrypted server key.** Keep the PEM key, SharkSSL server binary and server header out of source control and remove extra copies. Anyone who can extract that key from a file, build artifact or firmware image can impersonate the server. Each key download requires a form from your current browser session and creates an audit record. Authority private keys cannot be downloaded.

**Issue certificate** generates a key using the same algorithm and size as the root. You can choose elliptic curves P-256 or P-384, or the RSA public-key algorithm with 2048 or 3072 bits. Client authentication, code signing, IPv6 certificate addresses, intermediate authorities and combined `.p12` or `.pfx` files are outside its scope. The detail pages separate the issuance record from selected fields Mako Server read from the certificate.

## Use the headers in SharkSSL C code

Download the header for each device's role. The two examples use separate programs. Pass an initialized `SharkSsl` object to the appropriate function before creating connections. Check the return value and stop setup on failure.

### Client

Under **Certificate authorities**, open the authority that issued the server certificate. Select **SharkSSL CA header (.h)** and save it as `ca.h`. CA stands for certificate authority. This file contains only the public trust list.

```c
#include "SharkSSL.h"
#include "ca.h"

int installTrust(SharkSsl *client)
{
   return SharkSsl_setCAListEx(client, certmgr_ca_list, sizeof certmgr_ca_list);
}
```

After the handshake, use `SharkSslCon_trusted` with the expected server name and check the trust result before sending application data. Enable date checking and supply a reliable clock.

### Server

Under **Certificates**, open the server certificate and find **Downloads with a private key**. Choose one of the following files. Each contains the server certificate and matching private key.

- **SharkSSL certificate and key (.bin)** is for a server that loads its identity from a file or a separate flash region. Pass the bytes and their full length to `SharkSsl_addCertificateEx`. Keep the buffer valid and unchanged until the SharkSSL object is destroyed.
- **SharkSSL server certificate header (.h)** contains the same bytes in a C array. To compile them into the server, save the file as `server.h` in a protected build directory and use the following example.

```c
#include "SharkSSL.h"
#include "server.h"

int installIdentity(SharkSsl *server)
{
   return SharkSsl_addCertificateEx(server, certmgr_server_cert, sizeof certmgr_server_cert);
}
```

Each header defines a `static const unsigned char` array. Include it in one C source file to avoid duplicate copies. Renaming a file leaves the array name unchanged. Use a separate identity for each device. When you replace the server certificate, update the binary file or rebuild with the new header. Clients can keep the same trust list if the issuing root stays the same.

The examples use the length-checked SharkSSL functions. For older versions, see the [SharkSSL certificate management guide](https://realtimelogic.com/ba/doc/en/C/shark/certmanagement.html) for the corresponding `SharkSsl_setCAList` and `SharkSsl_addCertificate` calls.

## Configure Mako Server

The included [mako.conf](mako.conf) binds the administration page to `127.0.0.1` on port `9357`. The separate secure administration port is disabled. A temporary test uses its own secure port.

| Mako Server option | Type | Setting |
| --- | --- | --- |
| `host` | String | Keep `"127.0.0.1"` for local administration. |
| `port` | Integer | The example uses `9357`. Choose an available web port. |
| `sslport` | Integer | The example uses `0` to disable this port. |
| `dbdir` | Optional string | Existing base directory for the `data/` subdirectory. If omitted, Mako Server uses its standard data location. On Windows, use a path such as `/C/ProgramData/RealTimeLogic/CertificateManager`. |

To change an application setting, add an optional `certmgr` table to `mako.conf` and restart Mako Server. For example, to reserve a different range for certificate tests, add

```lua
-- Try ports 9500 through 9504 when starting the local test listener.
certmgr = { testPort = 9500, testPortCount = 5 }
```

All entries are optional. Omitted settings keep their defaults.

| Option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `keyMode` | String | `"unique"` | Protect new keys for this computer. Use `"global"` only for planned portability within a configured trust domain. |
| `testAddress` | String | `"127.0.0.1"` | Numeric loopback address on this computer. |
| `testPort` | Integer | `9000` | First secure test port, 1024 to 65535. |
| `testPortCount` | Integer | `20` | Number of consecutive ports to try, 1 to 100. The last port cannot exceed 65535. |
| `busyTimeout` | Integer | `3000` | SQLite wait time in milliseconds, 100 to 30000. |
| `maxAuthorities` | Integer | `100` | Authority record limit, 1 to 10000. |
| `maxCertificatesPerAuthority` | Integer | `10000` | Certificate records per authority, 1 to 1000000. Includes failed and pending requests. |

## Key and database safety

The startup log shows the location of `certmgr.sqlite.db`. Keep it outside `www/` and restrict access to the account running Mako Server. It holds certificates, audit records, encrypted private keys and references to keys that Mako Server can recreate.

- **Unique mode** is the default. When Mako Server provides the required signing service, the database stores only a reference for each new elliptic-curve authority key. Mako Server recreates the key on this computer when needed. It protects other stored keys, including all server keys, with authenticated encryption tied to this computer.
- **Global mode** protects new keys with authenticated encryption shared within an administrator-configured Mako Server trust domain. Choose this mode before creating the first authority if you need recovery on another computer. Use a new, empty `dbdir` and test recovery with the intended installation.

Changing the setting or upgrading Mako Server leaves existing records under their original protection. A database with device-bound authority references cannot start in global mode or on a build missing the signing service. Restore the original configuration to continue using that database. Creating a replacement authority requires distributing a new public root.

For an offline backup, stop Mako Server, copy the complete database to protected storage and preserve the installation identity or trust-domain configuration needed to recover the keys. Test a restore in isolation. A unique-mode database copy alone cannot recover those keys on another computer.

If **Issue certificate** stops after reserving a serial number, the next startup marks that record as failed. An interrupted **Sign Certificate** operation can leave a reservation in the audit log without a completion event. Serial numbers are never reused. A gap is expected after a failed request.

## Other ways to run the application

To use [the /certmgr/ address](http://127.0.0.1:9357/certmgr/), stop the first instance and run

```powershell
# Mount the same application below /certmgr/ on the local server.
mako -c mako.conf -lcertmgr::www
```

To create a package with the `zip` utility, start in the repository root and use a new archive name so it contains no obsolete files.

```bash
# Include the hidden .preload and .lua resources at the archive root.
(cd www && zip -q -r ../certmgr.zip .)
# Leave the configuration and writable database outside the package.
mako -c mako.conf -l::certmgr.zip
```

For a packaged application under `/certmgr/`, use `-lcertmgr::certmgr.zip`.
