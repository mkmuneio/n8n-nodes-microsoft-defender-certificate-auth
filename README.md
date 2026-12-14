# Microsoft Defender certificate authentication for n8n

Use a Microsoft Entra application certificate to authenticate n8n's HTTP
Request node with the Microsoft Defender for Endpoint API. The credential
exchanges a signed client assertion for an app-only access token, so scheduled
workflows can run without a user sign-in or a client secret.

This community package is for **self-hosted n8n** and Microsoft's commercial
Defender for Endpoint API. It uses the
`https://api.securitycenter.microsoft.com/.default` scope with
`https://api.security.microsoft.com` and its supported regional hosts.
[Microsoft Defender for Endpoint API reference](https://learn.microsoft.com/en-us/defender-endpoint/api/exposed-apis-list)

## Install on self-hosted n8n

You need administrator access to an existing self-hosted n8n instance and a
Microsoft Entra app registration with admin-consented Defender permissions.
Install the extension once per n8n instance, then select the credential in any
HTTP Request node that needs it.

The packaged extension was tested on n8n 2.39.6 and 2.50.10 with simulated Entra
and Defender endpoints, including n8n's credential test and token refresh.

Download the versioned `.tgz` from
[GitHub Releases](https://github.com/mkmuneio/n8n-nodes-microsoft-defender-certificate-auth/releases)
when available, or build it from this repository with Node.js 24 and npm.

```sh
git clone https://github.com/mkmuneio/n8n-nodes-microsoft-defender-certificate-auth.git
cd n8n-nodes-microsoft-defender-certificate-auth
npm ci --ignore-scripts
npm pack
```

For a host install, extract the tarball as the user that runs n8n. Adjust
`extension` if your n8n instance uses a different custom-node directory. For
Docker Compose, set `extension=./defender-certificate-auth` and extract from the
directory containing your Compose file, using the path to your tarball.

```sh
extension="$HOME/.n8n/custom/defender-certificate-auth"
mkdir -p "$extension"
tar -xzf n8n-nodes-microsoft-defender-certificate-auth-0.3.0.tgz \
  -C "$extension" --strip-components=2 package/dist
```

For Docker Compose, add the mount and environment variable to your existing
n8n service. Keep the existing data volume and other settings.

```yaml
services:
  n8n:
    volumes:
      - ./defender-certificate-auth:/opt/defender-certificate-auth:ro
    environment:
      N8N_CUSTOM_EXTENSIONS: /opt/defender-certificate-auth
```

If `N8N_CUSTOM_EXTENSIONS` is already set, append the new path separated by a
semicolon. Restart n8n after a host install or run `docker compose up -d n8n`
to apply the Compose change, using your service name. In queue mode, install
the same version on each main, worker, and webhook process that loads or
executes workflows.
[n8n custom extension locations](https://docs.n8n.io/hosting/configuration/configuration-examples/custom-nodes-location/)

If you already installed a package that provides the
`microsoftDefenderServicePrincipalApi` credential type, replace that copy of the
extension. The credential type and its saved fields use the same identifiers.

## Configure Microsoft Entra

1. Register a single-tenant application in **Microsoft Entra ID → App
   registrations**. Copy its **Directory (tenant) ID** and **Application
   (client) ID**.
2. Under **Certificates & secrets → Certificates**, upload the public X.509
   certificate for the RSA key that n8n will use. Keep the private key in a
   protected location. [Microsoft Entra certificate credentials](https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials)
3. Under **API permissions → Add a permission → APIs my organization uses**,
   select **WindowsDefenderATP** and grant the **Application permissions**
   required by your Defender endpoints. Have an administrator grant consent.

If you need a certificate for evaluation, OpenSSL can generate an encrypted RSA
key and a matching self-signed certificate. Run this in a protected directory.

```sh
umask 077
openssl req -x509 -newkey rsa:2048 -sha256 -days 90 \
  -subj '/CN=n8n-defender' -keyout defender-key.pem -out defender-cert.pem
```

Upload `defender-cert.pem` to Entra. Use `defender-key.pem` and its passphrase in
n8n. The credential also accepts unencrypted RSA PKCS#8 PEM keys.

## Make a read-only request in n8n

1. In **Credentials**, create **Microsoft Defender Service Principal API**.
   Enter the tenant and application IDs, the private key PEM and its passphrase
   if encrypted, and the matching public certificate PEM. Include the
   `BEGIN` and `END` lines. Choose **Worldwide** or the regional endpoint your
   workflows use.
2. Add an **HTTP Request** node with method **GET** and URL
   `https://api.security.microsoft.com/api/alerts`. Substitute the selected
   regional host if applicable. Enable **Send Query Parameters** and add
   `$top` with value `1`.
3. Set **Authentication** to **Predefined Credential Type**, select **Microsoft
   Defender Service Principal API**, and choose your saved credential. Execute
   the node. A successful request returns HTTP 200, including when the alert list
   is empty.

n8n's built-in credential test calls the same alerts endpoint. An app with
permissions limited to other Defender resources can test against an endpoint
it is authorized to use by executing an HTTP Request node directly.
Microsoft's quickstart uses `Alert.Read.All`, while its List alerts reference
lists `Alert.ReadWrite.All`. If alert access is outside your intended scope,
use a read-only endpoint covered by your app's permissions. For example, an
app with `Machine.Read.All` can call `GET /api/machines?$top=1`.
[Microsoft quickstart](https://learn.microsoft.com/en-us/defender-endpoint/api/api-hello-world) ·
[List alerts](https://learn.microsoft.com/en-us/defender-endpoint/api/get-alerts) ·
[List machines](https://learn.microsoft.com/en-us/defender-endpoint/api/get-machines)

| Symptom                                   | Check                                                                                                                                                                                   |
| ----------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Credential is missing from the picker     | Verify that n8n can read both the `credentials/` and `nodes/` directories in the installed extension, then restart.                                                                     |
| Microsoft Entra rejects the token request | Check the tenant and client IDs, the uploaded public certificate, and the certificate validity dates. The error includes the Entra error code when available.                           |
| Defender returns 403                      | Check the application's Defender permissions, admin consent, and whether the endpoint accepts the Defender for Endpoint scope. Microsoft Graph and Defender XDR use separate audiences. |
| The request host is rejected              | Use HTTPS and the exact Defender host selected in the credential. Redirects are disabled for authenticated requests.                                                                    |
| A request fails with a TLS error          | Check the host clock and trusted CA certificates. The credential requires TLS certificate validation.                                                                                   |

## Production use

- Use a dedicated Entra app with the minimum permissions the workflow needs.
  Use separate app registrations for read-only workflows and workflows that
  perform changes in Defender.
- Keep the private key and passphrase in n8n's credential store. Restrict
  credential access to the projects that use it and protect your instance's
  encryption key and backups.
  [n8n encryption key configuration](https://docs.n8n.io/hosting/configuration/configuration-examples/encryption-key/)
- The credential sends a short-lived RSA-PSS (`PS256`) client assertion to Entra
  and attaches the resulting bearer token only to the selected Defender HTTPS
  origin. If you set **Allowed HTTP Request Domains** to **Specific Domains**,
  include `login.microsoftonline.com` and the selected Defender hostname.
  [Microsoft Entra assertion format](https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials)
- Before expiry, upload the replacement public certificate to Entra, update
  the key and certificate in n8n, and run a credential test and a read-only
  workflow before removing the old certificate.

## Development

Use Node.js 24, npm, and OpenSSL.

```sh
npm ci --ignore-scripts
npm run lint
npm test
npm pack --dry-run
```

The tests generate short-lived certificates with OpenSSL and mock Microsoft
responses. They cover assertion signing, certificate and key validation, token
exchange, and request authentication.

[MIT License](LICENSE)
