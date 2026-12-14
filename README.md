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

## Why this credential exists

In the n8n versions checked (2.39.6 and 2.50.11), the generic **OAuth2 API**
credential can request an app-only Defender token using a client secret and a
configurable scope. The built-in **Microsoft Entra Service Principal**
credential supports certificates for app-only Microsoft Graph access and
derives its token audience from the selected Graph host. This extension adds
a predefined credential that pairs an Entra certificate with the Defender for
Endpoint token audience.
[n8n generic OAuth2 setup](https://docs.n8n.io/integrations/builtin/credentials/httprequest/#client-credentials-grant-type) ·
[n8n Microsoft Entra Service Principal](https://docs.n8n.io/integrations/builtin/credentials/microsoftentraserviceprincipal/) ·
[Microsoft Defender app-only authentication](https://learn.microsoft.com/en-us/defender-endpoint/api/exposed-apis-create-app-webapp)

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

### Docker Compose

From the directory containing your Compose file, set `archive` to the downloaded
or built tarball and extract it.

```sh
archive=/path/to/n8n-nodes-microsoft-defender-certificate-auth-0.3.0.tgz
mkdir -p ./defender-certificate-auth
tar -xzf "$archive" -C ./defender-certificate-auth --strip-components=2 package/dist
```

Add the mount and environment variable to your existing n8n service.

```yaml
services:
  n8n:
    volumes:
      - ./defender-certificate-auth:/opt/defender-certificate-auth:ro
    environment:
      N8N_CUSTOM_EXTENSIONS: /opt/defender-certificate-auth
```

If `N8N_CUSTOM_EXTENSIONS` is already set, append the new path separated by a
semicolon. Run `docker compose up -d n8n` to apply the change, using your
service name. In queue mode, install the same version on each main, worker,
and webhook process that loads or executes workflows.
[n8n custom extension locations](https://docs.n8n.io/hosting/configuration/configuration-examples/custom-nodes-location/)

### Host install

Extract the tarball as the user running n8n, then restart n8n. Adjust
`extension` if your instance uses a different custom-node directory.

```sh
archive=/path/to/n8n-nodes-microsoft-defender-certificate-auth-0.3.0.tgz
extension="$HOME/.n8n/custom/defender-certificate-auth"
mkdir -p "$extension"
tar -xzf "$archive" -C "$extension" --strip-components=2 package/dist
```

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
n8n. The credential accepts encrypted and unencrypted RSA PKCS#8 PEM keys of
at least 2,048 bits.

## Make a read-only request in n8n

1. In **Credentials**, create **Microsoft Defender Service Principal API**.
   Enter the tenant and application IDs, **Private Key (PEM)**, **Private Key
   Passphrase** if encrypted, and the matching **Public Certificate**. Include
   the `BEGIN` and `END` lines. Leave **Microsoft Defender API Location** on
   **Worldwide** for `api.security.microsoft.com`, or choose the regional host
   your workflows use.
2. Add an **HTTP Request** node with method **GET** and URL
   `https://api.security.microsoft.com/api/alerts?$top=1`. If you selected a
   regional host, use that hostname in the URL.
3. Set **Authentication** to **Predefined Credential Type**, select **Microsoft
   Defender Service Principal API**, and choose your saved credential. Click
   **Execute step**. A successful request returns HTTP 200, including when the
   alert list is empty.

The credential's connection test also calls `GET /api/alerts?$top=1`.
Microsoft's quickstart uses `Alert.Read.All` and its List alerts reference
lists `Alert.ReadWrite.All`. For workflows with other permissions, test an
endpoint your app already has permission to use. For example, an app with
`Machine.Read.All` can use `GET /api/machines?$top=1` in the HTTP Request node.
[Microsoft quickstart](https://learn.microsoft.com/en-us/defender-endpoint/api/api-hello-world) ·
[List alerts](https://learn.microsoft.com/en-us/defender-endpoint/api/get-alerts) ·
[List machines](https://learn.microsoft.com/en-us/defender-endpoint/api/get-machines)

| Symptom                                   | Check                                                                                                                                                         |
| ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Credential is missing from the picker     | Verify that n8n can read both the `credentials/` and `nodes/` directories in the installed extension, then restart.                                           |
| Microsoft Entra rejects the token request | Check the tenant and client IDs, the uploaded public certificate, and the certificate validity dates. The error includes the Entra error code when available. |
| Defender returns 403                      | Check the application's Defender permissions, admin consent, and whether the endpoint accepts the Defender for Endpoint token audience.                       |
| The request host is rejected              | Use HTTPS and the exact Defender host selected in the credential. Redirects are disabled for authenticated requests.                                          |
| A request fails with a TLS error          | Check the host clock and the n8n instance trust store. Set any approved custom CA at the instance level.                                                      |

## How authentication works

The private key stays in n8n. The credential verifies that the certificate is
current and matches the key, then uses Node.js crypto to sign a five-minute
client assertion with RSA-PSS (`PS256`) and a SHA-256 certificate thumbprint.
It sends the assertion to Microsoft Entra in an OAuth2 `client_credentials`
request. It attaches the resulting bearer token only to the Defender HTTPS
origin selected in the credential. Both requests require TLS certificate
validation using the n8n instance trust store and disable redirects. Configure
any custom certificate authority at the instance level. In the HTTP Request
node, leave **SSL Certificates** disabled when using this credential.
[Microsoft Entra assertion format](https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials) ·
[Configure custom CAs in n8n](https://docs.n8n.io/hosting/configuration/configuration-examples/custom-certificate-authority/)

## Production use

- Use a dedicated Entra app with the minimum permissions the workflow needs.
  Use separate app registrations for read-only workflows and workflows that
  perform changes in Defender.
- Keep the private key and passphrase in n8n's credential store. Restrict
  credential access to the projects that use it and protect your instance's
  encryption key and backups.
  [n8n encryption key configuration](https://docs.n8n.io/hosting/configuration/configuration-examples/encryption-key/)
- If you set **Allowed HTTP Request Domains** to **Specific Domains**, include
  `login.microsoftonline.com` and the selected Defender hostname.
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
