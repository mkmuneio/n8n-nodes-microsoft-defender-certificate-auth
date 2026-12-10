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

The package was tested on n8n 2.39.6 with simulated Entra and Defender endpoints.
To build the package from this checkout, use Node.js 24, npm, and OpenSSL.

```sh
npm ci --ignore-scripts
npm pack
```

`npm pack` builds `n8n-nodes-microsoft-defender-certificate-auth-0.3.0.tgz`.
To install it as a custom extension, extract it into n8n's custom-node directory
as the user that runs n8n. Adjust the directory if your installation uses a
custom n8n user folder.

```sh
extension="$HOME/.n8n/custom/defender-certificate-auth"
mkdir -p "$extension"
tar -xzf n8n-nodes-microsoft-defender-certificate-auth-0.3.0.tgz \
  -C "$extension" --strip-components=2 package/dist
```

For an existing Docker deployment, put the extracted files in a directory
mounted in the container and set `N8N_CUSTOM_EXTENSIONS` to that directory's
container path. Restart n8n after installation. In queue mode, make the same
version available to every n8n process that loads or executes workflows.
[n8n node configuration](https://docs.n8n.io/hosting/configuration/environment-variables/nodes/)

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
   Microsoft's quickstart uses `Alert.Read.All` for reading alerts.
   [Microsoft Defender for Endpoint API quickstart](https://learn.microsoft.com/en-us/defender-endpoint/api/api-hello-world)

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
[Microsoft List alerts API](https://learn.microsoft.com/en-us/defender-endpoint/api/get-alerts)

| Symptom                                   | Check                                                                                                                                                                                   |
| ----------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Credential is missing from the picker     | Verify that n8n can read both the `credentials/` and `nodes/` directories in the installed extension, then restart.                                                                     |
| Microsoft Entra rejects the token request | Check the tenant and client IDs, the uploaded public certificate, and the certificate validity dates. The error includes the Entra error code when available.                           |
| Defender returns 403                      | Check the application's Defender permissions, admin consent, and whether the endpoint accepts the Defender for Endpoint scope. Microsoft Graph and Defender XDR use separate audiences. |
| The request host is rejected              | Use HTTPS and the exact Defender host selected in the credential. Redirects are disabled for authenticated requests.                                                                    |

The assertion uses RSA-PSS with SHA-256 (`PS256`) and the SHA-256 thumbprint of
the certificate. Rotate the certificate by uploading the replacement to Entra,
updating the n8n credential, and testing it before removing the old
certificate. [Microsoft Entra assertion format](https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials)

## Development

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
