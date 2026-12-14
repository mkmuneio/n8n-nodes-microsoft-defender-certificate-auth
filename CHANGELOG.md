# Changelog

## 0.3.0

- First public release for self-hosted n8n.
- Adds a predefined HTTP Request credential for certificate-signed, app-only
  Microsoft Defender for Endpoint API calls.
- Supports encrypted and unencrypted RSA PKCS#8 keys, the worldwide and
  regional commercial Defender API hosts, and a read-only credential test.
- Uses the instance TLS trust store for authenticated requests and honors
  n8n's credential domain restrictions.
- Sends only validated absolute Defender URLs and requires RSA keys of at
  least 2,048 bits.
