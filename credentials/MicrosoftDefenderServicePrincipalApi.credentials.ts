import {
	constants,
	createHash,
	createPrivateKey,
	createPublicKey,
	createSign,
	randomUUID,
	X509Certificate,
} from 'node:crypto';

import type {
	ICredentialDataDecryptedObject,
	ICredentialTestRequest,
	ICredentialType,
	IDataObject,
	IHttpRequestHelper,
	IHttpRequestOptions,
	INodeProperties,
} from 'n8n-workflow';
import { OperationalError } from 'n8n-workflow';

const LOGIN_HOST = 'https://login.microsoftonline.com';
const DEFENDER_SCOPE = 'https://api.securitycenter.microsoft.com/.default';
const CLIENT_ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
const TOKEN_REQUEST_TIMEOUT_MS = 30_000;
const MIN_RSA_MODULUS_LENGTH = 2048;

const TENANT_ID_GUID = /^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$/;
const TENANT_ID_DOMAIN =
	/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const CLIENT_ID_GUID = TENANT_ID_GUID;

const WORLDWIDE_API_URL = 'https://api.security.microsoft.com';
const DEFENDER_API_BASE_URLS = [
	WORLDWIDE_API_URL,
	'https://eu.api.security.microsoft.com',
	'https://uk.api.security.microsoft.com',
	'https://us.api.security.microsoft.com',
	'https://au.api.security.microsoft.com',
	'https://swa.api.security.microsoft.com',
	'https://ina.api.security.microsoft.com',
	'https://aea.api.security.microsoft.com',
] as const;

type DefenderApiBaseUrl = (typeof DEFENDER_API_BASE_URLS)[number];

interface TokenResponse {
	access_token?: unknown;
}

interface FullHttpResponse {
	statusCode?: unknown;
	body?: unknown;
}

interface DefenderCredentials {
	tenantId: string;
	clientId: string;
	privateKey: string;
	privateKeyPassphrase: string;
	certificate: string;
	apiBaseUrl: DefenderApiBaseUrl;
	accessToken: string;
}

type HttpRequest = IHttpRequestHelper['helpers']['httpRequest'];
type DefenderRequestOptions = IHttpRequestOptions & {
	uri?: string;
	followRedirect?: boolean;
	followAllRedirects?: boolean;
	rejectUnauthorized?: boolean;
};

function base64Url(value: Buffer | string): string {
	const buffer = Buffer.isBuffer(value) ? value : Buffer.from(value, 'utf8');
	return buffer.toString('base64url');
}

function readString(value: unknown): string {
	return typeof value === 'string' ? value : '';
}

function normalizePemBlock(
	value: string,
	allowedLabels: readonly string[],
	fieldName: string,
): string {
	const match = value
		.replace(/\r/g, '')
		.trim()
		.match(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/);

	if (!match || !allowedLabels.includes(match[1])) {
		throw new OperationalError(`${fieldName} is not a supported PEM block`);
	}

	const encodedBody = match[2].replace(/\s/g, '');
	if (!encodedBody || !/^[A-Za-z0-9+/]+={0,2}$/.test(encodedBody)) {
		throw new OperationalError(`${fieldName} contains invalid PEM data`);
	}

	const lines = encodedBody.match(/.{1,64}/g);
	if (!lines) {
		throw new OperationalError(`${fieldName} contains invalid PEM data`);
	}

	return `-----BEGIN ${match[1]}-----\n${lines.join('\n')}\n-----END ${match[1]}-----\n`;
}

function readCredentials(credentials: ICredentialDataDecryptedObject): DefenderCredentials {
	const apiBaseUrl =
		readString(credentials.apiBaseUrl).trim().replace(/\/+$/, '') || WORLDWIDE_API_URL;

	if (!DEFENDER_API_BASE_URLS.includes(apiBaseUrl as DefenderApiBaseUrl)) {
		throw new OperationalError('The Microsoft Defender API base URL is not supported');
	}

	return {
		tenantId: readString(credentials.tenantId).trim(),
		clientId: readString(credentials.clientId).trim(),
		privateKey: readString(credentials.privateKey),
		privateKeyPassphrase: readString(credentials.privateKeyPassphrase),
		certificate: readString(credentials.certificate),
		apiBaseUrl: apiBaseUrl as DefenderApiBaseUrl,
		accessToken: readString(credentials.accessToken),
	};
}

function validateIdentifiers(tenantId: string, clientId: string): void {
	if (!TENANT_ID_GUID.test(tenantId) && !TENANT_ID_DOMAIN.test(tenantId)) {
		throw new OperationalError('The Microsoft Entra tenant ID is not a valid GUID or domain');
	}

	if (!CLIENT_ID_GUID.test(clientId)) {
		throw new OperationalError('The Microsoft Entra application ID is not a valid GUID');
	}
}

function assertCertificateIsCurrentlyValid(certificate: X509Certificate): void {
	const now = Date.now();
	const validFrom = Date.parse(certificate.validFrom);
	const validTo = Date.parse(certificate.validTo);

	if (!Number.isFinite(validFrom) || !Number.isFinite(validTo)) {
		throw new OperationalError('The public certificate validity period could not be read');
	}

	if (now < validFrom) {
		throw new OperationalError('The public certificate is not valid yet');
	}

	if (now >= validTo) {
		throw new OperationalError('The public certificate has expired');
	}
}

export function buildClientAssertion(
	credentials: Pick<
		DefenderCredentials,
		'clientId' | 'privateKey' | 'privateKeyPassphrase' | 'certificate'
	>,
	tokenUrl: string,
	nowSeconds = Math.floor(Date.now() / 1000),
): string {
	const privateKeyPem = normalizePemBlock(
		credentials.privateKey,
		['PRIVATE KEY', 'ENCRYPTED PRIVATE KEY'],
		'The private key',
	);
	const certificatePem = normalizePemBlock(
		credentials.certificate,
		['CERTIFICATE'],
		'The public certificate',
	);

	let privateKey;
	try {
		privateKey = createPrivateKey({
			key: privateKeyPem,
			format: 'pem',
			...(credentials.privateKeyPassphrase ? { passphrase: credentials.privateKeyPassphrase } : {}),
		});
	} catch {
		throw new OperationalError(
			'The private key could not be decrypted; check the PEM value and passphrase',
		);
	}

	if (privateKey.asymmetricKeyType !== 'rsa') {
		throw new OperationalError('The private key must be an RSA key');
	}
	if ((privateKey.asymmetricKeyDetails?.modulusLength ?? 0) < MIN_RSA_MODULUS_LENGTH) {
		throw new OperationalError('The RSA private key must be at least 2048 bits');
	}

	let certificate;
	try {
		certificate = new X509Certificate(certificatePem);
	} catch {
		throw new OperationalError('The public certificate could not be parsed');
	}

	assertCertificateIsCurrentlyValid(certificate);

	const certificatePublicKey = certificate.publicKey.export({ type: 'spki', format: 'der' });
	const privatePublicKey = createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
	if (!certificatePublicKey.equals(privatePublicKey)) {
		throw new OperationalError('The public certificate does not match the supplied private key');
	}

	const header = {
		alg: 'PS256',
		typ: 'JWT',
		'x5t#S256': base64Url(createHash('sha256').update(certificate.raw).digest()),
	};
	const payload = {
		aud: tokenUrl,
		exp: nowSeconds + 300,
		iat: nowSeconds,
		iss: credentials.clientId,
		jti: randomUUID(),
		nbf: nowSeconds - 60,
		sub: credentials.clientId,
	};
	const signingInput = `${base64Url(JSON.stringify(header))}.${base64Url(JSON.stringify(payload))}`;
	const signer = createSign('RSA-SHA256');
	signer.update(signingInput);
	signer.end();

	return `${signingInput}.${base64Url(
		signer.sign({
			key: privateKey,
			padding: constants.RSA_PKCS1_PSS_PADDING,
			saltLength: constants.RSA_PSS_SALTLEN_DIGEST,
		}),
	)}`;
}

function getSafeAadErrorCode(body: unknown): string {
	if (typeof body !== 'object' || body === null) return '';
	const candidate = body as { error?: unknown; error_description?: unknown };
	const error = typeof candidate.error === 'string' ? candidate.error : '';
	const description =
		typeof candidate.error_description === 'string' ? candidate.error_description : '';
	const aadCode = description.match(/AADSTS\d+/)?.[0] ?? '';
	const safeError = /^[a-z_]+$/i.test(error) ? error : '';
	const details = [safeError, aadCode].filter(Boolean).join(', ');
	return details ? ` (${details})` : '';
}

export async function acquireDefenderAccessToken(
	credentialsInput: ICredentialDataDecryptedObject,
	httpRequest: HttpRequest,
): Promise<string> {
	const credentials = readCredentials(credentialsInput);
	validateIdentifiers(credentials.tenantId, credentials.clientId);

	if (!credentials.privateKey || !credentials.certificate) {
		throw new OperationalError('The Microsoft Defender certificate credentials are incomplete');
	}

	const tokenUrl = `${LOGIN_HOST}/${credentials.tenantId}/oauth2/v2.0/token`;
	const clientAssertion = buildClientAssertion(credentials, tokenUrl);
	const form = new URLSearchParams({
		client_assertion: clientAssertion,
		client_assertion_type: CLIENT_ASSERTION_TYPE,
		client_id: credentials.clientId,
		grant_type: 'client_credentials',
		scope: DEFENDER_SCOPE,
	});

	let response: FullHttpResponse;
	try {
		response = (await httpRequest({
			url: tokenUrl,
			method: 'POST',
			headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
			body: form.toString(),
			json: true,
			returnFullResponse: true,
			ignoreHttpStatusErrors: true,
			disableFollowRedirect: true,
			skipSslCertificateValidation: false,
			sendCredentialsOnCrossOriginRedirect: false,
			timeout: TOKEN_REQUEST_TIMEOUT_MS,
		})) as FullHttpResponse;
	} catch {
		throw new OperationalError('The Microsoft Entra token request could not be completed');
	}

	const statusCode = typeof response.statusCode === 'number' ? response.statusCode : 0;
	if (statusCode < 200 || statusCode >= 300) {
		throw new OperationalError(
			`Microsoft Entra rejected the certificate token request${getSafeAadErrorCode(response.body)}`,
		);
	}

	const body = response.body as TokenResponse | undefined;
	if (!body || typeof body.access_token !== 'string' || body.access_token.length === 0) {
		throw new OperationalError('Microsoft Entra did not return an access token');
	}

	return body.access_token;
}

function resolveTargetUrl(target: string, baseURL?: string): URL {
	try {
		if (!baseURL || /^([a-z][a-z\d+.-]*:)?\/\//i.test(target)) {
			return new URL(target);
		}

		// Match n8n's handling of relative paths under a base path before checking the origin.
		let end = baseURL.length;
		while (baseURL[end - 1] === '/') end--;
		return new URL(`${baseURL.slice(0, end)}/${target.replace(/^\/+/, '')}`);
	} catch {
		throw new OperationalError('The Defender request URL could not be validated');
	}
}

export class MicrosoftDefenderServicePrincipalApi implements ICredentialType {
	name = 'microsoftDefenderServicePrincipalApi';

	displayName = 'Microsoft Defender Service Principal API';

	icon = {
		light: 'file:../nodes/MicrosoftDefenderAuth/defender-auth.light.svg',
		dark: 'file:../nodes/MicrosoftDefenderAuth/defender-auth.dark.svg',
	} as const;

	documentationUrl =
		'https://learn.microsoft.com/en-us/defender-endpoint/api/exposed-apis-create-app-webapp';

	properties: INodeProperties[] = [
		{
			displayName: 'Access Token',
			name: 'accessToken',
			type: 'hidden',
			typeOptions: { expirable: true, password: true },
			default: '',
		},
		{
			displayName:
				'Uses certificate-signed client credentials. The token audience is fixed to Microsoft Defender for Endpoint; no user login or client secret is used.',
			name: 'setupNotice',
			type: 'notice',
			default: '',
		},
		{
			displayName: 'Directory (Tenant) ID',
			name: 'tenantId',
			type: 'string',
			default: '',
			required: true,
		},
		{
			displayName: 'Application (Client) ID',
			name: 'clientId',
			type: 'string',
			default: '',
			required: true,
		},
		{
			displayName: 'Private Key (PEM)',
			name: 'privateKey',
			type: 'string',
			typeOptions: { password: true },
			default: '',
			required: true,
			description:
				'The PEM-encoded RSA private key, at least 2048 bits. ENCRYPTED PRIVATE KEY and PRIVATE KEY are supported.',
		},
		{
			displayName: 'Private Key Passphrase',
			name: 'privateKeyPassphrase',
			type: 'string',
			typeOptions: { password: true },
			default: '',
			description: 'Leave empty only when the private key is not encrypted.',
		},
		{
			displayName: 'Public Certificate',
			name: 'certificate',
			type: 'string',
			typeOptions: { password: true, rows: 5 },
			default: '',
			required: true,
			description: 'The PEM-encoded CERTIFICATE uploaded to the Entra app registration.',
		},
		{
			displayName: 'Microsoft Defender API Location',
			name: 'apiBaseUrl',
			type: 'options',
			options: [
				{ name: 'Worldwide', value: WORLDWIDE_API_URL },
				{ name: 'Europe', value: 'https://eu.api.security.microsoft.com' },
				{ name: 'United Kingdom', value: 'https://uk.api.security.microsoft.com' },
				{ name: 'United States', value: 'https://us.api.security.microsoft.com' },
				{ name: 'Australia', value: 'https://au.api.security.microsoft.com' },
				{ name: 'Switzerland', value: 'https://swa.api.security.microsoft.com' },
				{ name: 'India', value: 'https://ina.api.security.microsoft.com' },
				{ name: 'United Arab Emirates', value: 'https://aea.api.security.microsoft.com' },
			],
			default: WORLDWIDE_API_URL,
			required: true,
		},
	];

	preAuthentication = async function (
		this: IHttpRequestHelper,
		credentials: ICredentialDataDecryptedObject,
	): Promise<IDataObject> {
		return {
			accessToken: await acquireDefenderAccessToken(credentials, this.helpers.httpRequest),
		};
	};

	authenticate = async function (
		credentialsInput: ICredentialDataDecryptedObject,
		requestOptions: DefenderRequestOptions,
	): Promise<DefenderRequestOptions> {
		const credentials = readCredentials(credentialsInput);
		const configuredApiBaseUrl = new URL(credentials.apiBaseUrl);
		const { agentOptions, baseURL, ...outgoingRequest } = requestOptions;

		if (agentOptions !== undefined) {
			throw new OperationalError(
				'Defender authentication does not support per-request TLS settings. Configure certificate authorities in the n8n instance trust store.',
			);
		}

		if (!outgoingRequest.url && !outgoingRequest.uri) {
			throw new OperationalError('The Defender request URL could not be validated');
		}

		// n8n uses url for its modern helper and uri for the legacy HTTP Request path.
		for (const field of ['url', 'uri'] as const) {
			const destination = outgoingRequest[field];
			if (destination === undefined || destination === '') continue;
			if (typeof destination !== 'string') {
				throw new OperationalError('The Defender request URL could not be validated');
			}

			const target = resolveTargetUrl(destination, baseURL);
			if (
				target.protocol !== 'https:' ||
				target.origin !== configuredApiBaseUrl.origin ||
				target.username ||
				target.password
			) {
				throw new OperationalError(
					'This credential can only be attached to the configured Microsoft Defender API host',
				);
			}

			// Dispatch the validated absolute URL without letting the transport apply a base URL again.
			outgoingRequest[field] = target.href;
		}

		if (!credentials.accessToken) {
			throw new OperationalError('The Microsoft Defender access token is unavailable');
		}

		return {
			...outgoingRequest,
			headers: {
				...requestOptions.headers,
				Authorization: `Bearer ${credentials.accessToken}`,
			},
			allowedDomains: requestOptions.allowedDomains ?? configuredApiBaseUrl.hostname,
			skipSslCertificateValidation: false,
			rejectUnauthorized: true,
			sendCredentialsOnCrossOriginRedirect: false,
			disableFollowRedirect: true,
			followRedirect: false,
			followAllRedirects: false,
		};
	};

	test: ICredentialTestRequest = {
		request: {
			baseURL: '={{$credentials.apiBaseUrl}}',
			url: '/api/alerts',
			method: 'GET',
			qs: { $top: 1 },
		},
	};
}
