const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const {
	constants,
	createHash,
	createPrivateKey,
	createPublicKey,
	createVerify,
} = require('node:crypto');
const { mkdtempSync, readFileSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const test = require('node:test');

const {
	acquireDefenderAccessToken,
	buildClientAssertion,
	MicrosoftDefenderServicePrincipalApi,
} = require('../dist/credentials/MicrosoftDefenderServicePrincipalApi.credentials.js');

const CLIENT_ID = '11111111-2222-4333-8444-555555555555';
const TENANT_ID = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const PASSPHRASE = 'correct horse battery staple';
const TOKEN_URL = `https://login.microsoftonline.com/${TENANT_ID}/oauth2/v2.0/token`;

function decodeJson(part) {
	return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
}

function makeCertificateFixture(commonName, rsaBits = 2048) {
	const directory = mkdtempSync(join(tmpdir(), 'n8n-defender-auth-'));
	const keyPath = join(directory, 'private-key.pem');
	const certificatePath = join(directory, 'certificate.pem');

	execFileSync(
		'openssl',
		[
			'req',
			'-x509',
			'-newkey',
			`rsa:${rsaBits}`,
			'-sha256',
			'-days',
			'2',
			'-keyout',
			keyPath,
			'-out',
			certificatePath,
			'-passout',
			`pass:${PASSPHRASE}`,
			'-subj',
			`/CN=${commonName}`,
		],
		{ stdio: 'ignore' },
	);

	return {
		directory,
		privateKey: readFileSync(keyPath, 'utf8'),
		certificate: readFileSync(certificatePath, 'utf8'),
	};
}

function credentials(fixture) {
	return {
		tenantId: TENANT_ID,
		clientId: CLIENT_ID,
		privateKey: fixture.privateKey,
		privateKeyPassphrase: PASSPHRASE,
		certificate: fixture.certificate,
		apiBaseUrl: 'https://api.security.microsoft.com',
	};
}

test('builds and signs a valid Microsoft client assertion from an encrypted key', () => {
	const fixture = makeCertificateFixture('matching-key');
	try {
		const now = Math.floor(Date.now() / 1000);
		const assertion = buildClientAssertion(credentials(fixture), TOKEN_URL, now);
		const [headerPart, payloadPart, signaturePart] = assertion.split('.');
		const header = decodeJson(headerPart);
		const payload = decodeJson(payloadPart);

		assert.equal(header.alg, 'PS256');
		assert.equal(header.typ, 'JWT');
		assert.equal(payload.aud, TOKEN_URL);
		assert.equal(payload.iss, CLIENT_ID);
		assert.equal(payload.sub, CLIENT_ID);
		assert.equal(payload.nbf, now - 60);
		assert.equal(payload.exp, now + 300);
		assert.equal(payload.iat, now);
		assert.match(payload.jti, /^[0-9a-f-]{36}$/i);

		const certificateDer = createPublicKey(fixture.certificate);
		const verifier = createVerify('RSA-SHA256');
		verifier.update(`${headerPart}.${payloadPart}`);
		verifier.end();
		assert.equal(
			verifier.verify(
				{
					key: certificateDer,
					padding: constants.RSA_PKCS1_PSS_PADDING,
					saltLength: constants.RSA_PSS_SALTLEN_DIGEST,
				},
				Buffer.from(signaturePart, 'base64url'),
			),
			true,
		);

		const certificateBody = fixture.certificate.replace(
			/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s/g,
			'',
		);
		const expectedThumbprint = createHash('sha256')
			.update(Buffer.from(certificateBody, 'base64'))
			.digest('base64url');
		assert.equal(header['x5t#S256'], expectedThumbprint);
		assert.equal(header.x5t, undefined);
	} finally {
		rmSync(fixture.directory, { recursive: true, force: true });
	}
});

test('rejects an incorrect private-key passphrase without reflecting it', () => {
	const fixture = makeCertificateFixture('wrong-passphrase');
	try {
		const supplied = { ...credentials(fixture), privateKeyPassphrase: 'do-not-reflect-this' };
		assert.throws(
			() => buildClientAssertion(supplied, TOKEN_URL),
			(error) =>
				error.message.includes('could not be decrypted') &&
				!error.message.includes('do-not-reflect-this'),
		);
	} finally {
		rmSync(fixture.directory, { recursive: true, force: true });
	}
});

test('accepts an unencrypted PKCS#8 key pasted on one line', (t) => {
	const fixture = makeCertificateFixture('unencrypted-key');
	t.after(() => rmSync(fixture.directory, { recursive: true, force: true }));
	const privateKey = createPrivateKey({ key: fixture.privateKey, passphrase: PASSPHRASE });
	const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });

	const assertion = buildClientAssertion(
		{
			...credentials(fixture),
			privateKey: pem.replace(/\n/g, ''),
			privateKeyPassphrase: '',
		},
		TOKEN_URL,
	);

	assert.equal(decodeJson(assertion.split('.')[1]).iss, CLIENT_ID);
});

test('rejects a certificate that does not match the private key', () => {
	const first = makeCertificateFixture('first-key');
	const second = makeCertificateFixture('second-key');
	try {
		assert.throws(
			() =>
				buildClientAssertion({ ...credentials(first), certificate: second.certificate }, TOKEN_URL),
			/the public certificate does not match/i,
		);
	} finally {
		rmSync(first.directory, { recursive: true, force: true });
		rmSync(second.directory, { recursive: true, force: true });
	}
});

test('rejects an RSA key smaller than 2048 bits before requesting a token', async (t) => {
	const fixture = makeCertificateFixture('undersized-key', 1024);
	t.after(() => rmSync(fixture.directory, { recursive: true, force: true }));

	await assert.rejects(
		acquireDefenderAccessToken(credentials(fixture), async () => {
			assert.fail('The token request must not run with an undersized key');
		}),
		/RSA private key must be at least 2048 bits/,
	);
});

test('requests the fixed Defender scope and returns the access token', async () => {
	const fixture = makeCertificateFixture('token-request');
	try {
		let captured;
		const token = await acquireDefenderAccessToken(credentials(fixture), async (options) => {
			captured = options;
			return {
				statusCode: 200,
				body: { access_token: 'test-access-token', token_type: 'Bearer', expires_in: 3600 },
			};
		});

		assert.equal(token, 'test-access-token');
		assert.equal(captured.url, TOKEN_URL);
		assert.equal(captured.method, 'POST');
		assert.equal(captured.disableFollowRedirect, true);
		assert.equal(captured.skipSslCertificateValidation, false);
		assert.equal(captured.sendCredentialsOnCrossOriginRedirect, false);
		assert.equal(captured.allowedDomains, undefined);

		const body = new URLSearchParams(captured.body);
		assert.equal(body.get('grant_type'), 'client_credentials');
		assert.equal(body.get('client_id'), CLIENT_ID);
		assert.equal(body.get('scope'), 'https://api.securitycenter.microsoft.com/.default');
		assert.equal(
			body.get('client_assertion_type'),
			'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
		);
		assert.equal(body.get('client_assertion').split('.').length, 3);
	} finally {
		rmSync(fixture.directory, { recursive: true, force: true });
	}
});

test('reports only safe Entra error identifiers', async () => {
	const fixture = makeCertificateFixture('safe-errors');
	try {
		await assert.rejects(
			acquireDefenderAccessToken(credentials(fixture), async () => ({
				statusCode: 401,
				body: {
					error: 'invalid_client',
					error_description:
						'AADSTS700027: Certificate rejected. Never show this remote diagnostic payload.',
				},
			})),
			(error) =>
				error.message.includes('invalid_client') &&
				error.message.includes('AADSTS700027') &&
				!error.message.includes('Never show'),
		);
	} finally {
		rmSync(fixture.directory, { recursive: true, force: true });
	}
});

test('rejects a successful Entra response without an access token', async () => {
	const fixture = makeCertificateFixture('missing-access-token');
	try {
		await assert.rejects(
			acquireDefenderAccessToken(credentials(fixture), async () => ({
				statusCode: 200,
				body: { token_type: 'Bearer', expires_in: 3600 },
			})),
			/Microsoft Entra did not return an access token/,
		);
	} finally {
		rmSync(fixture.directory, { recursive: true, force: true });
	}
});

test('attaches the cached token only to the configured Defender host', async () => {
	const credentialType = new MicrosoftDefenderServicePrincipalApi();
	const configured = {
		apiBaseUrl: 'https://api.security.microsoft.com',
		accessToken: 'cached-test-token',
	};

	const request = await credentialType.authenticate(configured, {
		url: 'https://api.security.microsoft.com/api/alerts?$top=1',
	});
	assert.equal(request.headers.Authorization, 'Bearer cached-test-token');
	assert.equal(request.allowedDomains, 'api.security.microsoft.com');
	assert.equal(request.sendCredentialsOnCrossOriginRedirect, false);
	assert.equal(request.disableFollowRedirect, true);

	const legacyOptions = {
		uri: 'https://api.security.microsoft.com/api/alerts?$top=1',
		followRedirect: true,
		followAllRedirects: true,
		rejectUnauthorized: false,
		headers: {},
	};
	const legacyRequest = await credentialType.authenticate(configured, legacyOptions);
	assert.equal(legacyRequest.headers.Authorization, 'Bearer cached-test-token');
	assert.equal(legacyRequest.followRedirect, false);
	assert.equal(legacyRequest.followAllRedirects, false);
	assert.equal(legacyRequest.rejectUnauthorized, true);
	assert.deepEqual(legacyOptions.headers, {});

	await assert.rejects(
		credentialType.authenticate(configured, {
			url: 'https://graph.microsoft.com/v1.0/security/alerts_v2',
		}),
		/can only be attached to the configured Microsoft Defender API host/i,
	);

	await assert.rejects(
		credentialType.authenticate(configured, {
			url: 'http://api.security.microsoft.com/api/alerts?$top=1',
		}),
		/can only be attached to the configured Microsoft Defender API host/i,
	);
});

test('dispatches the validated absolute URL for modern and legacy requests', async () => {
	const credentialType = new MicrosoftDefenderServicePrincipalApi();
	const configured = { accessToken: 'cached-test-token' };
	const baseURL = 'https://api.security.microsoft.com/api/';
	const absoluteUrl = 'https://api.security.microsoft.com/api/alerts?$top=1';

	for (const field of ['url', 'uri']) {
		const options = { baseURL, [field]: '/alerts?$top=1' };
		const authenticated = await credentialType.authenticate(configured, options);

		assert.equal(authenticated[field], absoluteUrl);
		assert.equal(Object.hasOwn(authenticated, 'baseURL'), false);
		assert.equal(authenticated.headers.Authorization, 'Bearer cached-test-token');
		assert.equal(options[field], '/alerts?$top=1');
		assert.equal(options.baseURL, baseURL);
	}
});

test('rejects request-provided TLS agent options', async () => {
	const credentialType = new MicrosoftDefenderServicePrincipalApi();

	await assert.rejects(
		credentialType.authenticate(
			{ accessToken: 'cached-test-token' },
			{
				uri: 'https://api.security.microsoft.com/api/alerts',
				agentOptions: { ca: 'test CA' },
			},
		),
		/per-request TLS settings/,
	);
});

test('requires TLS validation and preserves the n8n request allowlist', async () => {
	const credentialType = new MicrosoftDefenderServicePrincipalApi();
	const request = await credentialType.authenticate(
		{ accessToken: 'cached-test-token' },
		{
			url: 'https://api.security.microsoft.com/api/alerts',
			allowedDomains: 'login.microsoftonline.com, api.security.microsoft.com',
			skipSslCertificateValidation: true,
		},
	);
	assert.equal(request.skipSslCertificateValidation, false);
	assert.equal(request.allowedDomains, 'login.microsoftonline.com, api.security.microsoft.com');
});

test('defaults to the worldwide endpoint when no API location was stored', async () => {
	const credentialType = new MicrosoftDefenderServicePrincipalApi();
	const request = await credentialType.authenticate(
		{ accessToken: 'cached-test-token' },
		{ url: 'https://api.security.microsoft.com/api/alerts' },
	);
	assert.equal(request.allowedDomains, 'api.security.microsoft.com');
});

test('uses the regional endpoint selected in the credential', async () => {
	const credentialType = new MicrosoftDefenderServicePrincipalApi();
	const configured = {
		apiBaseUrl: 'https://eu.api.security.microsoft.com',
		accessToken: 'cached-test-token',
	};
	const request = await credentialType.authenticate(configured, {
		url: 'https://eu.api.security.microsoft.com/api/alerts',
	});
	assert.equal(request.allowedDomains, 'eu.api.security.microsoft.com');

	await assert.rejects(
		credentialType.authenticate(configured, {
			url: 'https://api.security.microsoft.com/api/alerts',
		}),
		/configured Microsoft Defender API host/,
	);
});
