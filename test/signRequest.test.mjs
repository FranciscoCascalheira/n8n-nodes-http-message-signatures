import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, verify } from 'node:crypto';
import { buildSignatureBase, signRequest } from '../dist/src/signRequest.js';

// RFC 9421 Appendix B.1.4: test-key-ed25519
const PRIVATE = `-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF
-----END PRIVATE KEY-----`;
const PUBLIC = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAJrQLj5P/89iXES9+vFgrIy29clF9CC/oPPsw3c5D0bs=
-----END PUBLIC KEY-----`;
const JWK = JSON.stringify({
	kty: 'OKP',
	crv: 'Ed25519',
	d: 'n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU',
	x: 'JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs',
});

// RFC 9421 Appendix B.2 test-request
const headers = {
	Host: 'example.com',
	Date: 'Tue, 20 Apr 2021 02:07:55 GMT',
	'Content-Type': 'application/json',
	'Content-Length': '18',
};
const b26 = {
	method: 'POST',
	url: 'https://example.com/foo?param=Value&Pet=dog',
	headers,
	keyId: 'test-key-ed25519',
	created: 1618884473,
	label: 'sig-b26',
	components: ['date', '@method', '@path', '@authority', 'content-type', 'content-length'],
};

// RFC 9421 B.2.6, copied from the RFC text (line wrapping removed)
const EXPECTED_INPUT =
	'sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"';
const EXPECTED_SIG =
	'sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:';

test('RFC 9421 B.2.6 vector matches byte for byte (PEM key)', () => {
	const r = signRequest({ ...b26, privateKey: PRIVATE });
	assert.equal(r.signatureInput, EXPECTED_INPUT);
	assert.equal(r.signature, EXPECTED_SIG);
	assert.equal(r.contentDigest, undefined);
});

test('RFC 9421 B.2.6 vector matches with a JWK key', () => {
	assert.equal(signRequest({ ...b26, privateKey: JWK }).signature, EXPECTED_SIG);
});

test('round trip: sign, then verify with the public key', () => {
	const body = '{"hello": "world"}';
	const r = signRequest({
		method: 'POST',
		url: 'https://api.example.com:8443/v1/x?a=1',
		headers: { 'Content-Type': 'application/json' },
		body,
		privateKey: PRIVATE,
		keyId: 'k1',
		tag: 'web-bot-auth',
		nonce: 'abc',
	});
	assert.match(r.contentDigest, /^sha-256=:[A-Za-z0-9+/=]+:$/);
	assert.match(r.signatureInput, /^sig1=\("@method" "@authority" "@path" "content-digest"\);created=\d+;keyid="k1";nonce="abc";tag="web-bot-auth"$/);
	const sigBytes = Buffer.from(r.signature.slice('sig1=:'.length, -1), 'base64');
	assert.ok(verify(null, Buffer.from(r.signatureBase), createPublicKey(PUBLIC), sigBytes));
	assert.ok(r.signatureBase.includes('"@authority": api.example.com:8443'));
	// tamper: a different path must not verify
	const other = buildSignatureBase(
		{ method: 'POST', url: 'https://api.example.com:8443/v1/y?a=1', headers: { 'content-digest': r.contentDigest } },
		['@method', '@authority', '@path', 'content-digest'],
		{ created: Number(/created=(\d+)/.exec(r.signatureInput)[1]), keyId: 'k1', nonce: 'abc', tag: 'web-bot-auth' },
	);
	assert.equal(verify(null, Buffer.from(other.base), createPublicKey(PUBLIC), sigBytes), false);
});

test('errors: missing covered header, content-digest without body, duplicate component', () => {
	assert.throws(() => signRequest({ ...b26, components: ['x-nope'], privateKey: PRIVATE }), /missing/);
	assert.throws(
		() => signRequest({ ...b26, components: ['@method', 'content-digest'], privateKey: PRIVATE }),
		/content-digest/,
	);
	assert.throws(() => signRequest({ ...b26, components: ['@method', '@method'], privateKey: PRIVATE }), /Duplicate/);
});
