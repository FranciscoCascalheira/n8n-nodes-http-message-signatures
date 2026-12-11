import { createHash, createPrivateKey, sign } from 'node:crypto';

export interface SignRequestInput {
	method: string;
	url: string;
	headers?: Record<string, string | string[]>;
	/** Request body. When present, Content-Digest (RFC 9530, sha-256) is computed and added. */
	body?: string | Buffer;
	/** Ed25519 private key: PKCS#8 PEM, or a JWK as JSON string. */
	privateKey: string;
	keyId: string;
	/** Covered components, in order. Default: @method, @authority, @path (+ content-digest if body). */
	components?: string[];
	/** Signature label. Default "sig1". */
	label?: string;
	/** Unix seconds. Default: now. Pass null to omit the parameter. */
	created?: number | null;
	expires?: number;
	nonce?: string;
	tag?: string;
}

export interface SignRequestResult {
	signatureInput: string;
	signature: string;
	contentDigest?: string;
	/** Headers to add to the request, keyed by canonical name. */
	headers: Record<string, string>;
	/** The signature base that was signed (useful for debugging). */
	signatureBase: string;
}

const DERIVED = ['@method', '@authority', '@path', '@query', '@scheme', '@target-uri', '@request-target'];

export function contentDigest(body: string | Buffer): string {
	return `sha-256=:${createHash('sha256').update(body).digest('base64')}:`;
}

function lookup(headers: Record<string, string | string[]>, name: string): string | undefined {
	const hit = Object.keys(headers).find((k) => k.toLowerCase() === name);
	if (hit === undefined) return undefined;
	const v = headers[hit];
	// RFC 9421 2.1: trim, join multiple values with ", "
	return (Array.isArray(v) ? v : [v]).map((s) => s.trim()).join(', ');
}

function derived(name: string, method: string, u: URL): string {
	switch (name) {
		case '@method':
			return method.toUpperCase();
		case '@authority': {
			// lowercase host, default port omitted (URL does both)
			return u.host.toLowerCase();
		}
		case '@path':
			return u.pathname || '/';
		case '@query':
			return u.search || '?';
		case '@scheme':
			return u.protocol.slice(0, -1).toLowerCase();
		case '@target-uri':
			return u.href;
		case '@request-target':
			return (u.pathname || '/') + u.search;
		default:
			throw new Error(`Unsupported derived component: ${name}`);
	}
}

function quote(s: string): string {
	return `"${s.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

/** Builds the signature base and the @signature-params value (RFC 9421 section 2.5). */
export function buildSignatureBase(
	req: { method: string; url: string; headers: Record<string, string | string[]> },
	components: string[],
	params: { created?: number | null; expires?: number; keyId: string; nonce?: string; tag?: string },
): { base: string; signatureParams: string } {
	const u = new URL(req.url);
	const seen = new Set<string>();
	const lines = components.map((raw) => {
		const name = raw.toLowerCase();
		if (seen.has(name)) throw new Error(`Duplicate component: ${name}`);
		seen.add(name);
		let value: string | undefined;
		if (name.startsWith('@')) {
			if (!DERIVED.includes(name)) throw new Error(`Unsupported derived component: ${name}`);
			value = derived(name, req.method, u);
		} else {
			value = lookup(req.headers, name);
			if (value === undefined) throw new Error(`Covered header missing from request: ${name}`);
		}
		return `${quote(name)}: ${value}`;
	});
	const list = `(${[...seen].map(quote).join(' ')})`;
	let sp = list;
	if (params.created != null) sp += `;created=${params.created}`;
	if (params.expires != null) sp += `;expires=${params.expires}`;
	sp += `;keyid=${quote(params.keyId)}`;
	if (params.nonce != null) sp += `;nonce=${quote(params.nonce)}`;
	if (params.tag != null) sp += `;tag=${quote(params.tag)}`;
	lines.push(`"@signature-params": ${sp}`);
	return { base: lines.join('\n'), signatureParams: sp };
}

export function signRequest(input: SignRequestInput): SignRequestResult {
	const headers: Record<string, string | string[]> = { ...(input.headers ?? {}) };
	const out: Record<string, string> = {};
	const hasBody = input.body !== undefined && input.body.length > 0;

	let digest: string | undefined;
	if (hasBody) {
		digest = contentDigest(input.body as string | Buffer);
		headers['Content-Digest'] = digest;
		out['Content-Digest'] = digest;
	}

	const components =
		input.components && input.components.length > 0
			? input.components
			: ['@method', '@authority', '@path', ...(hasBody ? ['content-digest'] : [])];

	if (components.some((c) => c.toLowerCase() === 'content-digest') && !hasBody && !lookup(headers, 'content-digest')) {
		throw new Error('content-digest is covered but the request has no body or Content-Digest header');
	}

	const { base, signatureParams } = buildSignatureBase(
		{ method: input.method, url: input.url, headers },
		components,
		{
			created: input.created === undefined ? Math.floor(Date.now() / 1000) : input.created,
			expires: input.expires,
			keyId: input.keyId,
			nonce: input.nonce,
			tag: input.tag,
		},
	);

	const key = createPrivateKey(
		input.privateKey.trim().startsWith('{')
			? { key: JSON.parse(input.privateKey), format: 'jwk' }
			: input.privateKey,
	);
	if (key.asymmetricKeyType !== 'ed25519') throw new Error('Only Ed25519 keys are supported');
	const sig = sign(null, Buffer.from(base, 'utf8'), key).toString('base64');

	const label = input.label ?? 'sig1';
	const signatureInput = `${label}=${signatureParams}`;
	const signature = `${label}=:${sig}:`;
	out['Signature-Input'] = signatureInput;
	out['Signature'] = signature;
	return { signatureInput, signature, contentDigest: digest, headers: out, signatureBase: base };
}
