import type { Icon, ICredentialType, INodeProperties } from 'n8n-workflow';

// A signing key cannot be tested against a remote service.
// eslint-disable-next-line @n8n/community-nodes/credential-test-required
export class HttpMessageSignatureApi implements ICredentialType {
	name = 'httpMessageSignatureApi';

	displayName = 'HTTP Message Signature (Ed25519) API';

	icon: Icon = { light: 'file:../icons/signature.svg', dark: 'file:../icons/signature.dark.svg' };

	documentationUrl = 'https://www.rfc-editor.org/rfc/rfc9421';

	properties: INodeProperties[] = [
		{
			displayName: 'Private Key',
			name: 'privateKey',
			type: 'string',
			typeOptions: { password: true, rows: 4 },
			default: '',
			required: true,
			description: 'Ed25519 private key as PKCS#8 PEM, or as a JWK (JSON)',
		},
		{
			displayName: 'Key ID',
			name: 'keyId',
			type: 'string',
			default: '',
			required: true,
			description: 'Value of the keyid signature parameter. The server uses it to find your public key.',
		},
	];
}
