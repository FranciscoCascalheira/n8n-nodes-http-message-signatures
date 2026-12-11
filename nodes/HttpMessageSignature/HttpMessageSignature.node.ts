import type {
	IDataObject,
	IExecuteFunctions,
	INodeExecutionData,
	INodeType,
	INodeTypeDescription,
} from 'n8n-workflow';
import { NodeConnectionTypes, NodeOperationError } from 'n8n-workflow';
import { signRequest } from '../../src/signRequest';

export class HttpMessageSignature implements INodeType {
	description: INodeTypeDescription = {
		displayName: 'HTTP Message Signature',
		name: 'httpMessageSignature',
		icon: { light: 'file:signature.svg', dark: 'file:signature.dark.svg' },
		group: ['transform'],
		version: [1],
		subtitle: '={{$parameter["method"] + " " + $parameter["url"]}}',
		description: 'Sign an HTTP request with Ed25519 (RFC 9421) and return the signature headers',
		defaults: { name: 'HTTP Message Signature' },
		inputs: [NodeConnectionTypes.Main],
		outputs: [NodeConnectionTypes.Main],
		usableAsTool: true,
		credentials: [{ name: 'httpMessageSignatureApi', required: true }],
		properties: [
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				options: [{ name: 'Sign Request', value: 'sign', action: 'Sign an HTTP request' }],
				default: 'sign',
			},
			{
				displayName: 'Method',
				name: 'method',
				type: 'options',
				options: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].map((m) => ({
					name: m,
					value: m,
				})),
				default: 'GET',
			},
			{
				displayName: 'URL',
				name: 'url',
				type: 'string',
				default: '',
				required: true,
				placeholder: 'https://api.example.com/v1/things',
				description: 'Full URL of the request you will send. It must match what the HTTP Request node sends.',
			},
			{
				displayName: 'Headers',
				name: 'headers',
				type: 'fixedCollection',
				typeOptions: { multipleValues: true },
				default: {},
				description: 'Request headers. Only needed for headers you cover in the signature.',
				options: [
					{
						name: 'header',
						displayName: 'Header',
						values: [
							{ displayName: 'Name', name: 'name', type: 'string', default: '' },
							{ displayName: 'Value', name: 'value', type: 'string', default: '' },
						],
					},
				],
			},
			{
				displayName: 'Body',
				name: 'body',
				type: 'string',
				default: '',
				typeOptions: { rows: 3 },
				description:
					'Exact request body, byte for byte as the HTTP Request node will send it. If set, Content-Digest (SHA-256) is computed.',
			},
			{
				displayName: 'Covered Components',
				name: 'components',
				type: 'string',
				default: '',
				placeholder: '@method, @authority, @path, content-digest',
				description:
					'Comma-separated, in order. Derived (@method, @authority, @path, @query, @scheme, @target-uri, @request-target) or header names. Empty uses @method, @authority, @path and content-digest when there is a body.',
			},
			{
				displayName: 'Options',
				name: 'options',
				type: 'collection',
				placeholder: 'Add option',
				default: {},
				options: [
					{
						displayName: 'Expires After (Seconds)',
						name: 'expiresIn',
						type: 'number',
						default: 0,
						description: 'Adds an expires parameter this many seconds from now. 0 means none.',
					},
					{
						displayName: 'Include Created',
						name: 'includeCreated',
						type: 'boolean',
						default: true,
						description: 'Whether to add the current time as the created parameter',
					},
					{ displayName: 'Label', name: 'label', type: 'string', default: 'sig1' },
					{ displayName: 'Nonce', name: 'nonce', type: 'string', default: '' },
					{
						displayName: 'Tag',
						name: 'tag',
						type: 'string',
						default: '',
						description: 'Application tag, e.g. web-bot-auth',
					},
				],
			},
		],
	};

	async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
		const items = this.getInputData();
		const out: INodeExecutionData[] = [];
		const cred = await this.getCredentials('httpMessageSignatureApi');

		for (let i = 0; i < items.length; i++) {
			try {
				const headerRows =
					((this.getNodeParameter('headers', i, {}) as IDataObject).header as
						| Array<{ name: string; value: string }>
						| undefined) ?? [];
				const headers: Record<string, string> = {};
				for (const h of headerRows) if (h.name) headers[h.name] = h.value;
				const opts = this.getNodeParameter('options', i, {}) as IDataObject;
				const comps = (this.getNodeParameter('components', i, '') as string)
					.split(',')
					.map((s) => s.trim())
					.filter(Boolean);
				const now = Math.floor(Date.now() / 1000);
				const r = signRequest({
					method: this.getNodeParameter('method', i) as string,
					url: this.getNodeParameter('url', i) as string,
					headers,
					body: (this.getNodeParameter('body', i, '') as string) || undefined,
					components: comps,
					privateKey: cred.privateKey as string,
					keyId: cred.keyId as string,
					label: (opts.label as string) || undefined,
					created: opts.includeCreated === false ? null : now,
					expires: opts.expiresIn ? now + (opts.expiresIn as number) : undefined,
					nonce: (opts.nonce as string) || undefined,
					tag: (opts.tag as string) || undefined,
				});
				out.push({
					json: {
						...items[i].json,
						headers: r.headers,
						signatureInput: r.signatureInput,
						signature: r.signature,
						...(r.contentDigest ? { contentDigest: r.contentDigest } : {}),
					},
					pairedItem: i,
				});
			} catch (error) {
				if (this.continueOnFail()) {
					out.push({ json: { ...items[i].json, error: (error as Error).message }, pairedItem: i });
				} else {
					throw new NodeOperationError(this.getNode(), error as Error, { itemIndex: i });
				}
			}
		}
		return [out];
	}
}
