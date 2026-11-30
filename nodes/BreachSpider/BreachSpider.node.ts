import { NodeConnectionTypes, type INodeType, type INodeTypeDescription } from 'n8n-workflow';
import { buildChangesBody, buildCheckBody, deviceResult, unwrapData } from './shared/transform';

export class BreachSpider implements INodeType {
	description: INodeTypeDescription = {
		displayName: 'BreachSpider',
		name: 'breachSpider',
		icon: { light: 'file:../../icons/breachspider.svg', dark: 'file:../../icons/breachspider.dark.svg' },
		group: ['transform'],
		version: 1,
		subtitle: '={{$parameter["operation"] + ": " + $parameter["resource"]}}',
		description:
			'Match ICS/OT and IT devices to the CVEs that affect their exact firmware version, with the vendor fix for each finding',
		defaults: {
			name: 'BreachSpider',
		},
		usableAsTool: true,
		inputs: [NodeConnectionTypes.Main],
		outputs: [NodeConnectionTypes.Main],
		credentials: [
			{
				name: 'breachSpiderApi',
				required: true,
			},
		],
		requestDefaults: {
			baseURL: 'https://breachspider.com/api',
			headers: {
				Accept: 'application/json',
				'Content-Type': 'application/json',
			},
		},
		properties: [
			{
				displayName: 'Resource',
				name: 'resource',
				type: 'options',
				noDataExpression: true,
				options: [
					{ name: 'Device', value: 'device' },
					{ name: 'CVE', value: 'cve' },
				],
				default: 'device',
			},

			// ---- Device ---------------------------------------------------------------------------------------------
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				displayOptions: { show: { resource: ['device'] } },
				options: [
					{
						name: 'Check',
						value: 'check',
						action: 'Check a device for vulnerabilities',
						description:
							'Find the CVEs that affect a device at its exact version, with the source and the vendor fix for each',
						routing: {
							request: { method: 'POST', url: '/v1/assets/correlate-cves' },
							send: { preSend: [buildCheckBody] },
							output: { postReceive: [deviceResult] },
						},
					},
					{
						name: 'Check for Changes',
						value: 'checkChanges',
						action: 'Check a device for changes since an earlier check',
						description:
							'Re-check a device by the result hash of an earlier check; says whether its findings or status changed',
						routing: {
							request: { method: 'POST', url: '/v1/assets/correlate-cves/check' },
							send: { preSend: [buildChangesBody] },
							output: { postReceive: [unwrapData] },
						},
					},
				],
				default: 'check',
			},
			{
				displayName: 'Vendor',
				name: 'vendor',
				type: 'string',
				required: true,
				default: '',
				placeholder: 'e.g. Siemens',
				description: 'The manufacturer, as your inventory writes it',
				displayOptions: { show: { resource: ['device'] } },
			},
			{
				displayName: 'Product',
				name: 'product',
				type: 'string',
				required: true,
				default: '',
				placeholder: 'e.g. SIMATIC S7-1500 CPU 1516-3 PN/DP',
				description: 'The model or product as your inventory writes it, or an order number. No CPE needed.',
				displayOptions: { show: { resource: ['device'] } },
			},
			{
				displayName: 'Version',
				name: 'version',
				type: 'string',
				required: true,
				default: '',
				placeholder: 'e.g. 2.9.4',
				description: 'The firmware or software version',
				displayOptions: { show: { resource: ['device'] } },
			},
			{
				displayName: 'Asset ID',
				name: 'assetId',
				type: 'string',
				default: '',
				placeholder: 'e.g. PLC-01',
				description:
					'A neutral label for the device. Never use host names, IP or MAC addresses or serial numbers.',
				displayOptions: { show: { resource: ['device'], operation: ['check'] } },
			},
			{
				displayName: 'Asset ID',
				name: 'assetId',
				type: 'string',
				required: true,
				default: '',
				placeholder: 'e.g. PLC-01',
				description: 'The asset ID used in the earlier check',
				displayOptions: { show: { resource: ['device'], operation: ['checkChanges'] } },
			},
			{
				displayName: 'Result Hash',
				name: 'resultHash',
				type: 'string',
				required: true,
				default: '',
				placeholder: 'sha256:…',
				description: 'The result_hash of the earlier check of this device',
				displayOptions: { show: { resource: ['device'], operation: ['checkChanges'] } },
			},
			{
				displayName: 'Status Hash',
				name: 'statusHash',
				type: 'string',
				default: '',
				placeholder: 'sha256:…',
				description:
					'Optional status_hash of the earlier check. With it, the answer also reports status changes (known-exploited, lifecycle, firmware).',
				displayOptions: { show: { resource: ['device'], operation: ['checkChanges'] } },
			},
			{
				displayName: 'Simplify',
				name: 'simplify',
				type: 'boolean',
				default: true,
				description:
					'Whether to return a flat summary (assessment, counts and one line per CVE) instead of the full API result',
				displayOptions: { show: { resource: ['device'], operation: ['check'] } },
			},
			{
				displayName: 'Options',
				name: 'options',
				type: 'collection',
				placeholder: 'Add Option',
				default: {},
				displayOptions: { show: { resource: ['device'], operation: ['check'] } },
				options: [
					{
						displayName: 'Confirmed Only',
						name: 'confirmedOnly',
						type: 'boolean',
						default: false,
						description: 'Whether to return only the CVEs confirmed for this exact version',
					},
					{
						displayName: 'Known Exploited Only',
						name: 'knownExploitedOnly',
						type: 'boolean',
						default: false,
						description:
							'Whether to return only CVEs in the CISA Known Exploited Vulnerabilities catalog',
					},
				],
			},

			// ---- CVE ------------------------------------------------------------------------------------------------
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				displayOptions: { show: { resource: ['cve'] } },
				options: [
					{
						name: 'Get',
						value: 'get',
						action: 'Get a CVE',
						description: 'Get one CVE with its scores, known-exploited status and affected products',
						routing: {
							request: {
								method: 'GET',
								url: '=/v1/cves/{{ toPathSegment($parameter.cveId.trim().toUpperCase()) }}',
							},
							output: { postReceive: [unwrapData] },
						},
					},
				],
				default: 'get',
			},
			{
				displayName: 'CVE ID',
				name: 'cveId',
				type: 'string',
				required: true,
				default: '',
				placeholder: 'e.g. CVE-2024-9137',
				displayOptions: { show: { resource: ['cve'] } },
			},
		],
	};
}
