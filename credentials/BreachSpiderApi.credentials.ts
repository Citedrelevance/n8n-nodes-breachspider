import type {
	IAuthenticateGeneric,
	Icon,
	ICredentialTestRequest,
	ICredentialType,
	INodeProperties,
} from 'n8n-workflow';

export class BreachSpiderApi implements ICredentialType {
	name = 'breachSpiderApi';

	displayName = 'BreachSpider API';

	icon: Icon = { light: 'file:../icons/breachspider.svg', dark: 'file:../icons/breachspider.dark.svg' };

	documentationUrl = 'https://breachspider.com/docs/getting-started/authentication/';

	properties: INodeProperties[] = [
		{
			displayName: 'API Key',
			name: 'apiKey',
			type: 'string',
			typeOptions: { password: true },
			default: '',
			required: true,
			description:
				'Your BreachSpider API key (starts with bs_live_). Get one, including a free 14-day trial key, at https://breachspider.com/developers.',
		},
	];

	authenticate: IAuthenticateGeneric = {
		type: 'generic',
		properties: {
			headers: {
				Authorization: '=Bearer {{$credentials.apiKey}}',
			},
		},
	};

	test: ICredentialTestRequest = {
		request: {
			baseURL: 'https://breachspider.com/api',
			url: '/v1/health',
			method: 'GET',
		},
	};
}
