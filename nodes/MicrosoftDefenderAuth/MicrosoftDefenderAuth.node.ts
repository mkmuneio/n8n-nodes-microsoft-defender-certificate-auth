import type {
	IExecuteFunctions,
	INodeExecutionData,
	INodeType,
	INodeTypeDescription,
} from 'n8n-workflow';
import { NodeConnectionTypes } from 'n8n-workflow';

/**
 * Registers the credential so n8n can offer it as a predefined type in HTTP Request.
 */
// eslint-disable-next-line @n8n/community-nodes/node-usable-as-tool -- Hidden credential carrier; it must not appear in the AI tool picker.
export class MicrosoftDefenderAuth implements INodeType {
	// eslint-disable-next-line @n8n/community-nodes/resource-operation-pattern -- The hidden carrier has no operations.
	description: INodeTypeDescription = {
		displayName: 'Microsoft Defender Authentication',
		name: 'microsoftDefenderAuth',
		icon: {
			light: 'file:defender-auth.light.svg',
			dark: 'file:defender-auth.dark.svg',
		},
		group: ['transform'],
		version: 1,
		hidden: true,
		description:
			'Internal credential carrier. Use Microsoft Defender Service Principal API from an HTTP Request node.',
		subtitle: 'Certificate API authentication',
		defaults: { name: 'Microsoft Defender Authentication' },
		inputs: [NodeConnectionTypes.Main],
		outputs: [NodeConnectionTypes.Main],
		credentials: [
			{
				name: 'microsoftDefenderServicePrincipalApi',
				required: true,
			},
		],
		properties: [],
	};

	async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
		return [this.getInputData()];
	}
}
