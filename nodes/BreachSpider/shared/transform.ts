import type {
	IDataObject,
	IExecuteSingleFunctions,
	IHttpRequestOptions,
	IN8nHttpFullResponse,
	INodeExecutionData,
} from 'n8n-workflow';
import { NodeOperationError } from 'n8n-workflow';

const CONFIRMED = 'CONFIRMED_AFFECTED';
const NOTES: Record<string, string> = {
	affected:
		'At least one CVE is confirmed for this exact version. Each finding gives its source and the fix.',
	needs_review:
		'The device could not be checked completely (product not resolved, matched only as a family, or the version could not be compared). This is not a clean result.',
	no_confirmed_cves:
		'No CVE is confirmed for this version in the sources BreachSpider holds. This is not a statement that the device is secure.',
};

function isRecord(value: unknown): value is IDataObject {
	return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function text(value: unknown): string | null {
	return typeof value === 'string' && value.trim() !== '' ? value : null;
}

function required(this: IExecuteSingleFunctions, name: string, label: string): string {
	const value = String(this.getNodeParameter(name, '') ?? '').trim();
	if (value === '') {
		throw new NodeOperationError(this.getNode(), `${label} is required.`);
	}
	return value;
}

/** Builds the body of POST /v1/assets/correlate-cves for the current item (one device). */
export async function buildCheckBody(
	this: IExecuteSingleFunctions,
	requestOptions: IHttpRequestOptions,
): Promise<IHttpRequestOptions> {
	const options = this.getNodeParameter('options', {}) as IDataObject;
	const assetId = String(this.getNodeParameter('assetId', '') ?? '').trim() || 'DEVICE-1';
	requestOptions.body = {
		assets: [
			{
				asset_id: assetId,
				vendor: required.call(this, 'vendor', 'Vendor'),
				product: required.call(this, 'product', 'Product'),
				version: required.call(this, 'version', 'Version'),
			},
		],
		options: {
			confirmed_only: options.confirmedOnly === true,
			known_exploited_only: options.knownExploitedOnly === true,
			include_capec: false,
		},
	};
	return requestOptions;
}

/** Builds the body of POST /v1/assets/correlate-cves/check for the current item (one device). */
export async function buildChangesBody(
	this: IExecuteSingleFunctions,
	requestOptions: IHttpRequestOptions,
): Promise<IHttpRequestOptions> {
	const asset: IDataObject = {
		asset_id: required.call(this, 'assetId', 'Asset ID'),
		vendor: required.call(this, 'vendor', 'Vendor'),
		product: required.call(this, 'product', 'Product'),
		version: required.call(this, 'version', 'Version'),
		result_hash: required.call(this, 'resultHash', 'Result Hash'),
	};
	const statusHash = String(this.getNodeParameter('statusHash', '') ?? '').trim();
	if (statusHash !== '') {
		asset.status_hash = statusHash;
	}
	requestOptions.body = { assets: [asset] };
	return requestOptions;
}

/** Returns the device result, flattened unless "Simplify" is off. Never reports an unchecked device as clean. */
export async function deviceResult(
	this: IExecuteSingleFunctions,
	items: INodeExecutionData[],
	response: IN8nHttpFullResponse,
): Promise<INodeExecutionData[]> {
	const body = isRecord(response.body) ? response.body : {};
	const data = isRecord(body.data) ? body.data : {};
	const results = Array.isArray(data.results) ? data.results.filter(isRecord) : [];
	const simplify = this.getNodeParameter('simplify', true) as boolean;
	return results.map((result) => ({ json: simplify ? simplifyDevice(result) : result }));
}

/** Returns the `data` member of the API response envelope. */
export async function unwrapData(
	this: IExecuteSingleFunctions,
	items: INodeExecutionData[],
	response: IN8nHttpFullResponse,
): Promise<INodeExecutionData[]> {
	const body = isRecord(response.body) ? response.body : {};
	return [{ json: isRecord(body.data) ? body.data : {} }];
}

export function simplifyDevice(r: IDataObject): IDataObject {
	const resolution = isRecord(r.resolution) ? r.resolution : {};
	const status = text(resolution.status) ?? 'unresolved';
	const cves = (Array.isArray(r.cves) ? r.cves : []).filter(isRecord).map(simplifyFinding);
	const page = isRecord(r.cves_page) ? r.cves_page : {};
	const confirmed = cves.filter((c) => c.applicability === CONFIRMED);
	const assessment =
		status !== 'resolved' || r.needs_review === true
			? 'needs_review'
			: confirmed.length > 0
				? 'affected'
				: 'no_confirmed_cves';
	return {
		asset_id: text(r.asset_id),
		assessment,
		assessment_note: NOTES[assessment],
		resolution_status: status,
		matched_vendor: isRecord(resolution.vendor) ? text(resolution.vendor.name) : null,
		matched_product: isRecord(resolution.product) ? text(resolution.product.name) : null,
		confidence: text(resolution.confidence_band),
		confirmed_cves: confirmed.length,
		known_exploited_cves: confirmed.filter((c) => c.known_exploited === true).length,
		total_cves: typeof page.total === 'number' ? page.total : cves.length,
		cves,
		warnings: (Array.isArray(r.warnings) ? r.warnings : [])
			.filter(isRecord)
			.map((w) => ({ code: text(w.code), message: text(w.message) })),
		result_hash: text(r.result_hash),
		status_hash: text(r.status_hash),
	};
}

function simplifyFinding(c: IDataObject): IDataObject {
	const scoring = isRecord(c.scoring) ? c.scoring : {};
	const cvss = isRecord(scoring.cvss) ? scoring.cvss : {};
	const epss = isRecord(scoring.epss) ? scoring.epss : {};
	const exploitation = isRecord(c.exploitation) ? c.exploitation : {};
	const fix = isRecord(c.fix) ? c.fix : {};
	const refs = isRecord(c.references) ? c.references : {};
	return {
		cve_id: text(c.cve_id),
		applicability: text(c.applicability),
		reason: text(c.applicability_reason) ?? text(c.priority_reason),
		severity: text(cvss.severity),
		cvss_score: typeof cvss.score === 'number' ? cvss.score : null,
		epss_score: typeof epss.score === 'number' ? epss.score : null,
		known_exploited: exploitation.kev_flagged === true,
		fix_action: text(fix.action),
		fix_source: text(fix.source),
		fix_document: text(fix.document),
		vendor_advisories: (Array.isArray(refs.vendor_advisories) ? refs.vendor_advisories : [])
			.filter(isRecord)
			.map((a) => text(a.url))
			.filter((u): u is string => u !== null),
		breachspider_url: text(refs.breachspider_url),
	};
}
