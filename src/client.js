// For backends: the Server API client, sealed results and webhook signatures, under the names of Fingerprint's Node Server
// API SDK v6 (@fingerprintjs/fingerprintjs-pro-server-api), which calls the same routes (Server API v3). The events are
// visitorprint's, flat (event.visitorId), not Fingerprint's (event.products.identification.data.visitorId).
import { unseal, verifyWebhook } from './seal.js';

export const DecryptionAlgorithm = Object.freeze({ Aes256Gcm: 'aes-256-gcm' });

export class SdkError extends Error {
  constructor(message, response, cause) {
    super(message, { cause });
    this.name = new.target.name;
    this.response = response;
  }
}

// errorCode: the server's `error` (forbidden, not_found, invalid_request, ...); message: its `message`, else the same.
export class RequestError extends SdkError {
  constructor(message, body, statusCode, errorCode, response) {
    super(message, response);
    this.responseBody = body;
    this.statusCode = statusCode;
    this.errorCode = errorCode;
  }
}

export class TooManyRequestsError extends RequestError {
  constructor(body, response) {
    super(body?.error ?? 'too_many_requests', body, 429, body?.error ?? 'too_many_requests', response);
    this.retryAfter = parseInt(response.headers.get('retry-after') ?? '', 10) || 0; // seconds
  }
}

const id = (value, name) => {
  if (!value) throw new TypeError(name + ' is not set');
  return encodeURIComponent(value);
};

export class FingerprintJsServerApiClient {
  // endpoint: the visitorprint server's base URL (with its path when mounted under one), in place of Fingerprint's region.
  constructor({ endpoint, apiKey, fetch = globalThis.fetch } = {}) {
    if (!endpoint) throw new TypeError('endpoint is not set');
    if (!apiKey) throw new TypeError('apiKey is not set');
    this.endpoint = String(endpoint).replace(/\/+$/, '');
    this.apiKey = apiKey;
    this.fetch = fetch;
  }

  async getEvent(requestId) { return this.#call('GET', '/events/' + id(requestId, 'requestId')); }

  // body: any of linkedId, tag (an object), suspect (a boolean); events up to 10 days old.
  async updateEvent(body, requestId) { await this.#call('PUT', '/events/' + id(requestId, 'requestId'), { body }); }

  async deleteVisitorData(visitorId) { await this.#call('DELETE', '/visitors/' + id(visitorId, 'visitorId')); }

  // filter: the query parameters of GET /events/search ({ limit, visitor_id, pagination_key, vpn, ... }).
  async searchEvents(filter) { return this.#call('GET', '/events/search', { query: filter }); }

  // filter: { limit } (1 to 500, default 50).
  async getVisits(visitorId, filter) { return this.#call('GET', '/visitors/' + id(visitorId, 'visitorId'), { query: filter }); }

  async #call(method, path, { query, body } = {}) {
    const search = new URLSearchParams(Object.entries(query ?? {}).filter(([, value]) => value !== undefined && value !== null).map(([key, value]) => [key, String(value)]));
    const headers = { 'auth-api-key': this.apiKey };
    if (body !== undefined) headers['content-type'] = 'application/json';
    const response = await this.fetch(this.endpoint + path + (search.size ? '?' + search : ''), { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    let json;
    try { json = await response.json(); } catch (error) { throw new SdkError('Failed to parse JSON response', response, error); }
    if (response.status === 200) return json;
    if (response.status === 429) throw new TooManyRequestsError(json, response);
    throw new RequestError(json?.message ?? json?.error ?? 'Unknown error', json, response.status, json?.error ?? response.statusText, response);
  }
}

// sealedData: the sealedResult (base64, or its bytes); keys: [{ key: 32 bytes, algorithm: 'aes-256-gcm' }]. The first key
// that opens it wins, so the old key can stay listed while rotating SEAL_KEY.
export async function unsealEventsResponse(sealedData, decryptionKeys) {
  for (const { algorithm } of decryptionKeys) {
    if (algorithm !== DecryptionAlgorithm.Aes256Gcm) throw new Error('Unsupported decryption algorithm: ' + algorithm);
  }
  return unseal(sealedData, decryptionKeys.map(({ key }) => key));
}

// header: the fpjs-event-signature header; data: the raw request body, as received.
export function isValidWebhookSignature({ header, data, secret }) {
  return verifyWebhook(header, data, secret);
}
