/** An event as visitorprint stores it (README, Use): flat, not Fingerprint's products.* shape. */
export interface Event {
  requestId: string;
  visitorId: string;
  visitorFound: boolean;
  method: 'stored' | 'device' | 'fuzzy' | 'new';
  confidence: { score: number };
  /** false: linked to the visitor by similarity only, now or when its token was given (README, How a visitor is identified). */
  verified?: boolean;
  timestamp: number;
  /** Unix ms before this visit; null for a new visitor. */
  firstSeenAt?: number | null;
  lastSeenAt?: number | null;
  /** Unix ms of the last visit whose stored ID or device ID came from other hardware than the visit before; null: never. */
  hardwareChangedAt?: number | null;
  linkedId: string | null;
  tag: Record<string, unknown> | null;
  suspect?: boolean;
  [field: string]: unknown;
}

export declare const DecryptionAlgorithm: { readonly Aes256Gcm: 'aes-256-gcm' };

export interface DecryptionKey {
  /** 32 bytes, or their base64. */
  key: Uint8Array | string;
  algorithm: 'aes-256-gcm';
}

export declare class SdkError extends Error {
  readonly response?: Response;
  constructor(message: string, response?: Response, cause?: unknown);
}

export declare class RequestError<Code extends number = number, Body = unknown> extends SdkError {
  readonly statusCode: Code;
  readonly errorCode: string;
  readonly responseBody: Body;
  readonly response: Response;
}

export declare class TooManyRequestsError extends RequestError<429> {
  /** Seconds. */
  readonly retryAfter: number;
}

export interface Options {
  /** The server's base URL, with its path when mounted under one. */
  endpoint: string;
  apiKey: string;
  fetch?: typeof fetch;
}

/** The query parameters of GET /events/search (README, Use). */
export interface SearchEventsFilter {
  limit: number;
  pagination_key?: string;
  visitor_id?: string;
  linked_id?: string;
  [param: string]: string | number | boolean | undefined;
}

export declare class FingerprintJsServerApiClient {
  constructor(options: Readonly<Options>);
  getEvent(requestId: string): Promise<Event>;
  updateEvent(body: { linkedId?: string; tag?: Record<string, unknown>; suspect?: boolean }, requestId: string): Promise<void>;
  deleteVisitorData(visitorId: string): Promise<void>;
  searchEvents(filter: SearchEventsFilter): Promise<{ events: Event[]; paginationKey?: string }>;
  getVisits(visitorId: string, filter?: { limit?: number }): Promise<{ visitorId: string; visits: Event[] }>;
}

/** sealedData: the sealedResult, base64 or its bytes. */
export declare function unsealEventsResponse(sealedData: string | Uint8Array, decryptionKeys: DecryptionKey[]): Promise<Event>;

/** header: fpjs-event-signature; data: the raw request body. */
export declare function isValidWebhookSignature(params: { header: string | null | undefined; data: Uint8Array | string; secret: string }): boolean;
