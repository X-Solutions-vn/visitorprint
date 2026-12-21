export interface LoadOptions {
  /** Where the server is mounted: '' (this origin) or a path such as '/fp'. */
  endpoint?: string;
  /** frame.html on another registrable domain (HTTPS): incognito detection in Chromium. */
  frame?: string | null;
  /** Fingerprint's other options (apiKey, region, ...) are ignored. */
  [option: string]: unknown;
}

export interface GetOptions {
  linkedId?: string;
  tag?: Record<string, unknown>;
}

export interface GetResult {
  requestId: string;
  visitorId: string;
  visitorFound: boolean;
  confidence: { score: number };
  /** Only when the server has SEAL_KEY. */
  sealedResult?: string;
}

export interface Agent {
  get(options?: GetOptions): Promise<GetResult>;
}

export function load(options?: LoadOptions): Promise<Agent>;

declare const FingerprintJS: { load: typeof load };
export default FingerprintJS;
