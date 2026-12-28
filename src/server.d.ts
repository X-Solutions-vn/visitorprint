import type { IncomingMessage, Server, ServerResponse } from 'node:http';

/** SQLite (openStore) or Postgres (openPgStore) events. */
export interface Store {
  close(): unknown;
  [method: string]: unknown;
}
export type Geo = (ip: string | null) => unknown;
export type P0f = (ip: string | null) => Promise<unknown>;

export declare function openStore(file: string): Store;
export declare function openPgStore(url: string): Promise<Store>;
/** MaxMind-format .mmdb files and IP lists { flag: file } (README, Network signals). */
export declare function openGeo(files?: string[], lists?: Record<string, string>): Geo;
export declare function openP0f(socketPath: string, options?: { timeout?: number }): P0f;

/** The environment variables of README, Run. */
export interface ServerOptions {
  store: Store;
  tokenSecret: string;
  apiKey: string;
  sealKey?: string | Uint8Array | null;
  webhook?: { url: string; secret: string } | null;
  tls?: { key: string | Uint8Array; cert: string | Uint8Array } | null;
  trustProxy?: boolean | number;
  fingerproxy?: boolean;
  ja4Header?: string | null;
  geo?: Geo | null;
  p0f?: P0f | null;
  cookieName?: string;
  /** Identify calls per minute per client IP; default 600, 0 = no limit. */
  rateLimit?: number;
  /** Identify calls per day per client IP; default 50,000, 0 = no daily limit. Off with rateLimit 0. */
  dailyLimit?: number;
  highActivity?: number;
  ja4plus?: boolean;
  /** Accept previous visitor tokens and device keys while rotating tokenSecret. */
  oldTokenSecret?: string | null;
  /** Store query strings and fragments in event URLs. */
  fullUrl?: boolean;
  /** Event retention in days; 0 keeps all events. */
  retentionDays?: number;
  /** linkedId is the signed-in account: also look for a visitor among its earlier visits. */
  matchLinkedId?: boolean;
}

export interface VisitorPrintServer {
  server: Server;
  /** Mount under a path of a Node backend, before any body parser. */
  handler(req: IncomingMessage, res: ServerResponse): Promise<void>;
  listen(port?: number, host?: string): Promise<{ port: number; url: string }>;
  close(): Promise<void>;
}

export declare function createServer(options: ServerOptions): VisitorPrintServer;
