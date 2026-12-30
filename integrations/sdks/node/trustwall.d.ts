export interface OSFWClientOptions {
  baseUrl: string;
  token: string;
  timeoutMs?: number;
}

export interface BanOptions {
  direction?: "both" | "in";
  duration?: string;
  reason?: string;
  idempotencyKey?: string;
}

export interface BatchBanItem {
  target: string;
  direction?: "both" | "in";
  duration?: string;
  reason?: string;
}

export declare class TrustWallClient {
  constructor(opts: OSFWClientOptions);
  status(): Promise<Record<string, unknown>>;
  listBans(): Promise<Record<string, unknown>>;
  explainIP(ip: string): Promise<Record<string, unknown>>;
  ban(target: string, opts?: BanOptions): Promise<Record<string, unknown>>;
  banBatch(bans: BatchBanItem[], idempotencyKey?: string): Promise<Record<string, unknown>>;
  unban(target: string): Promise<Record<string, unknown>>;
  reportEvent(event: Record<string, unknown>): Promise<Record<string, unknown>>;
}
