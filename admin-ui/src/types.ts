export type Role = "VIEWER" | "OPERATOR" | "ADMIN";
export type Mode = "OFF" | "DETECT" | "BLOCK";

export interface Me {
  username: string;
  role: Role;
  stage: "PASSWORD_OK" | "AUTHENTICATED";
  csrfToken: string;
  mustChangePassword: boolean;
}

export interface IpEntry { cidr: string; note?: string | null; expiresAt?: string | null; addedBy?: string | null }
export interface RouteSettings { mode?: Mode | null; paranoiaLevel?: number | null; anomalyThreshold?: number | null; maxBodyBytes?: number | null }
export interface Exclusion { ruleIds: number[]; pathPrefix?: string | null; targets?: string[] | null; note?: string | null }
export interface RateLimitRule {
  id: string; pathPrefix?: string | null; methods: string[]; key: string; limit: number;
  windowSeconds: number; action: "REJECT" | "BAN"; banSeconds: number;
}

export interface LiveConfig {
  version: number;
  updatedAt?: string | null;
  updatedBy?: string | null;
  mode?: Mode | null;
  paranoiaLevel?: number | null;
  anomalyThreshold?: number | null;
  maxBodyBytes?: number | null;
  routes?: Record<string, RouteSettings> | null;
  exclusions?: Exclusion[] | null;
  disabledRuleIds?: number[] | null;
  customRules?: string | null;
  rateLimits?: RateLimitRule[] | null;
  autoBan?: { enabled?: boolean | null; strikeThreshold?: number | null; strikeWindowSeconds?: number | null; banSeconds?: number | null; maxBanSeconds?: number | null } | null;
  allowList?: IpEntry[] | null;
  denyList?: IpEntry[] | null;
  geo?: { blockedCountries?: string[] | null; allowedCountries?: string[] | null; blockedAsns?: number[] | null } | null;
  reputation?: { disabledFeeds?: string[] | null; abuseIpDbMinScore?: number | null } | null;
  bot?: { honeypotPaths?: string[] | null; challengePathPrefixes?: string[] | null; challengeDifficulty?: number | null; blockEmptyUserAgent?: boolean | null } | null;
  response?: { securityHeaders?: boolean | null; removeHeaders?: string[] | null; dataLeakAction?: string | null } | null;
}

export interface Match { ruleId: number; name: string; category: string; severity: string; target?: string; matched?: string }
export interface EventRow {
  id: number; at: string; requestId?: string; clientIp: string; country?: string; asn?: number;
  method: string; path: string; host?: string; userAgent?: string; routeId?: string; mode: string;
  action: string; status: number; score: number; threshold: number; matches: Match[];
}
export interface Count { key: string; count: number }
export interface Stats {
  hours: number; actions: Count[]; categories: Count[]; rules: Count[];
  ips: { ip: string; country?: string; count: number }[]; paths: Count[]; countries: Count[];
  timeline: { hour: string; action: string; count: number }[];
}
export interface RuleView {
  id: number; name: string; category: string; severity: string; paranoia: number; targets: string[];
  transforms: string[]; pattern?: string | null; tags: string[]; source: string; disabled: boolean;
}
export interface Ban { subject: string; secondsLeft: number; reason?: string; by?: string; createdAt?: string }
export interface Version { version: number; createdAt: string; createdBy?: string; comment?: string }
export interface UserView {
  id: number; username: string; role: Role; enabled: boolean; totpEnrolled: boolean;
  mustChangePassword: boolean; createdAt: string; lastLoginAt?: string; locked: boolean;
}
export interface AuditEntry { id: number; at: string; username?: string; clientIp?: string; action: string; target?: string; details?: unknown }
export interface Gateway {
  instanceId: string; startedAt: string; heartbeatAt: string; configVersion: number; configAppliedAt?: string;
  configError?: string; mode: string; paranoiaLevel: number; anomalyThreshold: number; rules: number;
  feeds?: { name: string; entries: number; fetchedAt?: string | null; lastError?: string | null; lastAttempt?: string | null }[];
  geoCountry: boolean; geoAsn: boolean; abuseIpDb: boolean;
}
export interface TestResult { attack: boolean; score: number; threshold: number; matches: Match[]; micros: number }
