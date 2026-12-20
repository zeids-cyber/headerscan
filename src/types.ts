export type VerdictLevel = "pass" | "fail" | "none";
export type IpClass = "public" | "private" | "loopback" | "link-local" | "cgnat" | "documentation" | "internal-relay" | "reserved" | "invalid";
export type FindingSeverity = "suspicious" | "warning" | "info";

export interface AuthMechanism { name: "SPF" | "DKIM" | "DMARC"; verdict: VerdictLevel; raw: string }
export interface SenderIdentity { raw: string; email: string; domain: string }
export interface SenderInfo {
  from: SenderIdentity;
  replyTo: SenderIdentity | null;
  returnPath: SenderIdentity | null;
  replyToMismatch: boolean;
  returnPathMismatch: boolean;
}
export interface RelayHop {
  index: number; label: string; byHost: string; ip: string | null; timestamp: string; raw: string;
  isOrigin: boolean; isInternal: boolean; ipClass: IpClass | null;
}
export interface Finding { severity: FindingSeverity; text: string }
export interface AnalysisResult {
  auth: AuthMechanism[]; authHeaderPresent: boolean; sender: SenderInfo; hops: RelayHop[];
  originatingIp: string | null; originatingIpClass: IpClass | null; findings: Finding[];
  parsedAt: string; rawHeaderCount: number;
}
