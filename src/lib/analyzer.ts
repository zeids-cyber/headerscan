import type { AnalysisResult, AuthMechanism, Finding, IpClass, RelayHop, SenderInfo, VerdictLevel } from "../types";
import { classifyIP, isIPv4, isIPv6 } from "./ip";
import { extractEmailAndDomain, parseHeaderMap } from "./parser";

const verdictOf = (v?: string): VerdictLevel => {
  const l = (v || "").toLowerCase();
  if (l === "pass") return "pass";
  return ["fail", "softfail", "permerror", "temperror"].includes(l) ? "fail" : "none";
};

export function parseAuthenticationResults(headers: string[]): AuthMechanism[] {
  const clauses = headers.join(";").split(";").map((c) => c.trim());
  return (["SPF", "DKIM", "DMARC"] as const).map((name): AuthMechanism => {
    const re = new RegExp(`^${name}\\s*=\\s*([A-Za-z]+)`, "i");
    const clause = clauses.find((c) => re.test(c));
    if (!clause) return { name, verdict: "none", raw: "missing" };
    return { name, verdict: verdictOf(clause.match(re)?.[1]), raw: clause };
  });
}

/** Relaxed alignment: same domain, or one is a subdomain of the other (no public-suffix list in v1). */
export const aligned = (a: string, b: string) => a === b || a.endsWith("." + b) || b.endsWith("." + a);

export function parseSenderIdentity(fromRaw: string, replyToRaw: string | null, returnPathRaw: string | null): SenderInfo {
  const from = extractEmailAndDomain(fromRaw);
  const replyTo = replyToRaw ? extractEmailAndDomain(replyToRaw) : null;
  const returnPath = returnPathRaw ? extractEmailAndDomain(returnPathRaw) : null;
  const differs = (x: { domain: string } | null) => Boolean(x?.domain && from.domain && !aligned(x.domain, from.domain));
  return { from, replyTo, returnPath, replyToMismatch: differs(replyTo), returnPathMismatch: differs(returnPath) };
}

export function parseReceivedHop(raw: string, index: number): RelayHop {
  const semi = raw.lastIndexOf(";");
  const body = semi !== -1 ? raw.slice(0, semi).trim() : raw.trim();
  const timestamp = semi !== -1 ? raw.slice(semi + 1).trim() : "unknown timestamp";

  const fromMatch = body.match(/\bfrom\s+([^\s(]+)(?:\s*\(([^)]*)\))?/i);
  const byHost = body.match(/\bby\s+([^\s;]+)/i)?.[1]?.replace(/[;,]/, "") || "";
  const fromHost = fromMatch?.[1] || "";
  const parens = fromMatch?.[2] || "";

  // Hops like "by 2002:a05:6a00:..." have no "from": show the IPv6 literal as an internal hop
  if (!fromHost && /^2002:/i.test(byHost)) {
    return { index, label: "Internal hop", byHost, ip: byHost, timestamp, raw, isOrigin: false, isInternal: true, ipClass: classifyIP(byHost) };
  }

  let ip: string | null = null;
  const bracket = parens.match(/\[([^\]]+)\]/)?.[1].trim();
  if (bracket && (isIPv4(bracket) || isIPv6(bracket))) ip = bracket;
  if (!ip) ip = parens.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/)?.[0] ?? null;
  if (!ip && (isIPv4(fromHost) || isIPv6(fromHost))) ip = fromHost;

  const ipClass = ip ? classifyIP(ip) : null;
  return { index, label: fromHost || byHost || "Unknown relay", byHost, ip, timestamp, raw, isOrigin: false, isInternal: ipClass === "internal-relay", ipClass };
}

const NON_ROUTABLE: IpClass[] = ["private", "loopback", "link-local", "cgnat", "reserved"];

function buildFindings(auth: AuthMechanism[], hasAuth: boolean, sender: SenderInfo, hops: RelayHop[], ip: string | null, ipClass: IpClass | null): Finding[] {
  const f: Finding[] = [];
  const add = (severity: Finding["severity"], text: string) => f.push({ severity, text });
  const get = (n: string) => auth.find((a) => a.name === n)!;
  const [spf, dkim, dmarc] = [get("SPF"), get("DKIM"), get("DMARC")];

  if (!hasAuth) {
    add("warning", "No Authentication-Results header found, so SPF, DKIM and DMARC cannot be checked from these headers.");
  } else {
    if (spf.verdict === "fail") add("suspicious", "SPF failed: the sending IP is not authorized for the envelope domain.");
    else if (spf.verdict === "none") add("warning", "SPF result is missing or neutral.");
    if (dkim.verdict === "fail") add("suspicious", "DKIM failed: the signature is invalid or the message was modified in transit.");
    else if (dkim.verdict === "none") add("warning", "DKIM signature is missing or was not verified.");
    if (dmarc.verdict === "fail") add("suspicious", "DMARC failed: the visible From domain does not align with SPF or DKIM.");
    else if (dmarc.verdict === "none") add("warning", "DMARC result is missing, so the domain's policy could not be confirmed.");
  }

  if (sender.replyToMismatch && sender.replyTo) add("suspicious", `Reply-To domain (${sender.replyTo.domain}) does not match the From domain (${sender.from.domain}). Replies would go somewhere else.`);
  if (sender.returnPathMismatch && sender.returnPath) add("warning", `Return-Path domain (${sender.returnPath.domain}) does not match the From domain (${sender.from.domain}).`);

  if (ipClass && NON_ROUTABLE.includes(ipClass)) add("warning", `Originating IP (${ip}) is private or non-routable (${ipClass}).`);
  else if (ipClass === "documentation") add("info", `Originating IP (${ip}) is in an RFC 5737 documentation range, so it is not a live internet host.`);
  else if (ipClass === "internal-relay") add("warning", `The earliest hop (${ip}) is an internal relay address, not a public sender IP.`);

  if (hops.length <= 1) add("warning", "The Received chain is missing or has one hop, so the relay path is stripped or internal only.");
  if (sender.from.domain === "privaterelay.appleid.com") add("info", "Sent through Apple's Hide My Email relay. A pass here authenticates Apple's relay, not the original brand's domain.");
  if (f.length === 0) add("info", "No rule-based findings. Still review links and attachments manually.");

  const rank = { suspicious: 0, warning: 1, info: 2 };
  return f.sort((a, b) => rank[a.severity] - rank[b.severity]);
}

export function analyzeRawHeaders(raw: string): AnalysisResult {
  const map = parseHeaderMap(raw);
  const authHeaders = map.getAll("Authentication-Results");
  const hasAuth = authHeaders.length > 0;
  const auth = hasAuth ? parseAuthenticationResults(authHeaders) : parseAuthenticationResults([]);
  const sender = parseSenderIdentity(map.get("From") || "", map.get("Reply-To"), map.get("Return-Path"));

  // Received headers are newest-first in the file; reverse so the path reads origin to destination
  const hops = map.getAll("Received").map((h, i) => parseReceivedHop(h, i)).reverse().map((h, i) => ({ ...h, index: i }));

  let originIdx = hops.findIndex((h) => h.ip && !h.isInternal && h.ipClass !== "private" && h.ipClass !== "loopback" && h.ipClass !== "link-local");
  if (originIdx === -1) originIdx = hops.findIndex((h) => Boolean(h.ip));
  const origin = originIdx !== -1 ? hops[originIdx] : null;
  if (origin) origin.isOrigin = true;

  return {
    auth, authHeaderPresent: hasAuth, sender, hops,
    originatingIp: origin?.ip ?? null,
    originatingIpClass: origin?.ipClass ?? null,
    findings: buildFindings(auth, hasAuth, sender, hops, origin?.ip ?? null, origin?.ipClass ?? null),
    parsedAt: new Date().toISOString(),
    rawHeaderCount: map.all.length,
  };
}
