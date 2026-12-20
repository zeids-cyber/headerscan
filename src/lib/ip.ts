import type { IpClass } from "../types";

function parseIPv4(ip: string): number[] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => Number(p));
  return nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255) ? null : nums;
}

export const isIPv4 = (ip: string) => parseIPv4(ip) !== null;

export function isIPv6(ip: string): boolean {
  const cleaned = ip.replace(/^\[|\]$/g, "");
  return /^[0-9a-fA-F:]+$/.test(cleaned) && cleaned.includes(":");
}

export function classifyIP(ipRaw: string | null): IpClass {
  if (!ipRaw) return "invalid";
  const ip = ipRaw.replace(/^\[|\]$/g, "").trim();

  const v4 = parseIPv4(ip);
  if (v4) {
    const [a, b, c] = v4;
    if (a === 127) return "loopback";
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return "private";
    if (a === 169 && b === 254) return "link-local";
    if (a === 100 && b >= 64 && b <= 127) return "cgnat";
    // RFC 5737 documentation ranges
    if ((a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)) return "documentation";
    if (a === 0 || a >= 224) return "reserved";
    return "public";
  }

  if (isIPv6(ip)) {
    const l = ip.toLowerCase();
    if (l === "::1") return "loopback";
    if (l.startsWith("fe80:")) return "link-local";
    if (l.startsWith("fc") || l.startsWith("fd")) return "private";
    if (l.startsWith("2001:db8:")) return "documentation";
    if (l.startsWith("2002:")) return "internal-relay"; // Gmail-style internal hops; see README limitations
    if (l === "::" || l.startsWith("ff")) return "reserved";
    return "public";
  }
  return "invalid";
}

const LABELS: Record<IpClass, string> = {
  private: "Private (RFC 1918)",
  loopback: "Loopback",
  "link-local": "Link-local",
  cgnat: "CGNAT (RFC 6598)",
  documentation: "Documentation range (RFC 5737)",
  "internal-relay": "Internal relay / 6to4 IPv6",
  reserved: "Reserved / multicast",
  public: "Public routable IP",
  invalid: "Unknown",
};

export const ipClassLabel = (cls: IpClass): string => LABELS[cls];
