import type { SenderIdentity } from "../types";

/** Normalizes line endings and unfolds RFC 5322 folded headers; stops at the first blank line. */
export function extractHeaderLines(raw: string): string[] {
  const lines = raw.replace(/\r\n?/g, "\n").split("\n");
  const out: string[] = [];
  for (const line of lines) {
    if (line.trim() === "") {
      if (out.length > 0) break;
      continue;
    }
    if (/^[ \t]/.test(line) && out.length > 0) out[out.length - 1] += " " + line.trim();
    else out.push(line);
  }
  return out;
}

export interface HeaderMap {
  get(name: string): string | null;
  getAll(name: string): string[];
  all: Array<{ name: string; value: string }>;
}

export function parseHeaderMap(raw: string): HeaderMap {
  const all: Array<{ name: string; value: string }> = [];
  for (const line of extractHeaderLines(raw)) {
    const idx = line.indexOf(":");
    if (idx === -1) continue;
    const name = line.slice(0, idx).trim();
    if (name) all.push({ name, value: line.slice(idx + 1).trim() });
  }
  const getAll = (name: string) => all.filter((h) => h.name.toLowerCase() === name.toLowerCase()).map((h) => h.value);
  return { all, getAll, get: (name) => getAll(name)[0] ?? null };
}

export function extractEmailAndDomain(value: string): SenderIdentity {
  const raw = value.trim();
  const angle = raw.match(/<([^<>\s]+@[^<>\s]+)>/);
  const bare = raw.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/);
  const email = (angle?.[1] || bare?.[0] || "").trim();
  const at = email.lastIndexOf("@");
  return { raw, email, domain: at !== -1 ? email.slice(at + 1).toLowerCase() : "" };
}
