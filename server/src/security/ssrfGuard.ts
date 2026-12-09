import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import type { BlockCategory } from '../types.js';

export interface DnsRecord {
  address: string;
  family: 4 | 6;
}

export type LookupAllFn = (hostname: string) => Promise<DnsRecord[]>;

export interface IpCheckResult {
  blocked: boolean;
  normalizedIp: string;
  family: 4 | 6 | 0;
  category?: BlockCategory;
  reason?: string;
}

export interface TargetInspectionResult {
  ok: boolean;
  url?: URL;
  hostname: string;
  pinnedIp?: string;
  pinnedFamily?: 4 | 6;
  allResolvedIps: string[];
  category?: BlockCategory;
  reason?: string;
}

export interface InspectOptions {
  lookupFn?: LookupAllFn;
  dnsTimeoutMs?: number;
  allowLoopbackForTest?: boolean;
}

const MAX_URL_LENGTH = 2048;

function ipv4ToUint32(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const num = Number(part);
    if (num < 0 || num > 255) return null;
    result = (result * 256) + num;
  }
  return result >>> 0;
}

function inIpv4Cidr(ipNum: number, baseIp: string, prefixLen: number): boolean {
  const baseNum = ipv4ToUint32(baseIp);
  if (baseNum === null) return false;
  const mask = prefixLen === 0 ? 0 : (0xffffffff << (32 - prefixLen)) >>> 0;
  return (ipNum & mask) === (baseNum & mask);
}

/**
 * Expands any valid IPv6 address (including :: compression and trailing IPv4 dotted notation)
 * into an 8-element array of 16-bit unsigned integers.
 */
function parseIpv6Hextets(rawIp: string): number[] | null {
  const withoutZone = rawIp.split('%')[0] ?? rawIp;
  let working = withoutZone.toLowerCase();

  // Convert embedded trailing IPv4 (e.g. ::ffff:127.0.0.1 or ::127.0.0.1) into 2 hextets
  const lastColon = working.lastIndexOf(':');
  if (lastColon !== -1 && working.slice(lastColon + 1).includes('.')) {
    const v4Part = working.slice(lastColon + 1);
    const v4Num = ipv4ToUint32(v4Part);
    if (v4Num === null) return null;
    const hi = ((v4Num >>> 16) & 0xffff).toString(16);
    const lo = (v4Num & 0xffff).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = working.split('::');
  if (halves.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const tokens = side.split(':');
    const out: number[] = [];
    for (const token of tokens) {
      if (!/^[0-9a-f]{1,4}$/.test(token)) return null;
      out.push(parseInt(token, 16));
    }
    return out;
  };

  if (halves.length === 1) {
    const groups = parseSide(halves[0] ?? '');
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseSide(halves[0] ?? '');
  const right = parseSide(halves[1] ?? '');
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;

  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function classifyIpv4(ip: string): IpCheckResult {
  const num = ipv4ToUint32(ip);
  if (num === null) {
    return {
      blocked: true,
      normalizedIp: ip,
      family: 0,
      category: 'invalid_url',
      reason: `Malformed IPv4 address "${ip}"`,
    };
  }

  if (inIpv4Cidr(num, '169.254.0.0', 16)) {
    return {
      blocked: true,
      normalizedIp: ip,
      family: 4,
      category: 'link_local_metadata',
      reason: `Blocked cloud metadata / link-local IPv4 range (169.254.0.0/16): ${ip}`,
    };
  }
  if (inIpv4Cidr(num, '127.0.0.0', 8)) {
    return {
      blocked: true,
      normalizedIp: ip,
      family: 4,
      category: 'loopback',
      reason: `Blocked loopback IPv4 range (127.0.0.0/8): ${ip}`,
    };
  }
  if (
    inIpv4Cidr(num, '10.0.0.0', 8) ||
    inIpv4Cidr(num, '172.16.0.0', 12) ||
    inIpv4Cidr(num, '192.168.0.0', 16)
  ) {
    return {
      blocked: true,
      normalizedIp: ip,
      family: 4,
      category: 'private_ip',
      reason: `Blocked RFC1918 private network address: ${ip}`,
    };
  }
  if (
    inIpv4Cidr(num, '0.0.0.0', 8) ||
    inIpv4Cidr(num, '100.64.0.0', 10) ||
    inIpv4Cidr(num, '192.0.0.0', 24) ||
    inIpv4Cidr(num, '192.0.2.0', 24) ||
    inIpv4Cidr(num, '198.18.0.0', 15) ||
    inIpv4Cidr(num, '198.51.100.0', 24) ||
    inIpv4Cidr(num, '203.0.113.0', 24) ||
    inIpv4Cidr(num, '224.0.0.0', 4) ||
    inIpv4Cidr(num, '240.0.0.0', 4)
  ) {
    return {
      blocked: true,
      normalizedIp: ip,
      family: 4,
      category: 'cgnat_or_reserved',
      reason: `Blocked special-use / CGNAT / multicast / reserved IPv4 range: ${ip}`,
    };
  }

  return { blocked: false, normalizedIp: ip, family: 4 };
}

/**
 * Classifies any IPv4 or IPv6 literal, unwrapping IPv4-mapped (::ffff:0:0/96),
 * IPv4-compatible (::/96), and NAT64 (64:ff9b::/96) embeddings so bypass encodings
 * like [::ffff:169.254.169.254] or [::ffff:7f00:1] cannot evade IPv4 CIDR checks.
 */
export function classifyIp(rawIp: string): IpCheckResult {
  const cleaned = rawIp.trim().replace(/^\[|\]$/g, '');
  if (cleaned.includes('%')) {
    return {
      blocked: true,
      normalizedIp: cleaned,
      family: 6,
      category: 'ipv6_internal',
      reason: `Blocked IPv6 zone identifier in "${cleaned}"`,
    };
  }

  const version = net.isIP(cleaned);
  if (version === 4) {
    return classifyIpv4(cleaned);
  }
  if (version !== 6) {
    return {
      blocked: true,
      normalizedIp: cleaned,
      family: 0,
      category: 'invalid_url',
      reason: `Unrecognized IP address format "${cleaned}"`,
    };
  }

  const hextets = parseIpv6Hextets(cleaned);
  if (!hextets) {
    return {
      blocked: true,
      normalizedIp: cleaned,
      family: 6,
      category: 'invalid_url',
      reason: `Malformed IPv6 address "${cleaned}"`,
    };
  }

  const [h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0, h5 = 0, h6 = 0, h7 = 0] = hextets;

  // ::/128 (unspecified) or ::1/128 (loopback)
  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0 && h6 === 0) {
    if (h7 === 0 || h7 === 1) {
      return {
        blocked: true,
        normalizedIp: cleaned,
        family: 6,
        category: 'loopback',
        reason: `Blocked IPv6 ${h7 === 0 ? 'unspecified' : 'loopback'} address (${cleaned})`,
      };
    }
  }

  // IPv4-mapped ::ffff:0:0/96 or IPv4-compatible ::0:0/96 -> inspect embedded IPv4
  const isV4Mapped = h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0xffff;
  const isV4Compat =
    h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0 && (h6 !== 0 || h7 > 1);
  // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48
  const isNat64 = h0 === 0x0064 && h1 === 0xff9b && (h2 === 0 || h2 === 1);

  if (isV4Mapped || isV4Compat || isNat64) {
    const embeddedV4 = `${(h6 >> 8) & 0xff}.${h6 & 0xff}.${(h7 >> 8) & 0xff}.${h7 & 0xff}`;
    const v4Check = classifyIpv4(embeddedV4);
    if (v4Check.blocked) {
      return {
        blocked: true,
        normalizedIp: cleaned,
        family: 6,
        category: v4Check.category,
        reason: `Blocked IPv6-embedded IPv4 target (${cleaned} -> ${embeddedV4}): ${v4Check.reason}`,
      };
    }
  }

  // 6to4 tunneling (2002::/16, RFC 3056) embeds IPv4 in h1:h2
  if (h0 === 0x2002) {
    const embedded6to4 = `${(h1 >> 8) & 0xff}.${h1 & 0xff}.${(h2 >> 8) & 0xff}.${h2 & 0xff}`;
    const v4Check = classifyIpv4(embedded6to4);
    if (v4Check.blocked) {
      return {
        blocked: true,
        normalizedIp: cleaned,
        family: 6,
        category: v4Check.category,
        reason: `Blocked 6to4-embedded IPv4 target (${cleaned} -> ${embedded6to4}): ${v4Check.reason}`,
      };
    }
  }

  // Teredo tunneling (2001::/32, RFC 4380)
  if (h0 === 0x2001 && h1 === 0x0000) {
    return {
      blocked: true,
      normalizedIp: cleaned,
      family: 6,
      category: 'ipv6_internal',
      reason: `Blocked Teredo IPv6 tunneling prefix (2001::/32): ${cleaned}`,
    };
  }

  // fc00::/7 Unique Local IPv6 (fc00..fdff)
  if ((h0 & 0xfe00) === 0xfc00) {
    return {
      blocked: true,
      normalizedIp: cleaned,
      family: 6,
      category: 'ipv6_internal',
      reason: `Blocked IPv6 Unique Local Address (fc00::/7): ${cleaned}`,
    };
  }

  // fe80::/10 Link-Local IPv6
  if ((h0 & 0xffc0) === 0xfe80) {
    return {
      blocked: true,
      normalizedIp: cleaned,
      family: 6,
      category: 'link_local_metadata',
      reason: `Blocked IPv6 Link-Local address (fe80::/10): ${cleaned}`,
    };
  }

  // ff00::/8 Multicast & 100::/64 Discard-Only & 2001:db8::/32 Documentation
  if ((h0 & 0xff00) === 0xff00 || (h0 === 0x0100 && h1 === 0 && h2 === 0 && h3 === 0)) {
    return {
      blocked: true,
      normalizedIp: cleaned,
      family: 6,
      category: 'ipv6_internal',
      reason: `Blocked special-use IPv6 address: ${cleaned}`,
    };
  }
  if (h0 === 0x2001 && h1 === 0x0db8) {
    return {
      blocked: true,
      normalizedIp: cleaned,
      family: 6,
      category: 'cgnat_or_reserved',
      reason: `Blocked IPv6 documentation prefix (2001:db8::/32): ${cleaned}`,
    };
  }

  return { blocked: false, normalizedIp: cleaned, family: 6 };
}

export function validateTargetUrlStructure(rawUrl: string): {
  ok: boolean;
  url?: URL;
  category?: BlockCategory;
  reason?: string;
} {
  if (!rawUrl || rawUrl.length > MAX_URL_LENGTH) {
    return { ok: false, category: 'invalid_url', reason: 'URL must be non-empty and under 2048 characters' };
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, category: 'invalid_url', reason: 'Malformed URL syntax' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      ok: false,
      category: 'invalid_scheme',
      reason: `Blocked unsupported URL scheme "${parsed.protocol}" (only http/https permitted)`,
    };
  }

  if (parsed.username !== '' || parsed.password !== '') {
    return {
      ok: false,
      category: 'embedded_credentials',
      reason: 'Blocked URL containing embedded userinfo credentials (user:pass@host)',
    };
  }

  if (!parsed.hostname) {
    return { ok: false, category: 'invalid_url', reason: 'URL is missing a hostname' };
  }

  if (parsed.hostname.includes('%')) {
    return {
      ok: false,
      category: 'ipv6_internal',
      reason: 'Blocked hostname containing IPv6 zone identifier',
    };
  }

  return { ok: true, url: parsed };
}

export async function defaultLookupAll(hostname: string): Promise<DnsRecord[]> {
  const results = await dns.promises.lookup(hostname, { all: true, verbatim: true });
  return results.map((r) => ({
    address: r.address,
    family: r.family === 6 ? 6 : 4,
  }));
}

async function lookupWithTimeout(
  hostname: string,
  lookupFn: LookupAllFn,
  timeoutMs: number
): Promise<DnsRecord[]> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      lookupFn(hostname),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          reject(new Error(`DNS resolution timed out after ${timeoutMs}ms`));
        }, timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Resolves all A/AAAA addresses for a target webhook URL, verifies EVERY returned record
 * against the SSRF CIDR blocklist (catching round-robin internal/external splits and
 * numeric/IPv6 bypass encodings), and returns a single pinned IP for connection establishment.
 */
export async function resolveAndInspectTarget(
  rawUrl: string,
  options: InspectOptions = {}
): Promise<TargetInspectionResult> {
  const structure = validateTargetUrlStructure(rawUrl);
  if (!structure.ok || !structure.url) {
    return {
      ok: false,
      hostname: '',
      allResolvedIps: [],
      category: structure.category,
      reason: structure.reason,
    };
  }

  const parsed = structure.url;
  const hostname = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();

  // Reject local mDNS / Kubernetes / internal hostname suffixes early before DNS
  if (
    !options.allowLoopbackForTest &&
    (hostname === 'localhost' ||
      hostname.endsWith('.localhost') ||
      hostname.endsWith('.internal') ||
      hostname.endsWith('.local'))
  ) {
    return {
      ok: false,
      url: parsed,
      hostname,
      allResolvedIps: [],
      category: hostname.includes('localhost') ? 'loopback' : 'private_ip',
      reason: `Blocked internal hostname "${hostname}"`,
    };
  }

  const literalFamily = net.isIP(hostname);
  if (literalFamily === 4 || literalFamily === 6) {
    const check = classifyIp(hostname);
    const allowedLoopback = Boolean(options.allowLoopbackForTest && check.category === 'loopback');
    if (check.blocked && !allowedLoopback) {
      return {
        ok: false,
        url: parsed,
        hostname,
        allResolvedIps: [check.normalizedIp],
        category: check.category,
        reason: check.reason,
      };
    }

    return {
      ok: true,
      url: parsed,
      hostname,
      pinnedIp: check.normalizedIp,
      pinnedFamily: literalFamily,
      allResolvedIps: [check.normalizedIp],
    };
  }

  const lookupFn = options.lookupFn ?? defaultLookupAll;
  const timeoutMs = options.dnsTimeoutMs ?? 2000;

  let records: DnsRecord[];
  try {
    records = await lookupWithTimeout(hostname, lookupFn, timeoutMs);
  } catch (err) {
    return {
      ok: false,
      url: parsed,
      hostname,
      allResolvedIps: [],
      category: 'dns_failure',
      reason: err instanceof Error ? err.message : 'DNS lookup failed',
    };
  }

  if (records.length === 0) {
    return {
      ok: false,
      url: parsed,
      hostname,
      allResolvedIps: [],
      category: 'dns_failure',
      reason: `DNS returned zero records for "${hostname}"`,
    };
  }

  const allResolvedIps = records.map((r) => r.address);

  // Every returned IP must pass validation — prevents DNS rebinding / mixed A-record attacks
  for (const record of records) {
    const check = classifyIp(record.address);
    const allowedLoopback = Boolean(options.allowLoopbackForTest && check.category === 'loopback');
    if (check.blocked && !allowedLoopback) {
      return {
        ok: false,
        url: parsed,
        hostname,
        allResolvedIps,
        category: check.category,
        reason: `DNS record for "${hostname}" resolved to blocked IP (${record.address}): ${check.reason}`,
      };
    }
  }

  const preferred = records[0]!;
  return {
    ok: true,
    url: parsed,
    hostname,
    pinnedIp: preferred.address,
    pinnedFamily: preferred.family,
    allResolvedIps,
  };
}

export interface PinnedHttpRequestOptions {
  targetUrl: string;
  headers: Record<string, string>;
  body: string;
  timeoutMs: number;
  maxResponseBytes: number;
  inspectOptions?: InspectOptions;
}

export interface PinnedHttpResponse {
  resolvedIp: string;
  httpStatus: number;
  responseSnippet: string;
  latencyMs: number;
  unsafeRedirectLocation?: string;
}

/**
 * Executes an HTTP/HTTPS POST request pinned to the exact SSRF-verified IP address
 * (closing TOCTOU DNS rebinding gaps) and refuses to follow HTTP redirects automatically.
 */
export async function executePinnedPost(options: PinnedHttpRequestOptions): Promise<PinnedHttpResponse> {
  const start = performance.now();
  const inspection = await resolveAndInspectTarget(options.targetUrl, options.inspectOptions);

  if (!inspection.ok || !inspection.url || !inspection.pinnedIp || !inspection.pinnedFamily) {
    const err = new Error(inspection.reason ?? 'SSRF policy rejected target URL');
    (err as Error & { ssrfInspection?: TargetInspectionResult }).ssrfInspection = inspection;
    throw err;
  }

  const parsed = inspection.url;
  const pinnedIp = inspection.pinnedIp;
  const pinnedFamily = inspection.pinnedFamily;
  const isHttps = parsed.protocol === 'https:';

  return await new Promise<PinnedHttpResponse>((resolve, reject) => {
    let settled = false;

    const finishError = (err: Error) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    const requestOptions: https.RequestOptions = {
      protocol: parsed.protocol,
      hostname: parsed.hostname.replace(/^\[|\]$/g, ''),
      port: parsed.port ? Number(parsed.port) : isHttps ? 443 : 80,
      path: `${parsed.pathname}${parsed.search}`,
      method: 'POST',
      headers: {
        ...options.headers,
        'Content-Length': String(Buffer.byteLength(options.body, 'utf8')),
      },
      timeout: options.timeoutMs,
      // Override socket DNS lookup with the verified pinned IP so no second lookup happens
      lookup: (_hostname, lookupOpts, cb) => {
        if (typeof lookupOpts === 'function') {
          (lookupOpts as (err: null, addr: string, fam: number) => void)(null, pinnedIp, pinnedFamily);
          return;
        }
        if (lookupOpts && 'all' in lookupOpts && lookupOpts.all) {
          cb(null, [{ address: pinnedIp, family: pinnedFamily }]);
          return;
        }
        cb(null, pinnedIp, pinnedFamily);
      },
      ...(isHttps ? { servername: parsed.hostname.replace(/^\[|\]$/g, '') } : {}),
    };

    const transport = isHttps ? https : http;
    const req = transport.request(requestOptions, (res) => {
      const status = res.statusCode ?? 0;
      const chunks: Buffer[] = [];
      let totalBytes = 0;

      // Never follow redirects automatically; record 3xx targets for SSRF auditing
      if (status >= 300 && status < 400 && typeof res.headers.location === 'string') {
        const location = res.headers.location;
        res.resume();
        if (!settled) {
          settled = true;
          resolve({
            resolvedIp: pinnedIp,
            httpStatus: status,
            responseSnippet: `Redirect blocked (${status}) -> ${location.slice(0, 300)}`,
            latencyMs: Math.round(performance.now() - start),
            unsafeRedirectLocation: location,
          });
        }
        return;
      }

      res.on('data', (chunk: Buffer) => {
        if (totalBytes < options.maxResponseBytes) {
          const remaining = options.maxResponseBytes - totalBytes;
          chunks.push(chunk.subarray(0, remaining));
          totalBytes += chunk.length;
        } else {
          // Stop reading huge payloads early while avoiding hanging sockets
          res.destroy();
        }
      });

      res.on('end', () => {
        if (settled) return;
        settled = true;
        resolve({
          resolvedIp: pinnedIp,
          httpStatus: status,
          responseSnippet: Buffer.concat(chunks).toString('utf8').trim(),
          latencyMs: Math.max(1, Math.round(performance.now() - start)),
        });
      });

      res.on('close', () => {
        if (settled) return;
        settled = true;
        resolve({
          resolvedIp: pinnedIp,
          httpStatus: status,
          responseSnippet: Buffer.concat(chunks).toString('utf8').trim(),
          latencyMs: Math.max(1, Math.round(performance.now() - start)),
        });
      });

      res.on('error', (err) => finishError(err));
    });

    req.on('timeout', () => {
      req.destroy(new Error(`Request timed out after ${options.timeoutMs}ms`));
    });

    req.on('error', (err) => finishError(err));
    req.write(options.body);
    req.end();
  });
}
