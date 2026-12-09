import http from 'node:http';
import { describe, expect, it } from 'vitest';
import {
  classifyIp,
  executePinnedPost,
  resolveAndInspectTarget,
  validateTargetUrlStructure,
} from '../src/security/ssrfGuard.js';

describe('SSRF Guard — IPv4/IPv6 CIDR & bypass detection', () => {
  it('blocks private, loopback, link-local IMDS, CGNAT, and multicast IPv4 ranges', () => {
    const dangerous = [
      '127.0.0.1',
      '127.255.255.254',
      '10.0.0.1',
      '172.16.0.5',
      '172.31.255.254',
      '192.168.1.10',
      '169.254.169.254',
      '0.0.0.0',
      '100.64.0.1',
      '224.0.0.1',
      '255.255.255.255',
    ];

    for (const ip of dangerous) {
      expect(classifyIp(ip).blocked, `expected ${ip} to be blocked`).toBe(true);
    }
  });

  it('blocks IPv6 loopback, ULA, link-local, NAT64, and IPv4-mapped bypass forms', () => {
    const dangerousV6 = [
      '::1',
      '::',
      'fc00::1',
      'fd12:3456:789a::1',
      'fe80::1',
      'fe80::1%eth0',
      '::ffff:127.0.0.1',
      '::ffff:169.254.169.254',
      '::ffff:7f00:1',
      '::ffff:a9fe:a9fe',
      '64:ff9b::10.0.0.1',
      '2002:7f00:1::',
      '2002:a9fe:a9fe::',
      '2001:0000:4136:e378:8000:63bf:3fff:fdd2',
      '2001:db8::1',
    ];

    for (const ip of dangerousV6) {
      expect(classifyIp(ip).blocked, `expected ${ip} to be blocked`).toBe(true);
    }
  });

  it('allows legitimate public IPv4 and IPv6 addresses', () => {
    expect(classifyIp('1.1.1.1').blocked).toBe(false);
    expect(classifyIp('93.184.216.34').blocked).toBe(false);
    expect(classifyIp('172.32.0.1').blocked).toBe(false);
    expect(classifyIp('2606:4700:4700::1111').blocked).toBe(false);
  });

  it('blocks unsafe URL schemes, userinfo credential tricks, and canonicalized numeric loopback', async () => {
    expect(validateTargetUrlStructure('file:///etc/passwd').category).toBe('invalid_scheme');
    expect(validateTargetUrlStructure('gopher://127.0.0.1:6379/_INFO').category).toBe('invalid_scheme');
    expect(validateTargetUrlStructure('https://trusted.com@169.254.169.254/hook').category).toBe(
      'embedded_credentials'
    );

    const decimalLoopback = await resolveAndInspectTarget('http://2130706433/admin');
    expect(decimalLoopback.ok).toBe(false);
    expect(decimalLoopback.category).toBe('loopback');

    const hexImds = await resolveAndInspectTarget('http://0xa9fea9fe/latest/meta-data/');
    expect(hexImds.ok).toBe(false);
    expect(hexImds.category).toBe('link_local_metadata');
  });

  it('rejects DNS responses containing ANY internal IP (round-robin / rebinding defense)', async () => {
    const result = await resolveAndInspectTarget('https://webhooks.attacker.example/callback', {
      lookupFn: async () => [
        { address: '93.184.216.34', family: 4 },
        { address: '10.0.12.4', family: 4 },
      ],
    });

    expect(result.ok).toBe(false);
    expect(result.category).toBe('private_ip');
    expect(result.allResolvedIps).toEqual(['93.184.216.34', '10.0.12.4']);
  });

  it('does not follow HTTP 302 redirects and surfaces redirect target for security audit', async () => {
    const server = http.createServer((_req, res) => {
      res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
      res.end();
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;

    try {
      const response = await executePinnedPost({
        targetUrl: `http://webhook.test.example:${port}/hook`,
        headers: { 'Content-Type': 'application/json' },
        body: '{"ok":true}',
        timeoutMs: 2000,
        maxResponseBytes: 4096,
        inspectOptions: {
          allowLoopbackForTest: true,
          lookupFn: async () => [{ address: '127.0.0.1', family: 4 }],
        },
      });

      expect(response.httpStatus).toBe(302);
      expect(response.unsafeRedirectLocation).toBe('http://169.254.169.254/latest/meta-data/');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
