// Integration test for the add_server MCP tool against a minimal in-process
// SSH server (ssh2). This proves the happy path: add -> host key auto-trust
// -> connect -> echo ok. The repo's real OpenSSH setup (test/sshd) needs apt,
// which is unavailable in this environment, so the test server is started
// here from the repo's own fixture host key. The Worker under test reaches it
// on 127.0.0.1 because this project enables DEV_ALLOW_PRIVATE_TARGETS.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { exec as execCb } from 'node:child_process';
import { promisify } from 'node:util';
import { Server as SshServer } from 'ssh2';
import { env } from 'cloudflare:test';
import { createMcpToken, login, mcpCall, mcpInit, type Auth } from '../helpers';

const exec = promisify(execCb);
const KEYS = JSON.parse(env.TEST_KEYS!) as Record<string, string>;
const PORT = 2223;
const USER = 'sshtest';
const PASSWORD = 'T3stPassw0rd!';

let server: SshServer;
let token: string;
let sid: string;
let n = 0;
const uniq = () => `mcp-add-${++n}-${Date.now()}`;

function startTestSshd(): Promise<SshServer> {
  return new Promise((resolve, reject) => {
    const srv = new SshServer(
      { hostKeys: [Buffer.from(KEYS['host_ed25519'])] },
      (client) => {
        client.on('authentication', (ctx) => {
          if (ctx.method === 'password' && ctx.username === USER && ctx.password === PASSWORD) return ctx.accept();
          if (ctx.method === 'publickey' && ctx.username === USER) {
            const offered = (ctx as unknown as { key?: { data?: Buffer } }).key?.data?.toString('base64');
            const allowed = [KEYS['id_ed25519.pub'], KEYS['id_rsa.pub'], KEYS['id_ecdsa.pub']].map((p) => p.trim().split(/\s+/)[1]);
            if (offered && allowed.includes(offered)) return ctx.accept();
          }
          ctx.reject();
        });
        client.on('ready', () => {
          client.on('session', (accept) => {
            const session = accept();
            session.on('exec', (accept, _reject, info) => {
              const stream = accept();
              exec(info.command, { timeout: 10000 })
                .then(({ stdout, stderr }: { stdout: string; stderr: string }) => {
                  if (stdout) stream.write(stdout);
                  if (stderr) stream.stderr.write(stderr);
                  stream.exit(0);
                  stream.end();
                })
                .catch((e: unknown) => {
                  const err = e as { stdout?: string; stderr?: string; code?: number };
                  if (err.stdout) stream.write(err.stdout);
                  if (err.stderr) stream.stderr.write(err.stderr);
                  stream.exit(typeof err.code === 'number' ? err.code : 1);
                  stream.end();
                });
            });
          });
        });
      },
    );
    srv.on('error', reject);
    srv.listen(PORT, '127.0.0.1', () => resolve(srv));
  });
}

async function hostFp(): Promise<string> {
  const pub = KEYS['host_ed25519.pub'];
  const blob = Uint8Array.from(atob(pub.trim().split(/\s+/)[1]), (c) => c.charCodeAt(0));
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', blob));
  return 'SHA256:' + btoa(String.fromCharCode(...d)).replace(/=+$/, '');
}

beforeAll(async () => {
  server = await startTestSshd();
  const auth: Auth = await login();
  ({ token } = await createMcpToken(auth));
  sid = await mcpInit(token);
});

afterAll(async () => {
  if (!server) return;
  await new Promise<void>((res) => server.close(() => res()));
});

async function addServer(args: Record<string, unknown>) {
  return mcpCall(token, sid, 'add_server', args);
}

describe('add_server happy path (real SSH)', () => {
  it('adds a password server, auto-trusts the host key, and proves the connection', async () => {
    const fp = await hostFp();
    const name = uniq();
    const r = await addServer({ name, host: '127.0.0.1', port: PORT, username: USER, password: PASSWORD, access: 'standard' });
    expect(r.isError).toBe(false);
    expect(r.data.connected).toBe(true);
    expect(r.data.connection_ok).toBe(true);
    expect(r.data.host_key_auto_trusted).toBe(true);
    expect(r.data.fingerprint).toBe(fp);
    expect(r.data.host_key_fingerprint).toBe(fp);
    expect(r.data.pending_fingerprint).toBeNull();
    expect(r.data.policy_mode).toBe('modify');
    expect(r.data.auto_approve).toBe('off');
    expect(typeof r.data.latency_ms).toBe('number');
  });

  it('adds a key-auth server and auto-trusts the host key', async () => {
    const fp = await hostFp();
    const name = uniq();
    const r = await addServer({ name, host: '127.0.0.1', port: PORT, username: USER, private_key: KEYS['id_ed25519'], access: 'safe' });
    expect(r.isError).toBe(false);
    expect(r.data.connected).toBe(true);
    expect(r.data.connection_ok).toBe(true);
    expect(r.data.host_key_auto_trusted).toBe(true);
    expect(r.data.fingerprint).toBe(fp);
    expect(r.data.auth_method).toBe('key');
    expect(r.data.auto_approve).toBe('safe');
  });

  it('adds a server with access "everything" (Persian confirmation word)', async () => {
    const name = uniq();
    const r = await addServer({ name, host: '127.0.0.1', port: PORT, username: USER, password: PASSWORD, access: 'everything', access_confirm: 'تأیید' });
    expect(r.isError).toBe(false);
    expect(r.data.connected).toBe(true);
    expect(r.data.auto_approve).toBe('all');
    expect(r.data.policy_mode).toBe('modify');
  });

  it('lists the newly added servers with a trusted host key', async () => {
    const name = uniq();
    const r = await addServer({ name, host: '127.0.0.1', port: PORT, username: USER, password: PASSWORD });
    expect(r.isError).toBe(false);
    const list = await mcpCall(token, sid, 'list_servers');
    const found = list.data.find((x: { name: string }) => x.name === name);
    expect(found).toBeDefined();
    expect(found.host_key_trusted).toBe(true);
  });
});
