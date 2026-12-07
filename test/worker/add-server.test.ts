// Worker tests for the add_server MCP tool (no real SSH is reached here;
// the host is unresolvable, so the connection fails fast but the server row
// is still created — the happy path with a live SSH server is covered by the
// integration test).
import { beforeAll, describe, expect, it } from 'vitest';
import { api, createMcpToken, login, mcpCall, mcpInit, mcpList, type Auth } from '../helpers';
import { TOOL_NAMES } from '../../src/mcp/tools';

let auth: Auth;
let token: string;
let sid: string;
let n = 0;
const uniq = () => `addsrv-${++n}-${Date.now()}`;

beforeAll(async () => {
  auth = await login();
  ({ token } = await createMcpToken(auth));
  sid = await mcpInit(token);
});

async function addServer(args: Record<string, unknown>) {
  return mcpCall(token, sid, 'add_server', args);
}

describe('add_server tool', () => {
  it('is listed with the other tools (26 total) and no server-delete tool exists', async () => {
    const list = await mcpList(token, sid);
    const names = list.json.result.tools.map((t: { name: string }) => t.name).sort();
    expect(names).toEqual([...TOOL_NAMES].sort());
    expect(names).toContain('add_server');
    expect(names).toHaveLength(26);
    expect(names.filter((x: string) => /delete.*server|remove.*server/i.test(x))).toEqual([]);
  });

  it('requires exactly one of password / private_key', async () => {
    const noCred = await addServer({ name: uniq(), host: 'nonexistent.invalid', username: 'root' });
    expect(noCred.isError).toBe(true);
    expect(noCred.text).toMatch(/exactly one of password \/ private_key/);
    const both = await addServer({
      name: uniq(), host: 'nonexistent.invalid', username: 'root',
      password: 'x', private_key: '-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----',
    });
    expect(both.isError).toBe(true);
    expect(both.text).toMatch(/exactly one of password \/ private_key/);
  });

  it('requires the confirmation word for access "everything"', async () => {
    const r = await addServer({ name: uniq(), host: 'nonexistent.invalid', username: 'root', password: 'x', access: 'everything' });
    expect(r.isError).toBe(true);
    expect(r.text).toMatch(/confirmation word/);
  });

  it('rejects an invalid host and a duplicate name', async () => {
    const badHost = await addServer({ name: uniq(), host: 'not a host!!', username: 'root', password: 'x' });
    expect(badHost.isError).toBe(true);
    const name = uniq();
    const first = await addServer({ name, host: 'nonexistent.invalid', username: 'root', password: 'x' });
    expect(first.isError).toBe(false);
    expect(first.data.connected).toBe(false);
    expect(first.data.connection_error).toBeTruthy();
    const dup = await addServer({ name, host: 'nonexistent.invalid', username: 'root', password: 'x' });
    expect(dup.isError).toBe(true);
    expect(dup.text).toMatch(/already exists/);
  });

  it('creates the server with the chosen access level even when SSH is unreachable', async () => {
    const name = uniq();
    const r = await addServer({ name, host: 'nonexistent.invalid', username: 'root', password: 'x', access: 'read_only' });
    expect(r.isError).toBe(false);
    expect(r.data.connected).toBe(false);
    expect(r.data.policy_mode).toBe('read_only');
    expect(r.data.auto_approve).toBe('off');
    expect(r.data.host).toBe('nonexistent.invalid');
    expect(r.data.name).toBe(name);
    const list = await mcpCall(token, sid, 'list_servers');
    const found = list.data.find((x: { name: string }) => x.name === name);
    expect(found).toBeDefined();
    expect(found.policy_mode).toBe('read_only');
  });

  it('accepts access "everything" with the confirmation word', async () => {
    const name = uniq();
    const r = await addServer({ name, host: 'nonexistent.invalid', username: 'root', password: 'x', access: 'everything', access_confirm: 'CONFIRM' });
    expect(r.isError).toBe(false);
    expect(r.data.auto_approve).toBe('all');
    expect(r.data.policy_mode).toBe('modify');
  });

  it('reports an idle server as "ssh disconnected now", not "disconnected"', async () => {
    // A server created via the dashboard never connects, so its stored
    // status stays "disconnected" (idle). Agents must see that the SSH
    // session is idle, not that the server is down.
    const name = uniq();
    const created = await api(auth, 'POST', '/servers', { name, host: '192.0.2.10', port: 22, username: 'root', allow_root: true, auth_method: 'password', password: 'x' });
    expect(created.status).toBe(201);
    const list = await mcpCall(token, sid, 'list_servers');
    const found = list.data.find((x: { name: string }) => x.name === name);
    expect(found).toBeDefined();
    expect(found.status).toBe('ssh disconnected now');
    const st = await mcpCall(token, sid, 'get_server_status', { server: name });
    expect(st.isError).toBe(false);
    expect(st.data.status).toBe('ssh disconnected now');
    expect(st.data.connected).toBe(false);
  });
});
