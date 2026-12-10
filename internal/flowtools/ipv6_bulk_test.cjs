const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

test('ipv6Api calls native GET and PUT /api/v1/connection-units/{id}/ipv6-cascades', async () => {
  const calls = [];
  const ctx = vm.createContext({
    project: () => 'proj-1',
    fetch: async (url, opt) => {
      calls.push({url, opt});
      return {
        ok: true,
        status: 200,
        json: async () => ({
          flow_id: 'f1',
          updated: 2,
          summary: {total: 2, ipv6_enabled: 2, ipv4_only: 0, ready_for_ipv6: 2},
          bridges: []
        })
      };
    }
  });
  vm.runInContext(fs.readFileSync(path.join(__dirname, 'ipv6.js'), 'utf8'), ctx);

  const got = await ctx.ipv6Api('f1', 'GET', undefined, 'edge-1');
  assert.equal(got.flow_id, 'f1');
  assert.equal(calls[0].url, '/api/v1/connection-units/f1/ipv6-cascades?edge=edge-1');
  assert.equal(calls[0].opt.method, 'GET');

  const put = await ctx.ipv6Api('f1', 'PUT', {mode: 'enable', keys: ['b1'], choices: {b1: '2001:db8::1'}});
  assert.equal(put.updated, 2);
  assert.equal(calls[1].url, '/api/v1/connection-units/f1/ipv6-cascades');
  assert.equal(calls[1].opt.method, 'PUT');
  assert.equal(calls[1].opt.body, JSON.stringify({mode: 'enable', keys: ['b1'], choices: {b1: '2001:db8::1'}}));
});
