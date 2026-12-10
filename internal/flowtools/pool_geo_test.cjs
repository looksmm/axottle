const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const test = require('node:test');

function loadGeoContext(extra = {}) {
  const ctx = vm.createContext({
    Intl,
    URLSearchParams,
    location: {pathname: '/new/connection-units/pool-1', search: '?kind=transit_pool'},
    project: () => 'proj-1',
    ...extra
  });
  vm.runInContext(readFileSync(join(__dirname, 'region.js'), 'utf8'), ctx);
  vm.runInContext(readFileSync(join(__dirname, 'pool_geo.js'), 'utf8'), ctx);
  return ctx;
}

test('geminiStatusForRow uses native crit/warn/ok/muted states and respects server verdicts', () => {
  const ui = loadGeoContext();
  assert.equal(ui.geminiStatusForRow({mode: 'psiphon', ip: '1.2.3.4', google: 'Germany', youtube: 'DE', cloudflare: 'DE'}).state, 'ok');
  assert.equal(ui.geminiStatusForRow({mode: 'psiphon', ip: '1.2.3.4', google: 'Russia', youtube: 'RU', cloudflare: 'DE'}).state, 'crit');
  assert.equal(ui.geminiStatusForRow({mode: 'warp', warp: 'off'}).state, 'muted');
  assert.equal(ui.geminiStatusForRow({mode: 'psiphon', ip: '1.2.3.4', youtube: 'NL'}).state, 'warn');
  assert.deepEqual(
    ui.geminiStatusForRow({mode: 'direct', gemini: {state: 'ok', label: 'Доступен (NL)'}}),
    {state: 'ok', label: 'Доступен (NL)'}
  );
});

test('poolGeoApi calls native GET /api/v1/node-groups/{id}/geo and POST /geo/check', async () => {
  const calls = [];
  const ui = loadGeoContext({
    fetch: async (url, opt) => {
      calls.push({url, opt});
      return {ok: true, status: 200, json: async () => ({pool_id: 'pool-1', members: [], summary: {}})};
    }
  });
  await ui.poolGeoApi('node-groups/pool-1/geo', 'GET');
  await ui.poolGeoApi('node-groups/pool-1/geo/check', 'POST', {node_id: 'n1'});
  assert.equal(calls[0].url, '/api/v1/node-groups/pool-1/geo');
  assert.equal(calls[0].opt.method, 'GET');
  assert.equal(calls[1].url, '/api/v1/node-groups/pool-1/geo/check');
  assert.equal(calls[1].opt.method, 'POST');
  assert.equal(calls[1].opt.body, JSON.stringify({node_id: 'n1'}));
});
