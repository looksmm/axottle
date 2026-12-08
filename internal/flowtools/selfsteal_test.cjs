const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const vm = require('node:vm');
const test = require('node:test');
const script = readFileSync(join(__dirname, 'selfsteal.js'), 'utf8');

function load(fetch) {
  class Observer { observe() {} }
  const context = vm.createContext({
    fetch, Response, flowPath:/^\/new\/connection-units\/([\w-]+)/, setTimeout: resolve => resolve(), project: () => 'project',
    document: {body:{}, addEventListener() {}}, location: {pathname:'/'},
    IntersectionObserver: Observer, MutationObserver: Observer
  });
  vm.runInContext(script, context);
  return context;
}

test('leased port tasks are polled until the agent returns the listener result',async () => {
  const calls = [];
  const path = '/api/v1/node-diagnostics/nodes/n1/listeners';
  const context = load(async (url,options) => {
    calls.push([options.method,url]);
    const status = ['pending','leased','running','succeeded'][calls.length-1];
    return Response.json({id:'job',status,result:{targets:[{port:443,protocol:'tcp',supported:true,free:true}]}});
  });
  const result = await vm.runInContext(`(async () => {
    const scope = {box:{isConnected:true},button:{},url:'/',project:'project'};
    activeChecks.set(scope.button,scope);
    return probePort('n1',443,scope);
  })()`,context);
  assert.equal(result,'свободен');
  assert.deepEqual(calls,[['POST',path],...Array.from({length:3},()=>['GET',path+'/job'])]);
});

test('DNS diagnostic identifies the gateway and suggests an address of the same family', () => {
  const context=load();
  const result=context.siteDNSDetails({state:'dns_mismatch',dns:['8.8.8.8','2a01::1'],local:['8.8.8.8','2a01::2'],gateways:['2a01::1']});
  assert.match(result,/A 8\.8\.8\.8 совпадает/);
  assert.match(result,/AAAA 2a01::1 совпадает со шлюзом/);
  assert.match(result,/для AAAA — 2a01::2/);
});
