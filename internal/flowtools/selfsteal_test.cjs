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

test('one Install dispatches a single mutation scoped to the selected template',async()=>{
  for(const [binding,existing,template,expected] of [
    [null,null,'chosen','/selfsteal'],
    [{service:'nginx.service',path:'/etc/nginx/nginx.conf',valid:true},'chosen','chosen','/site-publication'],
    [{service:'nginx.service',path:'/etc/nginx/nginx.conf',valid:true},'chosen',undefined,'/site-publication'],
    [{service:'nginx.service',path:'/etc/nginx/nginx.conf',valid:true},'old','chosen','/selfsteal'],
    [{service:'nginx.service',path:'/etc/nginx/custom.conf',valid:true},'chosen','chosen','/selfsteal'],
  ]){
    const c=load();c.Headers=Headers;c.Request=Request;
    const base='/api/v1/nodes/n1/selfsteal',path=template?base:base+'/deploy',writes=[],events=[];
    const init={method:'POST',body:JSON.stringify(template?{template_id:template}:{})};
    const send=async(url,o)=>{
      if(o.method==='POST'){
        writes.push(url);
        if(url.endsWith('/site-publication'))assert.equal(o.headers.get('X-Axottle-Installed-Template'),existing);
        else assert.equal(o.body,init.body);
        return new Response('{}',{status:202});
      }
      if(url===base+'/existing')return Response.json({binding});
      assert.equal(url,base);
      return Response.json({deployment:{enabled:true,node_id:'n1',template_id:existing,metadata:{active_version:'v1'}}});
    };
    const result=await c.submitSiteInstall({node:'n1',template},path,init,send,'project',(...e)=>events.push(e));
    assert.equal(result.status,202);
    assert.deepEqual(writes,[expected==='/site-publication'?'/api/v1/node-diagnostics/nodes/n1/site-publication':path]);
    assert.deepEqual(events,[['n1','project']]);
  }
});

test('install wrapper leaves verification, deletion and foreign requests alone',()=>{
  const c=load();c.URL=URL;c.Request=Request;c.location={pathname:'/new/selfsteal',origin:'https://panel.test',href:'https://panel.test/new/selfsteal'};
  const path='/api/v1/nodes/node/selfsteal',post={method:'POST',body:'{"template_id":"new"}'};
  assert.equal(c.nativeSiteInstall(path,post).template,'new');
  assert.equal(c.nativeSiteInstall(path+'/deploy',{method:'POST',body:'{}'}).node,'node');
  for(const [url,init] of [[path+'/existing',post],[path+'/verify',post],['https://foreign.test'+path,post],[path,{method:'DELETE'}],[path+'/deploy',post]]){
    assert.equal(c.nativeSiteInstall(url,init),null);
  }
});

test('TCP checks use both forms of assignment and check a shared node/port only once',async()=>{
  const c=load();vm.runInContext(readFileSync(join(__dirname,'ipv6.js'),'utf8'),c);
  const block=(id,data)=>({type:'transit_node',id,data});
  const parents=[block('entry',{assigned_node_id:'ru',port:'443'}),block('a',{node_group_id:'a',advanced:{port:2053}}),
    block('b',{node_group_id:'b',port:'2053'}),block('udp',{assigned_node_id:'ru',transport:'quic',port:8081}),
    block('unbound',{assigned_node_ids:['pl']})];
  const group={members:[{node_id:'ne',enabled:true},{node_id:'pl',enabled:true,drained:true}],
    graph:{blocks:[block('one',{assigned_node_ids:['ne'],advanced:{listen:'::1'}}),block('two',{assigned_node_ids:['pl']})]}};
  const result=await c.flowPorts('f',async p=>p.endsWith('/graph')?{graph:{blocks:parents}}:
    p.endsWith('/nodes')?{nodes:['ru','ne','pl'].map(id=>({id,name:id.toUpperCase()}))}:group);
  assert.deepEqual(Array.from(result.targets,t=>[t.name,t.port]),[['RU',443],['NE',2053]]);
  assert.deepEqual(Array.from(result.targets[1].binds),['::1']);
  assert.deepEqual(Array.from(result.unresolved),['PL · не задан TCP-порт в графе']);
});

test('a verified family and an unreachable panel route have distinct installation and network status',()=>{
  const lib=load(),checks=[{address:'2001:db8::1',state:'panel_no_route'},{address:'192.0.2.1',state:'verified'}];
  assert.match(lib.siteMessage({state:'verification_limited',checks}),/Сайт установлен.*IPv4 проверен.*нет маршрута.*IPv6/);
  checks[0].state='different_content';
  assert.doesNotMatch(lib.siteMessage({state:'external_check_failed',checks}),/Сайт установлен/);
});
