const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const test = require('node:test');
const sandbox = vm.createContext({
  document:{addEventListener(){},body:null}, Element:class {}, Node:{TEXT_NODE:3},
  MutationObserver:class {observe(){}}
});
vm.runInContext(readFileSync(join(__dirname,'canvas.js'),'utf8'),sandbox);

test('node check shows actual listener, original destination and reason, preserving the native action',()=>{
  const text=data=>({nodeType:3,data});
  const title=text('title'),description=text('description'),action=text('action');
  const code={textContent:'flow.node_reality_check_failed'};
  const params={textContent:JSON.stringify({node_name:'N1',server_name:'node.example',fingerprint:'firefox',
    target:'127.0.0.1:12053',configured_target:'[::1]:2053',message:'Локальный вход отсутствует.',status:'listener_missing'})};
  const details={},button={};
  details.parentElement={matches:()=>true,lastElementChild:details,children:[
    {firstChild:title},{firstChild:description},
    {matches:()=>true,firstElementChild:{matches:()=>true},lastChild:action},button,details
  ]};
  const list={parentElement:details,querySelectorAll:()=>[
    {textContent:'code',nextElementSibling:code},{textContent:'params',nextElementSibling:params}
  ]};
  sandbox.describeNodeIssue(list);
  assert.match(title.data,/REALITY/);
  for(const part of ['N1','node.example','firefox','127.0.0.1:12053','[::1]:2053','Локальный вход отсутствует.'])assert.ok(description.data.includes(part));
  assert.match(action.data,/профиле/);
  assert.equal(details.parentElement.children[3],button);
  params.textContent=JSON.stringify({target:'127.0.0.1:12055',message:'TLS error',status:'tls_failed'});
  sandbox.describeNodeIssue(list);
  assert.match(description.data,/12055.*TLS error/);
  assert.doesNotMatch(description.data,/12053/);
  code.textContent='flow.other_issue';
  sandbox.describeNodeIssue(list);
  assert.deepEqual([title.data,description.data,action.data],['title','description','action']);
});
test('leave unrelated codes or malformed diagnostics unchanged',()=>{
  for(const params of ['not json','null','{}'])assert.equal(sandbox.nodeRealityCopy({code:'flow.node_reality_check_failed',params}),undefined);
});
