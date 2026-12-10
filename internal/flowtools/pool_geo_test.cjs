const {readFileSync}=require('node:fs');
const {join}=require('node:path');
const vm=require('node:vm');
const assert=require('node:assert/strict');
const test=require('node:test');

const ui=vm.createContext({Intl});
vm.runInContext(readFileSync(join(__dirname,'region.js'),'utf8'),ui);
vm.runInContext(readFileSync(join(__dirname,'pool_geo.js'),'utf8'),ui);

test('geminiStatusForRow flags RU/BY/CN as restricted and NL/US/DE as available',()=>{
  const ru=ui.geminiStatusForRow({google:'Russia',cloudflare:'RU'});
  assert.equal(ui.googleRegionCode('Russia'),'RU');
  assert.equal(ru.state,'bad');
  assert.match(ru.label,/Ограничено/);

  const nl=ui.geminiStatusForRow({google:'Netherlands',cloudflare:'NL'});
  assert.equal(nl.state,'ok');
  assert.match(nl.label,/Доступно/);

  const fallback=ui.geminiStatusForRow({google:'',google_issue:'consent',cloudflare:'US'});
  assert.equal(fallback.state,'ok');
  assert.match(fallback.label,/Доступно/);

  const empty=ui.geminiStatusForRow({google:'',google_issue:'timeout',cloudflare:'',trace_issue:'timeout'});
  assert.equal(empty.state,'muted');
});

test('poolMemberList and poolEgressModes detect WARP+Psiphon nodes in transit pool graph',()=>{
  const group={
    members:[{node_id:'n1',enabled:true,drained:false},{node_id:'n2',enabled:false,drained:false}],
    graph:{
      blocks:[
        {id:'b1',type:'transit_node',data:{assigned_node_ids:['n1']}},
        {id:'b3',type:'transit_node',data:{assigned_node_ids:['n3']}},
        {id:'w1',type:'warp',data:{with_psiphon:true,required_on_nodes:['n1']}}
      ],
      edges:[{source_block_id:'b1',target_block_id:'w1'}]
    }
  };
  const members=ui.poolMemberList(group);
  assert.deepEqual(Array.from(members,m=>m.id),['n1','n2','n3']);
  const egress=ui.poolEgressModes(group);
  assert.equal(egress.get('n1'),'WARP + Psiphon');
  assert.equal(egress.get('n2'),undefined);
});

test('mountPoolGeoTab opens overlay without mutating React tablist or URL and closes on Холст/Настройки click',()=>{
  const docListeners={};
  const winListeners={};
  function makeEl(tag,text=''){
    const el={
      tagName:tag.toUpperCase(),
      textContent:text,
      dataset:{},
      style:{},
      attrs:{},
      children:[],
      parentElement:null,
      isConnected:true,
      scrollTop:0,
      setAttribute(k,v){this.attrs[k]=String(v);},
      getAttribute(k){return this.attrs[k];},
      removeAttribute(k){delete this.attrs[k];},
      getBoundingClientRect(){return {top:0,bottom:50,left:0,right:200};},
      append(...nodes){
        for(const n of nodes){n.parentElement=this;this.children.push(n);}
      },
      replaceChildren(...nodes){
        this.children=[];
        this.append(...nodes);
      },
      after(node){
        const p=this.parentElement;
        if(!p)return;
        node.parentElement=p;
        const idx=p.children.indexOf(this);
        p.children.splice(idx+1,0,node);
      },
      remove(){
        this.isConnected=false;
        if(this.parentElement){
          const i=this.parentElement.children.indexOf(this);
          if(i>=0)this.parentElement.children.splice(i,1);
        }
      },
      closest(sel){
        let cur=this;
        while(cur){
          if(sel==='main'&&cur.tagName==='MAIN')return cur;
          if(sel==='main [role="tab"]'&&cur.attrs.role==='tab')return cur;
          cur=cur.parentElement;
        }
        return null;
      },
      querySelector(sel){return this.querySelectorAll(sel)[0]||null;},
      querySelectorAll(sel){
        const out=[];
        const match=(n)=>{
          if(sel==='main [role="tablist"]'||sel==='[role="tablist"]')return n.attrs.role==='tablist';
          if(sel==='[role="tab"]')return n.attrs.role==='tab';
          if(sel===':scope > [data-axo-pool-geo-tab]')return n.parentElement===this&&Boolean(n.dataset.axoPoolGeoTab);
          if(sel==='[data-axo-pool-geo-tab]')return Boolean(n.dataset.axoPoolGeoTab);
          if(sel==='[data-axo-geo-bar]')return Boolean(n.dataset.axoGeoBar);
          if(sel==='[data-axo-pool-geo-overlay]')return Boolean(n.dataset.axoPoolGeoOverlay);
          if(sel==='[data-axo-geo-open]')return Boolean(n.dataset.axoGeoOpen);
          if(sel==='svg')return n.tagName==='SVG';
          if(sel==='span[class*="-bottom-px"], span.absolute')return n.tagName==='SPAN'&&String(n.className||'').includes('-bottom-px');
          return false;
        };
        const walk=(node)=>{
          for(const c of node.children){
            if(match(c))out.push(c);
            walk(c);
          }
        };
        walk(this);
        return out;
      },
      createTHead(){const h=makeEl('thead');h.insertRow=()=>{const r=makeEl('tr');h.append(r);return r;};this.append(h);return h;},
      createTBody(){const b=makeEl('tbody');b.insertRow=()=>{const r=makeEl('tr');r.insertCell=()=>{const c=makeEl('td');r.append(c);return c;};b.append(r);return r;};this.append(b);return b;}
    };
    return el;
  }

  const root=makeEl('body');
  const main=makeEl('main');
  const header=makeEl('div');
  const tablist=makeEl('div');tablist.setAttribute('role','tablist');
  const tabCanvas=makeEl('button','Холст');tabCanvas.setAttribute('role','tab');tabCanvas.setAttribute('aria-selected','true');tabCanvas.className='relative px-3 py-2 text-[var(--axo-text)]';
  const activeBar=makeEl('span');activeBar.className='absolute left-2 right-2 -bottom-px h-[2px] bg-[var(--axo-accent)] rounded-full';
  tabCanvas.append(activeBar);
  const tabSettings=makeEl('button','Настройки');tabSettings.setAttribute('role','tab');tabSettings.setAttribute('aria-selected','false');tabSettings.className='relative px-3 py-2 text-[var(--axo-text-muted)] hover:text-[var(--axo-text)]';
  tablist.append(tabCanvas,tabSettings);
  header.append(tablist);
  main.append(header);
  root.append(main);

  const loc={pathname:'/new/connection-units/pool-ai',search:'?kind=transit_pool'};
  const domCtx=vm.createContext({
    Intl,
    URLSearchParams,
    location:loc,
    project:()=>'proj1',
    opsDate:()=>'now',
    element:(tag,text='',cls='')=>{const e=makeEl(tag,text);e.className=cls;return e;},
    fetch:async()=>({ok:true,status:200,json:async()=>({id:'pool-ai',name:'AI',members:[],graph:{blocks:[],edges:[]},rows:[]})}),
    setTimeout,clearTimeout,
    window:{addEventListener:(ev,fn)=>{(winListeners[ev]??=[]).push(fn);}},
    document:{
      createElement:tag=>makeEl(tag),
      querySelector:sel=>root.querySelector(sel),
      querySelectorAll:sel=>root.querySelectorAll(sel),
      addEventListener:(ev,fn)=>{(docListeners[ev]??=[]).push(fn);}
    }
  });
  vm.runInContext(readFileSync(join(__dirname,'region.js'),'utf8'),domCtx);
  vm.runInContext(readFileSync(join(__dirname,'pool_geo.js'),'utf8'),domCtx);

  domCtx.mountPoolGeoTab('pool-ai');
  // Гео mounts inline inside [role="tablist"] right after Настройки on one row, copying native inactive tab classes.
  assert.equal(tablist.children.length,3);
  const geoBtn=tablist.querySelector('[data-axo-pool-geo-tab]');
  assert.ok(geoBtn,'Гео button should mount inline inside tablist');
  assert.equal(geoBtn.textContent,'Гео');
  assert.equal(geoBtn.getAttribute('role'),undefined,'must not set role=tab');
  assert.equal(geoBtn.getAttribute('aria-selected'),undefined,'must not set aria-selected');
  assert.match(geoBtn.className,/text-\[var\(--axo-text-muted\)\]/);

  // Open Гео
  geoBtn.onclick({preventDefault(){},stopPropagation(){}});
  assert.equal(loc.search,'?kind=transit_pool','URL search must not be mutated');
  assert.equal(tabCanvas.getAttribute('aria-selected'),'true','React aria-selected must not be mutated');
  assert.ok(geoBtn.querySelector('[data-axo-geo-bar]'),'active Гео tab should show native underline indicator');
  assert.ok(main.querySelector('[data-axo-pool-geo-overlay]'),'overlay must be mounted inside main');

  // Simulate clicking Настройки (capture-phase document click)
  for(const fn of docListeners.click||[])fn({target:tabSettings});
  assert.equal(main.querySelector('[data-axo-pool-geo-overlay]'),null,'overlay must close on tab click');
  assert.equal(geoBtn.querySelector('[data-axo-geo-bar]'),null,'underline indicator removed on close');

  // Simulate MutationObserver re-running mountPoolGeoTab right after switching tab: must NOT re-open!
  domCtx.mountPoolGeoTab('pool-ai');
  assert.equal(main.querySelector('[data-axo-pool-geo-overlay]'),null,'MutationObserver must not re-open Гео');

  // Leaving transit_pool view cleans up button
  loc.search='';
  domCtx.mountPoolGeoTab('flow-1');
  assert.equal(root.querySelector('[data-axo-pool-geo-tab]'),null,'Гео button removed outside transit_pool');
});
