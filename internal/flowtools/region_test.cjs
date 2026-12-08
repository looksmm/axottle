const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),vm=require('node:vm'),path=require('node:path');
const ctx=vm.createContext({Intl});
vm.runInContext(fs.readFileSync(path.join(__dirname,'region.js'),'utf8'),ctx);
test('show each service independently, in one language, for old and detailed reports',()=>{
  const direct={ip:'194.87.24.221',google:'Russia',youtube:'RU',cloudflare:'DE'};
  assert.deepEqual(Array.from(ctx.regionCells(direct)),['194.87.24.221','Россия','Россия','Германия']);
  const proxy={ip:'151.243.14.2',youtube:'US',cloudflare:'DE'};
  assert.deepEqual(Array.from(ctx.regionCells(proxy)),['151.243.14.2','Нет данных','Соединенные Штаты','Германия']);
  assert.equal(ctx.regionCells({...proxy,google_issue:'http_429'})[1],'HTTP 429');
  assert.equal(ctx.regionCells({...proxy,google_issue:'consent'})[1],'Запрос согласия');
  assert.equal(ctx.regionCells({...proxy,google:'Privacy settings'})[1],'Страна не указана');
  assert.equal(ctx.regionCells({...direct,warp:'on'})[3],'Германия · WARP');
});
