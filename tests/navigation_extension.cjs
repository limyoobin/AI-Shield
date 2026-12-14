/* Isolated extension API tests. All page addresses are inert fixtures. */
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const base = path.join(__dirname, "..", "extension");
const code = name => fs.readFileSync(path.join(base, name), "utf8");
const origins = ["http://*/*", "https://*/*"];
const id = "ai-shield-visit-warning";
const event = () => {
  const listeners = [];
  return {addListener: f => listeners.push(f), emit: (...args) => Promise.all(listeners.map(f => f(...args)))};
};

function profile() {
  const scripts = new Map(), rights = new Set(), local = {}, tabs = new Map(), notices = new Map(), badges = new Map();
  const basic = {origins:["https://example.test/*"]};
  basic.origins.forEach(p=>rights.add(p));
  const permits = {
    onRemoved: event(),
    getAll: async () => ({origins:[...rights].filter(r=>r.includes("://")), permissions:[...rights].filter(r=>!r.includes("://"))}),
    contains: async p => [...(p.origins||[]), ...(p.permissions||[])].every(r=>rights.has(r)),
    request: async p => { [...(p.origins||[]), ...(p.permissions||[])].forEach(r=>rights.add(r)); return true; },
    remove: async p => { [...(p.origins||[]), ...(p.permissions||[])].forEach(r=>rights.delete(r)); await permits.onRemoved.emit(p); return true; },
  };
  const chrome = {
    permissions: permits,
    storage: {local:{
      setAccessLevel: async()=>{}, get:async k=>typeof k==="string"?{[k]:local[k]}:{...k,...local},
      set:async v=>Object.assign(local,v), remove:async k=>{delete local[k];},
    }},
    scripting: {
      getRegisteredContentScripts:async ({ids}) => ids.filter(i=>scripts.has(i)).map(i=>scripts.get(i)),
      registerContentScripts:async script=>script.forEach(item=>scripts.set(item.id,item)),
      unregisterContentScripts:async ({ids})=>ids.forEach(i=>scripts.delete(i)),
    },
    action:{setBadgeText:async ({tabId,text})=>badges.set(tabId,text),setTitle:async()=>{},setBadgeBackgroundColor:async()=>{},onClicked:event()},
    runtime:{id:"test",getURL:p=>"chrome-extension://test/"+p,onMessage:event(),openOptionsPage:async()=>{}},
    tabs:{onUpdated:event(),onRemoved:event(),get:async i=>tabs.get(i),update:async(i,item)=>tabs.set(i,{id:i,...item}),
      query:async()=>[...tabs.values()],sendMessage:async()=>{}},
    notifications:{create:async(i,body)=>notices.set(i,body),clear:async i=>notices.delete(i)},
  };
  const worker=vm.createContext({chrome,URL,fetch:()=>{throw Error("unexpected network call");}});
  worker.importScripts=(...names)=>names.forEach(n=>vm.runInContext(code(n),worker));
  vm.runInContext(code("background.js"),worker);
  const send=(m,s)=>new Promise(resolve=>chrome.runtime.onMessage.emit(m,s,resolve));
  chrome.runtime.sendMessage=m=>send(m,{id:"test",url:chrome.runtime.getURL("options.html"),frameId:0});
  const fields = Object.fromEntries(["nav-enable","nav-disable","nav-notifications","nav-status"].map(k=>[k,{}]));
  vm.runInNewContext(code("navigation_options.js"),{chrome,URL,document:{getElementById:i=>fields[i]}});
  return {chrome,fields,scripts,rights,notices,badges,tabs,local,send};
}

async function singlePageChanges() {
  const events = {}, calls = [], surfaces = [];
  class Element {
    constructor(tag) { this.tag = tag; this.children = []; }
    attachShadow() { return this.shadow = new Element("shadow"); }
    setAttribute() {}
    addEventListener() {}
    append(...elems) { this.children.push(...elems); for (const item of elems) item.isConnected = true; }
    remove() { this.isConnected = false; }
    close() { this.open = false; }
    showModal() { this.open = true; }
  }
  const address = new URL("https://shinhan.example.invalid/info");
  const window = {navigation:{addEventListener:(name,callback)=>{events[name]=callback;}},
    addEventListener:(name,callback)=>{events[name]=callback;}};
  const document = {documentElement:new Element("html"),createElement:tag=>{
    const el=new Element(tag); if(tag==="dialog")surfaces.push(el); return el;}};
  const scope = vm.createContext({URL, setTimeout, window, self:window, top:window, document, location:address,
    chrome:{runtime:{id:"test",onMessage:event(),sendMessage:async message=>{
      calls.push(message);return {ok:true,finding:scope.AINavigationRules.classify(address.href)};
    }}}});
  vm.runInContext(code("navigation_rules.js"),scope);
  vm.runInContext(code("navigation_content.js"),scope);
  const tick=()=>new Promise(resolve=>setImmediate(resolve));
  await tick();assert.equal(surfaces.length,0);
  address.pathname="/login";events.currententrychange();events.popstate();await tick();
  assert.equal(surfaces.length,1);assert.ok(surfaces[0].open);assert.equal(calls.length,2);
  const action=surfaces[0].children.find(e=>e.tag==="footer").children.at(-1);
  action.onclick();assert.ok(!surfaces[0].open);
  address.search="?demo=private";events.currententrychange();await tick();assert.equal(calls.length,2);
  events.pageshow({persisted:true});await tick();assert.equal(calls.at(-1).announce,false);assert.equal(surfaces.length,1);
  address.pathname="/info";events.currententrychange();await tick();assert.equal(surfaces.length,1);
  address.pathname="/login";events.currententrychange();await tick();assert.equal(surfaces.length,2);
  assert.ok(!JSON.stringify(calls).includes("private"));
}

async function officialPageAfterDelayedWarning() {
  const p = profile();
  await new Promise(resolve => setImmediate(resolve)); // options load before the user clicks Enable
  await p.fields["nav-enable"].onclick();
  assert.ok(p.rights.has("notifications"));
  const tabId = 46, fake = "https://naver-login.example.invalid/", official = "https://www.naver.com/";
  const sender = url => ({id:"test", url, frameId:0, tab:{id:tabId}});
  const check = url => p.send({type:"NAV_CHECK", announce:true, path:"/"}, sender(url));
  p.tabs.set(tabId, {id:tabId, url:fake});
  const originalGet = p.chrome.tabs.get;
  let unblock, capture;
  const captured = new Promise(resolve => {capture = resolve;});
  p.chrome.tabs.get = id => {
    const oldTab = p.tabs.get(id);
    capture();
    return new Promise(resolve => {unblock = () => resolve(oldTab);});
  };
  const delayed = check(fake);
  await captured;
  p.chrome.tabs.get = originalGet;
  p.tabs.set(tabId, {id:tabId, url:official});
  await p.chrome.tabs.onUpdated.emit(tabId, {status:"loading", url:official});
  assert.equal((await check(official)).finding, null);
  unblock();
  const oldResult = await delayed;
  assert.equal(p.badges.get(tabId), "", "the official page must not show the previous page's badge");
  assert.equal(p.notices.size, 0);
  assert.equal(oldResult.stale, true, "a previous document's delayed tab snapshot must expire");
  assert.equal((await p.send({type:"NAV_CHECK", announce:true}, {...sender(fake), documentLifecycle:"prerender"})).ok, false);

  // This time the OS is already processing create() when the tab navigates.
  let notificationStarted, finishNotification;
  const started = new Promise(resolve => {notificationStarted = resolve;});
  p.chrome.notifications.create = async (id, payload) => {
    notificationStarted();
    await new Promise(resolve => {finishNotification = resolve;});
    p.notices.set(id, payload);
  };
  p.tabs.set(tabId, {id:tabId, url:fake});
  const oldWarning = check(fake);
  await started;
  p.tabs.set(tabId, {id:tabId, url:official});
  await p.chrome.tabs.onUpdated.emit(tabId, {status:"loading", url:official});
  const currentPage = check(official);
  finishNotification();
  await Promise.all([oldWarning, currentPage]);
  assert.equal(p.badges.get(tabId), "");
  assert.equal(p.notices.size, 0, "a slow OS notification must be cleared after the tab navigates");
}

async function highToCautionSameDocument() {
  const p = profile();
  await new Promise(resolve => setImmediate(resolve));
  await p.fields["nav-enable"].onclick();
  const id = 91;
  const target = "http://naver.example.invalid";
  const originalCreate = p.chrome.notifications.create;
  let announced = 0;
  p.chrome.notifications.create = async (...args) => { announced++; return originalCreate(...args); };
  const sender = {id:"test", frameId:0, url:target + "/login", tab:{id}};
  const visit = async (path) => {
    p.tabs.set(id, {id, url:target + path});
    await p.chrome.tabs.onUpdated.emit(id, {status:"loading", url:target + path}, p.tabs.get(id));
    return p.send({type:"NAV_CHECK", announce:true, path}, sender);
  };
  assert.equal((await visit("/login")).finding.code, "BRAND_IMPERSONATION");
  assert.equal(p.notices.size, 1);
  assert.equal((await visit("/verify")).finding.code, "BRAND_IMPERSONATION");
  assert.equal(announced, 1, "an unchanged active finding in one document should not announce twice");
  assert.equal((await visit("/info")).finding.code, "HTTP_INSECURE");
  assert.equal(p.badges.get(id), "HTTP");
  assert.equal(p.notices.size, 0, "previous impersonation notification should clear on a lower-risk route");
  const search = target + "/info?q=login";
  p.tabs.set(id, {id, url:search});
  await p.chrome.tabs.onUpdated.emit(id, {status:"loading", url:search}, p.tabs.get(id));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(p.badges.get(id), "HTTP", "a query-only change must retain the current HTTP badge");
  assert.equal((await visit("/login")).finding.code, "BRAND_IMPERSONATION");
  assert.equal(announced, 2, "returning to the suspicious route should announce a new warning");
}

(async()=>{
  const p=profile(); await new Promise(r=>setImmediate(r));
  const fake="https://naver-login.example.invalid/private-note?name=fictitious";
  const sender={id:"test",url:fake,frameId:0,tab:{id:12}};p.tabs.set(12,{id:12,url:fake});
  const check=()=>p.send({type:"NAV_CHECK",announce:true},sender);
  assert.equal((await check()).ok,false);
  p.local.token="fixture-token"; p.scripts.set("manual-site",{id:"manual-site"});
  await p.fields["nav-enable"].onclick();
  assert.deepEqual(Array.from(p.scripts.get(id).matches),origins);
  assert.equal(p.scripts.get(id).allFrames,false);
  assert.ok(p.rights.has("notifications")&&p.fields["nav-status"].textContent.includes("켜짐"));
  assert.equal((await check()).finding.code,"BRAND_IMPERSONATION");
  assert.equal(p.notices.size,1);assert.equal(p.badges.get(12),"!");
  assert.doesNotMatch(JSON.stringify([...p.notices.values()]),/private-note|fictitious|\.invalid/);
  assert.doesNotMatch(JSON.stringify(p.local),/private-note|fictitious|\.invalid/);
  assert.equal((await p.send({type:"NAV_CHECK"},{...sender,frameId:1})).ok,false);
  assert.equal((await p.send({type:"NAV_CHECK"},{...sender,id:"other"})).ok,false);
  p.tabs.set(12,{id:12,url:"https://example.test/"});assert.equal((await check()).ok,false);
  const spa="https://naver.example.invalid";
  p.tabs.set(12,{id:12,url:spa+"/login"});
  const firstRoute={...sender,url:spa+"/info"};
  assert.equal((await p.send({type:"NAV_CHECK",path:"/login"},firstRoute)).finding.code,"BRAND_IMPERSONATION");
  assert.equal((await p.send({type:"NAV_CHECK",path:"/info"},firstRoute)).stale,true);
  p.tabs.set(12,{id:12,url:fake});
  assert.ok((await p.send({type:"NAV_LEAVE"},sender)).ok);assert.equal(p.tabs.get(12).url,"chrome-extension://test/navigation_safe.html");
  await p.chrome.tabs.onUpdated.emit(12,{status:"loading"});assert.equal(p.notices.size,0);
  const http={...sender,url:"http://example.test/"};p.tabs.set(12,{id:12,url:http.url});
  assert.equal((await p.send({type:"NAV_CHECK",announce:true},http)).finding.level,"caution");
  assert.equal(p.notices.size,0);assert.equal(p.badges.get(12),"HTTP");
  await p.fields["nav-disable"].onclick();assert.ok(!p.scripts.has(id)&&p.scripts.has("manual-site"));
  assert.ok(!p.rights.has(origins[0])&&p.rights.has("https://example.test/*"));
  assert.equal(p.local.token,"fixture-token");assert.equal(p.badges.get(12),"");
  assert.ok(p.fields["nav-status"].textContent.includes("꺼짐"));assert.equal((await check()).ok,false);
  await p.fields["nav-enable"].onclick();await p.chrome.permissions.remove({origins:[origins[1]]});
  assert.ok(!p.scripts.has(id));assert.equal((await check()).ok,false);
  const shared=profile();await new Promise(r=>setImmediate(r));
  await shared.fields["nav-enable"].onclick();
  shared.local.allowedPages=["https://manual.example.test/work*"];
  shared.scripts.set("added-while-enabled",{id:"added-while-enabled"});
  await shared.fields["nav-disable"].onclick();
  assert.ok(shared.scripts.has("added-while-enabled")&&shared.rights.has(origins[1])&&!shared.scripts.has(id));
  assert.ok(!shared.rights.has(origins[0]));
  await singlePageChanges();
  await officialPageAfterDelayedWarning();
  await highToCautionSameDocument();
  console.log("PASS navigation opt-in, transport, origin masking, controls, lifecycle and permission isolation");
})().catch(e=>{console.error(e);process.exitCode=1;});
