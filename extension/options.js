"use strict";
const $ = id => document.getElementById(id);
const status = text => { $("status").textContent = text; };
$("origin").textContent = chrome.runtime.getURL("").replace(/\/$/, "");
async function showPages() {
  const {allowedPages=[]} = await chrome.storage.local.get("allowedPages");
  $("pages").replaceChildren(...allowedPages.map(page => {const li=document.createElement("li");li.textContent=page;return li;}));
}
$("save").addEventListener("click", async () => {
  const result = await chrome.runtime.sendMessage({type:"SAVE_CONFIG",token:$("token").value.trim()});
  $("token").value = "";
  status(result.ok ? "토큰을 저장했습니다. 인증된 연결 검사를 실행하세요." : "토큰 저장 실패: " + result.error);
});
$("test").addEventListener("click", async () => {
  const result = await chrome.runtime.sendMessage({type:"TEST_CONNECTION"});
  status(result.ok && result.result.verdict === "ALLOW" ? "인증된 합성 검사 성공 · 로컬 엔진 연결됨" : "연결 실패: " + (result.error || result.result?.verdict));
});
$("add").addEventListener("click", async () => {
  try {
    const url = new URL($("page").value);
    if (!["http:","https:"].includes(url.protocol) || url.username || url.password || url.search || url.hash) throw new Error();
    const originPattern = url.origin + "/*";
    const pagePattern = url.origin + url.pathname.replace(/\*.*$/, "") + "*";
    // Request stays in the user gesture; storage alone never constitutes support.
    if (!await chrome.permissions.request({origins:[originPattern]})) return status("사이트 권한이 승인되지 않았습니다.");
    const id = "ai-shield-" + crypto.randomUUID();
    await chrome.scripting.registerContentScripts([{id,matches:[pagePattern],js:["content.js"],css:["styles.css"],runAt:"document_start",allFrames:false,persistAcrossSessions:true}]);
    const saved = await chrome.storage.local.get({allowedPages:[],scriptIds:[]});
    await chrome.storage.local.set({allowedPages:[...new Set([...saved.allowedPages,pagePattern])],scriptIds:[...saved.scriptIds,id]});
    await showPages(); status("등록했습니다. 해당 페이지를 새로고침하세요.");
  } catch (_) { status("등록 실패: 올바른 HTTP(S) URL과 사이트 권한을 확인하세요."); }
});
$("clear").addEventListener("click", async () => {
  const {scriptIds=[],allowedPages=[]} = await chrome.storage.local.get(["scriptIds","allowedPages"]);
  if (scriptIds.length) await chrome.scripting.unregisterContentScripts({ids:scriptIds});
  const granted = (await chrome.permissions.getAll()).origins || [];
  for (const page of allowedPages) {
    const u = new URL(page.replace(/\*$/, ""));
    const exact = u.origin + "/*";
    if (u.origin !== "http://127.0.0.1:8000" && granted.includes(exact)) await chrome.permissions.remove({origins:[exact]});
  }
  await chrome.storage.local.set({scriptIds:[],allowedPages:[]});
  // Release a wildcard held solely for the now-removed manual pages, after
  // confirming that navigation protection no longer uses it.
  const navScripts = await chrome.scripting.getRegisteredContentScripts({ids:["ai-shield-visit-warning"]});
  if (!navScripts.length) {
    const {navOwnedPermissions} = await chrome.storage.local.get("navOwnedPermissions");
    const origins = (navOwnedPermissions?.origins || []).filter(o => ["http://*/*","https://*/*"].includes(o));
    if (origins.length) await chrome.permissions.remove({origins});
    if (origins.length) await chrome.storage.local.remove("navOwnedPermissions");
  }
  await showPages(); status("추가 등록을 제거했습니다. 열린 페이지를 새로고침하세요.");
});
showPages();
