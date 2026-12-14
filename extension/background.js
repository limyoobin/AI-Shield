"use strict";
importScripts("navigation_rules.js", "navigation_background.js");
const API = "http://127.0.0.1:8000";
const FILE_LIMIT = 5 * 1024 * 1024;
const DEFAULT_URL = new URL(API + "/demo");
// Never expose auth storage to the untrusted content-script execution world.
const storageReady = chrome.storage.local.setAccessLevel({accessLevel: "TRUSTED_CONTEXTS"});

function pageAllowed(url, allowed) {
  try {
    const u = new URL(url);
    if (u.origin === DEFAULT_URL.origin && u.pathname === "/demo") return true;
    return allowed.some(pattern => {
      const p = new URL(pattern.replace(/\*$/, ""));
      return u.origin === p.origin && u.pathname.startsWith(p.pathname);
    });
  } catch (_) { return false; }
}

async function apiCall(path, payload, token) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15000);
  try {
    const response = await fetch(API + path, {method: "POST", headers: {
      "Content-Type": "application/json", "Authorization": "Bearer " + token
    }, body: JSON.stringify(payload), signal: controller.signal, credentials: "omit", cache: "no-store", redirect: "error"});
    if (!response.ok) return {ok: false, error: "API_" + response.status};
    const result = await response.json();
    if (!["ALLOW", "SANITIZE", "BLOCK", "REVIEW", "ERROR"].includes(result.verdict)) return {ok:false, error:"INVALID_RESPONSE"};
    return {ok: true, result};
  } catch (_) { return {ok: false, error: "CONNECTION_FAILED"}; }
  finally { clearTimeout(timeout); }
}

async function handle(message, sender) {
  await storageReady;
  if (sender.id !== chrome.runtime.id || !message || typeof message !== "object") return {ok:false,error:"INVALID_SENDER"};
  if (message.type === "NAV_CHECK" || message.type === "NAV_LEAVE") return navigationMessage(message, sender);
  const optionsSender = sender.url?.split("#")[0] === chrome.runtime.getURL("options.html");
  if (message.type === "NAV_OFF" && optionsSender) {
    if (!await navActive()) await removeNavWarnings();
    return {ok: true};
  }
  const config = await chrome.storage.local.get({token:"", allowedPages:[]});
  // An options page opened in a normal tab may have sender.tab on Chromium.
  // Exact extension URL plus sender.id authenticates this privileged context.
  if (message.type === "TEST_CONNECTION" && optionsSender) {
    if (!config.token) return {ok:false,error:"TOKEN_REQUIRED"};
    return apiCall("/api/scan-paste", {text:"AI Shield synthetic connection check."}, config.token);
  }
  if (message.type === "SAVE_CONFIG" && optionsSender) {
    if (typeof message.token !== "string" || message.token.length < 24 || message.token.length > 256) return {ok:false,error:"INVALID_TOKEN"};
    await chrome.storage.local.set({token:message.token});
    return {ok:true};
  }
  if (!sender.tab || sender.frameId !== 0 || !pageAllowed(sender.url, config.allowedPages)) return {ok:false,error:"PAGE_NOT_ALLOWED"};
  if (!config.token) return {ok:false,error:"TOKEN_REQUIRED"};
  if (message.type === "SCAN_PASTE") {
    if (typeof message.text !== "string" || message.text.length > 100000 ||
        (message.html != null && (typeof message.html !== "string" || message.html.length > 500000))) return {ok:false,error:"INPUT_LIMIT"};
    return apiCall("/api/scan-paste", {text:message.text, ...(message.html != null ? {html:message.html} : {})}, config.token);
  }
  if (message.type === "SCAN_FILE") {
    if (typeof message.filename !== "string" || message.filename.length < 1 || message.filename.length > 255 ||
        typeof message.content_base64 !== "string" || message.content_base64.length > 4*Math.ceil(FILE_LIMIT/3) ||
        !/^[A-Za-z0-9+/]*={0,2}$/.test(message.content_base64)) return {ok:false,error:"INPUT_LIMIT"};
    return apiCall("/api/scan-file", {filename:message.filename, content_base64:message.content_base64}, config.token);
  }
  return {ok:false,error:"INVALID_MESSAGE"};
}

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  handle(message, sender).then(respond).catch(() => respond({ok:false,error:"REQUEST_FAILED"}));
  return true;
});
chrome.action.onClicked.addListener(() => chrome.runtime.openOptionsPage());
