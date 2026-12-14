"use strict";

const NAV_SCRIPT = "ai-shield-visit-warning";
const NAV_ORIGINS = ["http://*/*", "https://*/*"];
const NAV_ICON = chrome.runtime.getURL("shield.png");
const navTabs = new Map();
const navChanges = new Map();
// Only the displayed risk title and any announcement's opaque document ID.
const navIndicators = new Map();

async function navActive() {
  const [scripts, granted] = await Promise.all([
    chrome.scripting.getRegisteredContentScripts({ids: [NAV_SCRIPT]}),
    chrome.permissions.contains({origins: NAV_ORIGINS}),
  ]);
  return scripts.length > 0 && granted;
}

function navTitle(finding) {
  if (finding.code === "BRAND_IMPERSONATION") return finding.brand + " 사칭 의심";
  if (finding.code === "URL_USERINFO") return "헷갈리기 쉬운 접속 주소";
  return "암호화되지 않은 HTTP 연결";
}

// Finish changes in the order requested. A slow OS notification creation
// must finish before clearing that notification for a newer navigation.
function updateNavIndicators(tabId, change) {
  const next = (navChanges.get(tabId) || Promise.resolve()).then(change, change);
  navChanges.set(tabId, next);
  return next.finally(() => { if (navChanges.get(tabId) === next) navChanges.delete(tabId); });
}

function clearNavTab(tabId) {
  navTabs.delete(tabId);
  return updateNavIndicators(tabId, () => {
    navIndicators.delete(tabId);
    return Promise.allSettled([
      chrome.action.setBadgeText({tabId, text: ""}),
      chrome.action.setTitle({tabId, title: "AI Shield 설정"}),
      chrome.notifications?.clear("ai-shield-visit-" + tabId),
    ]);
  });
}

// The browser supplies the address and tab identity. Only the icon/badge
// marker is kept for the active document; there is no visited-address list.
async function navigationMessage(message, sender) {
  const tabId = sender.tab?.id;
  if (!Number.isInteger(tabId) || sender.frameId !== 0 || typeof sender.url !== "string"
      || (sender.documentLifecycle && sender.documentLifecycle !== "active")) return {ok: false};
  // Capture the visit before any asynchronous permission or tab lookup.
  const visit = navTabs.get(tabId) || {};
  navTabs.set(tabId, visit);
  const current = () => navTabs.get(tabId) === visit;
  if (!await navActive()) {
    if (current()) navTabs.delete(tabId);
    return {ok: false};
  }
  const tab = await chrome.tabs.get(tabId);
  if (!current() || !tab.url || new URL(tab.url).origin !== new URL(sender.url).origin)
    return {ok: false, stale: true};
  // Chromium may retain the document's initial URL in MessageSender after
  // pushState. tabs.get supplies the current top-level address.
  const address = new URL(tab.url);
  if (typeof message.path === "string" && message.path !== address.pathname.slice(0, 512))
    return {ok: false, stale: true};
  const finding = AINavigationRules.classify(tab.url);
  if (message.type === "NAV_LEAVE") {
    if (!finding) return {ok: false};
    await chrome.tabs.update(tabId, {url: chrome.runtime.getURL("navigation_safe.html")});
    return {ok: true};
  }
  if (!finding) {
    await clearNavTab(tabId);
    return {ok: true, finding: null};
  }
  const high = finding.level === "high";
  const title = navTitle(finding);
  await updateNavIndicators(tabId, async () => {
    if (!current()) return;
    const shown = navIndicators.get(tabId);
    if (shown?.title !== title) navIndicators.set(tabId, {title});
    await Promise.allSettled([
      chrome.action.setBadgeText({tabId, text: high ? "!" : "HTTP"}),
      chrome.action.setBadgeBackgroundColor({tabId, color: high ? "#a93729" : "#876111"}),
      chrome.action.setTitle({tabId, title: "AI Shield · " + title}),
    ]);
    if (!high) {
      await chrome.notifications?.clear("ai-shield-visit-" + tabId).catch(() => {});
    } else if (message.announce === true && chrome.notifications
        && await chrome.permissions.contains({permissions: ["notifications"]}) && current()) {
      if (shown?.title === title && shown.announced && shown.documentId === sender.documentId) return;
      try {
        await chrome.notifications.create("ai-shield-visit-" + tabId, {
          type: "basic", iconUrl: NAV_ICON, title: "AI Shield · " + title,
          message: "계정이나 금융정보를 입력하기 전에 브라우저에 표시된 방문 경고를 확인하세요.",
        });
        navIndicators.set(tabId, {title, announced:true, documentId:sender.documentId});
      } catch (_) { /* The page also displays the warning when system alerts are unavailable. */ }
    }
  });
  return current() ? {ok: true, finding} : {ok: false, stale: true};
}

chrome.tabs.onUpdated.addListener((tabId, change, tab) => {
  if (change.status === "loading") {
    navTabs.delete(tabId);
    // Edge reports loading even for a query-only pushState. Preserve the
    // indicator only when the new top-level address independently warrants it.
    const displayed = navIndicators.get(tabId);
    const next = displayed && AINavigationRules.classify(change.url || tab?.pendingUrl || tab?.url);
    if (!next || displayed.title !== navTitle(next)) void clearNavTab(tabId);
  }
  else if (change.url) navTabs.delete(tabId);
  if (change.url) {
    // In Chromium the page world's History API event may not reach the
    // isolated content-script world. A same-document move also updates the tab.
    void chrome.tabs.sendMessage(tabId, {type: "NAV_REFRESH"}, {frameId: 0}).catch(() => {});
  }
});
chrome.tabs.onRemoved.addListener(tabId => {
  void clearNavTab(tabId);
});

async function removeNavWarnings() {
  for (const id of [...navTabs.keys()]) void clearNavTab(id);
  // Also reach documents left open across service-worker suspension.
  const tabs = await chrome.tabs.query({});
  await Promise.allSettled(tabs.map(async ({id}) => {
    await clearNavTab(id);
    await chrome.tabs.sendMessage(id, {type: "NAV_STOP"}, {frameId: 0});
  }));
}

chrome.permissions.onRemoved.addListener(async removed => {
  if (!removed.origins?.length || await chrome.permissions.contains({origins: NAV_ORIGINS})) return;
  const scripts = await chrome.scripting.getRegisteredContentScripts({ids: [NAV_SCRIPT]});
  if (scripts.length) {
    await chrome.scripting.unregisterContentScripts({ids: [NAV_SCRIPT]});
    await removeNavWarnings();
  }
});
