(() => {
  "use strict";
  const id = "ai-shield-visit-warning";
  const origins = ["http://*/*", "https://*/*"];
  const button = document.getElementById("nav-enable");
  const off = document.getElementById("nav-disable");
  const native = document.getElementById("nav-notifications");
  const status = document.getElementById("nav-status");
  let enabled = false, previousOrigins = [], previousGrant = {};

  async function refresh(note = "") {
    const [scripts, permissions, allSites, saved] = await Promise.all([
      chrome.scripting.getRegisteredContentScripts({ids: [id]}),
      chrome.permissions.getAll(),
      chrome.permissions.contains({origins}),
      chrome.storage.local.get("navOwnedPermissions"),
    ]);
    previousGrant = saved.navOwnedPermissions || {};
    previousOrigins = origins.filter(o => permissions.origins?.includes(o) || permissions.origins?.includes("<all_urls>"));
    enabled = scripts.length > 0 && allSites;
    button.hidden = enabled; off.hidden = !enabled;
    native.checked = !enabled || permissions.permissions?.includes("notifications") === true;
    status.textContent = [enabled ? "방문 경고 켜짐" : "방문 경고 꺼짐", note].filter(Boolean).join(" · ");
  }
  const busy = value => { button.disabled = off.disabled = native.disabled = value; };
  async function revokeOwned(access) {
    if (!access) return;
    const owned = (access.origins || []).filter(o => origins.includes(o));
    if (owned.length) await chrome.permissions.remove({origins: owned});
    if (access.native) await chrome.permissions.remove({permissions: ["notifications"]});
  }
  button.onclick = async () => {
    busy(true);
    const requested = native.checked;
    let added, registered = false;
    try {
      const grant = await chrome.permissions.request({origins, ...(requested ? {permissions: ["notifications"]} : {})});
      if (!grant) { await refresh("권한 창에서 허용해야 켤 수 있습니다."); return; }
      added = {origins: origins.filter(o => !previousOrigins.includes(o) || previousGrant.origins?.includes(o)), native: requested};
      await chrome.storage.local.set({navOwnedPermissions: added});
      const scripts = await chrome.scripting.getRegisteredContentScripts({ids: [id]});
      if (!scripts.length) {
        await chrome.scripting.registerContentScripts([{id, matches: origins, js: ["navigation_content.js"],
          runAt: "document_start", allFrames: false, persistAcrossSessions: true}]);
        registered = true;
      }
      await refresh("열려 있는 페이지는 새로고침하면 적용됩니다.");
    } catch (_) {
      if (registered) await chrome.scripting.unregisterContentScripts({ids: [id]}).catch(() => {});
      await revokeOwned(added).catch(() => {});
      await refresh("설정을 적용하지 못했습니다. 브라우저의 사이트 접근 권한을 확인하세요.").catch(() => {});
    } finally { busy(false); }
  };
  off.onclick = async () => {
    busy(true);
    try {
      const {navOwnedPermissions} = await chrome.storage.local.get("navOwnedPermissions");
      const scripts = await chrome.scripting.getRegisteredContentScripts({ids: [id]});
      if (scripts.length) await chrome.scripting.unregisterContentScripts({ids: [id]});
      await chrome.runtime.sendMessage({type: "NAV_OFF"});
      // Individually registered clipboard/file pages may have been added while
      // the broad grant was active. Prevent implicit loss of their host access.
      const {allowedPages = []} = await chrome.storage.local.get("allowedPages");
      const pageOrigins = [...new Set(allowedPages.map(page => new URL(page).origin + "/*"))];
      const grantedOrigins = (await chrome.permissions.getAll()).origins || [];
      const shared = (navOwnedPermissions?.origins || []).filter(broad => pageOrigins.some(origin =>
        origin.startsWith(broad.split(":")[0] + ":") && !grantedOrigins.includes(origin)));
      const removable = (navOwnedPermissions?.origins || []).filter(origin => !shared.includes(origin));
      await revokeOwned({origins: removable, native: navOwnedPermissions?.native});
      if (shared.length) await chrome.storage.local.set({navOwnedPermissions: {origins: shared, native: false}});
      else await chrome.storage.local.remove("navOwnedPermissions");
      await refresh(shared.length ? "기존 입력 보호 페이지와 공유하는 사이트 권한은 유지했습니다." : "");
    } catch (_) { await refresh("브라우저의 확장 권한을 확인하세요."); }
    finally { busy(false); }
  };
  native.onchange = async () => {
    if (!enabled) return;
    busy(true);
    try {
      const granted = native.checked
        ? await chrome.permissions.request({permissions: ["notifications"]})
        : await chrome.permissions.remove({permissions: ["notifications"]});
      const {navOwnedPermissions = {origins: []}} = await chrome.storage.local.get("navOwnedPermissions");
      navOwnedPermissions.native = await chrome.permissions.contains({permissions: ["notifications"]});
      await chrome.storage.local.set({navOwnedPermissions});
      await refresh(granted ? "" : "브라우저 알림 권한을 확인하세요.");
    } catch (_) { await refresh("시스템 알림 설정을 변경하지 못했습니다."); }
    finally { busy(false); }
  };
  busy(true);
  refresh().catch(() => { status.textContent = "설정을 읽을 수 없습니다. 확장 프로그램을 다시 불러오세요."; })
           .finally(() => busy(false));
})();
