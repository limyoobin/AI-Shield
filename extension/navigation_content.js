(() => {
  "use strict";
  if (self !== top || globalThis.__aiShieldVisits) return;
  globalThis.__aiShieldVisits = true;

  let host, dialog, version = 0, checked = "", pending = "", dismissed = "", displayed = "";
  // Only this document holds the compared pathname in memory. Queries and
  // fragments do not affect the rules and never create a fresh warning.
  const addressKey = () => location.origin + location.pathname.slice(0, 512);
  function remove() {
    if (dialog?.open) dialog.close();
    host?.remove();
    host = dialog = null;
    displayed = "";
  }
  function display(finding, key) {
    remove();
    const high = finding.level === "high";
    const mount = document.documentElement;
    if (!mount) return;
    displayed = key;
    host = document.createElement("div");
    host.id = "ai-shield-navigation-warning";
    const shadow = host.attachShadow({mode: "closed"});
    const style = document.createElement("style");
    style.textContent = `
      :host{all:initial!important;position:fixed!important;top:12px!important;right:12px!important;z-index:2147483647!important}
      *{box-sizing:border-box}dialog,aside{color-scheme:light;box-sizing:border-box;width:min(420px,calc(100vw - 28px));max-height:calc(100dvh - 28px);overflow:auto;padding:23px;border:1px solid #cddbd5;border-radius:14px;background:#fff;color:#18352d;font:15px/1.6 system-ui,"Malgun Gothic",sans-serif;box-shadow:0 10px 32px #152f273d;text-align:left}
      dialog::backdrop{background:rgb(15 31 26 / 54%)}aside{width:min(360px,calc(100vw - 28px));padding:17px}
      header{display:flex;justify-content:space-between;align-items:center;gap:14px}strong{font-size:12px;color:#126449}h2{font-size:21px;letter-spacing:-.035em;line-height:1.3;margin:10px 0 7px}p{margin:0 0 12px}code{display:block;font:13px/1.45 ui-monospace,monospace;overflow-wrap:anywhere;padding:9px 11px;background:#eff4f1;border-radius:6px;color:#2b4238}
      footer{display:flex;gap:8px;flex-wrap:wrap;margin-top:16px}button{border-radius:7px;padding:8px 12px;border:1px solid #c6d4cd;background:white;color:#203e32;font:600 14px system-ui;cursor:pointer}button.primary{border-color:#125a44;background:#125a44;color:#fff}button:focus-visible{outline:3px solid #599dbd;outline-offset:2px}
    `;
    const surface = document.createElement(high ? "dialog" : "aside");
    if (high) dialog = surface;
    surface.setAttribute("lang", "ko");
    surface.setAttribute("aria-labelledby", "shield-title");
    surface.setAttribute("aria-describedby", "shield-reason");
    if (!high) surface.setAttribute("role", "status");
    const heading = document.createElement("header");
    const brand = document.createElement("strong");
    brand.textContent = "AI Shield · 방문 경고";
    heading.append(brand);
    const title = document.createElement("h2");
    title.id = "shield-title";
    const reason = document.createElement("p");
    reason.id = "shield-reason";
    if (finding.code === "BRAND_IMPERSONATION") {
      title.textContent = finding.brand + " 사칭이 의심됩니다";
      reason.textContent = "브랜드 이름과 비슷하지만 공식 주소와 일치하지 않습니다. 평소 쓰던 공식 앱이나 저장한 북마크에서 확인하세요.";
    } else if (finding.code === "URL_USERINFO") {
      title.textContent = "접속 주소를 다시 확인하세요";
      reason.textContent = "주소에 사용자 정보가 포함되어 실제 접속 대상을 혼동하기 쉽습니다. 아래 도메인을 확인하세요.";
    } else {
      title.textContent = "암호화되지 않은 HTTP 연결입니다";
      reason.textContent = "이 연결에서는 입력한 내용을 다른 사람이 읽거나 바꿀 수 있습니다. 비밀번호나 금융정보 입력을 피하세요.";
    }
    const domain = document.createElement("code");
    domain.dir = "ltr";
    domain.textContent = location.hostname;
    const footer = document.createElement("footer");
    const close = document.createElement("button");
    close.textContent = high ? "이 페이지 계속 보기" : "닫기";
    close.onclick = () => { dismissed = key; remove(); };
    if (high) {
      const leave = document.createElement("button");
      leave.type = "button";
      leave.className = "primary";
      leave.textContent = "사이트 나가기";
      leave.onclick = async () => {
        try {
          const response = await chrome.runtime.sendMessage({type: "NAV_LEAVE"});
          if (response?.ok) return;
        } catch (_) { /* Safe destination if the extension was disabled mid-click. */ }
        location.replace("about:blank");
      };
      footer.append(leave);
      dialog.addEventListener("cancel", event => { event.preventDefault(); leave.focus(); });
    }
    footer.append(close);
    surface.append(heading, title, reason, domain, footer);
    shadow.append(style, surface);
    mount.append(host);
    if (high) dialog.showModal();
  }

  async function check(force = false, attempt = 0) {
    if (document.prerendering) return;
    if (!force && (checked === addressKey() || pending === addressKey())) return;
    const seq = ++version, address = addressKey();
    const announce = checked !== address;
    pending = address;
    try {
      const response = await chrome.runtime.sendMessage({
        type: "NAV_CHECK", announce, path: location.pathname.slice(0, 512),
      });
      if (seq !== version || address !== addressKey()) return;
      if (response?.stale && attempt < 2) {
        setTimeout(() => { if (seq === version) void check(true, attempt + 1); }, 70);
        return;
      }
      if (!response?.ok) { remove(); return; }
      if (address !== checked) dismissed = "";
      checked = address;
      const finding = response.finding;
      if (!finding) { remove(); return; }
      const key = address + "|" + finding.code + "|" + (finding.brand || "");
      if (dismissed !== key && (!host?.isConnected || displayed !== key)) display(finding, key);
    } catch (_) { if (seq === version) remove(); }
    finally { if (seq === version) pending = ""; }
  }
  chrome.runtime.onMessage.addListener((msg, sender) => {
    if (sender.id === chrome.runtime.id && msg.type === "NAV_REFRESH") void check();
    if (sender.id === chrome.runtime.id && msg.type === "NAV_STOP") {
      version++; pending = checked = dismissed = ""; remove();
    }
  });
  window.addEventListener("pageshow", event => { if (event.persisted) void check(true); });
  if (document.prerendering) document.addEventListener("prerenderingchange", () => void check(true), {once: true});
  window.addEventListener("popstate", () => void check());
  window.navigation?.addEventListener("currententrychange", () => void check());
  if (document.documentElement) void check();
  else document.addEventListener("DOMContentLoaded", check, {once: true});
})();
