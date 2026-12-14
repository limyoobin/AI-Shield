/* Classify a top-level navigation locally. Return only fixed warning data. */
(() => {
  "use strict";

  // Keep this literal valid JSON: the native Firefox reader consumes this same
  // vocabulary as data without importing or executing JavaScript.
  const policy = /* NAV_POLICY_JSON_BEGIN */ {
    "brands": [
      {"name":"네이버","sites":["naver.com","naver.co.kr","navercorp.com"],"names":["naver","네이버"]},
      {"name":"KB국민은행","sites":["kbstar.com"],"names":["kbstar","kookminbank","kb국민은행","국민은행"]},
      {"name":"신한은행","sites":["shinhan.com"],"names":["shinhan","shinhanbank","신한은행"]},
      {"name":"우리은행","sites":["wooribank.com"],"names":["wooribank","우리은행"]},
      {"name":"하나은행","sites":["kebhana.com"],"names":["kebhana","hanabank","하나은행"]},
      {"name":"IBK기업은행","sites":["ibk.co.kr"],"names":["ibk","ibkbank","기업은행"]},
      {"name":"NH농협은행","sites":["nonghyup.com"],"names":["nonghyup","nhbank","농협은행"]},
      {"name":"카카오뱅크","sites":["kakaobank.com"],"names":["kakaobank","카카오뱅크"]}
    ],
    "actions": [
      "login","logon","signin","auth","verify","verification","secure","security","banking","cert","otp","account",
      "password","pay","payment","로그인","인증","본인인증","인증센터","보안","결제","계정"
    ],
    "confusables":{"a":"а","c":"с","e":"е","i":"і","j":"ј","o":"о","p":"р","s":"ѕ","x":"х","y":"у"}
  } /* NAV_POLICY_JSON_END */;
  const brands = policy.brands;
  const accountWords = new Set(policy.actions);

  // URL.hostname uses ASCII A-labels for internationalized hostnames. Generate the
  // small known Korean brand/token vocabulary with the browser's own IDNA implementation.
  function asciiLabel(value) {
    return /^[a-z0-9-]+$/.test(value) ? value : new URL("https://" + value + ".invalid/").hostname.split(".")[0];
  }

  const labels = new Map();
  const actions = new Set([...accountWords].map(asciiLabel));
  const confusables = policy.confusables;
  function addLabel(name, brand, action) {
    labels.set(asciiLabel(name), { brand, action });
  }
  for (const brand of brands) {
    for (const name of brand.names) {
      addLabel(name, brand, false);
      if (/^[a-z]+$/.test(name)) {
        for (let offset = 0; offset < name.length; offset++) {
          const glyph = confusables[name[offset]];
          if (glyph) addLabel(name.slice(0, offset) + glyph + name.slice(offset + 1), brand, false);
        }
      }
      // Compound labels are common in both Korean and English. Exact matches
      // avoid identifying an innocent longer word as a brand claim.
      for (const action of accountWords) {
        addLabel(name + action, brand, true);
        addLabel(action + name, brand, true);
        // Internationalized labels are encoded as a whole, including hyphens.
        if (/[^a-z]/.test(name + action)) {
          addLabel(name + "-" + action, brand, true);
          addLabel(action + "-" + name, brand, true);
        }
      }
    }
  }

  function localHost(host) {
    if (!host.includes(".") && !host.includes(":")) return true;
    if (host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".home.arpa")) return true;
    const ip = host.split(".");
    if (ip.length === 4 && ip.every(n => /^\d+$/.test(n))) {
      const [a, b] = ip.map(Number);
      return a === 0 || a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) || (a === 169 && b === 254);
    }
    return host === "[::1]" || host === "[::]" || /^\[(?:f[cd]|fe[89ab])/.test(host);
  }

  function hasAccountPath(path) {
    // Query values and fragments may contain a person's searches or credentials.
    return path.slice(0, 512).split("/").some(segment => {
      try {
        return decodeURIComponent(segment).normalize("NFKC").toLowerCase()
          .split(/[-_.]/).some(word => accountWords.has(word));
      } catch {
        return false;
      }
    });
  }

  function brandClaim(host, path) {
    if (brands.some(b => b.sites.some(site => host === site || host.endsWith("." + site)))) return null;
    const domain = "." + host + ".";
    for (const brand of brands) {
      // A complete official domain appearing to the left of the actual host boundary.
      if (brand.sites.some(site => domain.includes("." + site + "."))) return brand.name;
    }
    const words = [];
    for (const label of host.split(".")) {
      words.push(label);
      if (!label.startsWith("xn--") && label.includes("-")) words.push(...label.split("-"));
    }
    const hasAction = words.some(word => actions.has(word)) || hasAccountPath(path);
    for (const word of words) {
      const hit = labels.get(word);
      if (hit && (hit.action || hasAction)) return hit.brand.name;
      // Restrict common digit substitutions and duplicate letters to contexts
      // containing an account action. Do not fuzzy-match general dictionary words.
      if (hasAction && /^[a-z0-9]{4,22}$/.test(word)) {
        const normalized = word.replace(/0/g, "o").replace(/3/g, "e").replace(/4/g, "a");
        const candidate = labels.get(normalized);
        if (candidate) return candidate.brand.name;
        for (const match of normalized.matchAll(/([a-z])\1/g)) {
          const spelling = normalized.slice(0, match.index) + normalized.slice(match.index + 1);
          const duplicate = labels.get(spelling);
          if (duplicate) return duplicate.brand.name;
        }
      }
    }
    return null;
  }

  function classify(input) {
    if (typeof input !== "string") return null;
    let url;
    try {
      url = new URL(input);
    } catch {
      return null;
    }
    if (url.protocol !== "https:" && url.protocol !== "http:") return null;
    const host = url.hostname.toLowerCase().replace(/\.+$/, "");
    if (!host) return null;
    if (url.username || url.password) return { level: "high", code: "URL_USERINFO", brand: null };
    const brand = brandClaim(host, url.pathname);
    if (brand) return { level: "high", code: "BRAND_IMPERSONATION", brand };
    if (url.protocol === "http:" && !localHost(host)) {
      return { level: "caution", code: "HTTP_INSECURE", brand: null };
    }
    return null;
  }

  const rules = Object.freeze({ classify });
  globalThis.AINavigationRules = rules;
  if (typeof module === "object" && module.exports) module.exports = rules;
})();
