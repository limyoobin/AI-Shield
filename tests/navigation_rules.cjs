"use strict";
const assert = require("node:assert/strict");
const { classify } = require("../extension/navigation_rules.js");
const origins = require("./navigation_origin_cases.json");
const browserCases = [
  ["https://news.example.invalid/search?q=naver-login", null],
  ["https://news.example.invalid/news/naver.com/secure", null],
  ["https://news.example.invalid/#네이버-로그인", null],
  ["https://terms.example.invalid/private@host.example.invalid", null],
  ["https://learn.example.invalid/sso/login", null],
  ["https://example.invalid/notice?token=private@example.invalid", null],
  ["https://naver.example.invalid/LOGIN", "BRAND_IMPERSONATION", "네이버"],
  ["https://shinhan.example.invalid/login.html", "BRAND_IMPERSONATION", "신한은행"],
  ["https://하나은행.example.invalid/%EC%9D%B8%EC%A6%9D", "BRAND_IMPERSONATION", "하나은행"],
  ["https://www.naver.com/search/login?private=x", null],
  ["http://localhost:8502/?view=downloads", null],
  ["http://plain.example.invalid/path?name=test#section", "HTTP_INSECURE"],
  ["https://example.invalid/#https://naver-login.example.invalid", null],
  ["https://naver.example.invalid/%GG", null],
  ["https://redacted@neutral.example.invalid/?private=value", "URL_USERINFO"],
  ["https://neutral.example.invalid/?untrusted=" + "x".repeat(10000), null],
  ["", null], [null, null], [{}, null],
];
for (const [input, code, brand = null] of [...origins, ...browserCases]) {
  const expected = code ? { level: code === "HTTP_INSECURE" ? "caution" : "high", code, brand } : null;
  assert.deepEqual(classify(input), expected, String(input).slice(0, 100));
}
assert.strictEqual(globalThis.AINavigationRules.classify, classify);
console.log("navigation rules passed", origins.length + browserCases.length, "offline cases");
