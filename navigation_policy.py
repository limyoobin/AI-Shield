"""Offline classification of a Firefox navigation's scheme and authority."""
import ipaddress
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

import idna


def _read_policy():
    # The extension needs its policy synchronously at document_start. Read its
    # explicitly delimited JSON literal so neither runtime needs a network fetch.
    rules = Path(__file__).with_name("extension") / "navigation_rules.js"
    source = rules.read_text(encoding="utf-8")
    return json.loads(source.split("/* NAV_POLICY_JSON_BEGIN */", 1)[1].split("/* NAV_POLICY_JSON_END */", 1)[0])


_POLICY = _read_policy()
_BRANDS = _POLICY["brands"]
BRAND_LABELS = frozenset(brand["name"] for brand in _BRANDS)
_ACTIONS = frozenset(_POLICY["actions"])


def _build_labels():
    labels = {}
    for brand in _BRANDS:
        for alias in brand["names"]:
            labels[alias] = (brand["name"], False)
            if re.fullmatch(r"[a-z]+", alias):
                for index, char in enumerate(alias):
                    glyph = _POLICY["confusables"].get(char)
                    if glyph:
                        labels[alias[:index] + glyph + alias[index + 1:]] = (brand["name"], False)
            for action in _ACTIONS:
                for spelling in (alias + action, action + alias, alias + "-" + action, action + "-" + alias):
                    labels[spelling] = (brand["name"], True)
    return labels


_LABELS = _build_labels()


def _official_brand(host):
    return next((b["name"] for b in _BRANDS for site in b["sites"]
                 if host == site or host.endswith("." + site)), None)


def _brand_claim(host):
    if _official_brand(host):
        return None
    dotted = "." + host + "."
    for brand in _BRANDS:
        if any("." + site + "." in dotted for site in brand["sites"]):
            return brand["name"]
    words = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                words.append(idna.decode(label))
            except idna.IDNAError:
                continue
        else:
            words.append(label)
            if "-" in label:
                words.extend(label.split("-"))
    has_action = any(word in _ACTIONS for word in words)
    for word in words:
        hit = _LABELS.get(word)
        if hit and (hit[1] or has_action):
            return hit[0]
        if has_action and re.fullmatch(r"[a-z0-9]{4,22}", word):
            normalized = word.translate(str.maketrans("034", "oea"))
            if normalized in _LABELS:
                return _LABELS[normalized][0]
            for match in re.finditer(r"([a-z])\1", normalized):
                spelling = normalized[:match.start()] + normalized[match.start() + 1:]
                if spelling in _LABELS:
                    return _LABELS[spelling][0]
    return None


def _local_host(host):
    if (host.endswith((".localhost", ".local", ".home.arpa")) or "." not in host and ":" not in host):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        return ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.packed[0] in (0xfc, 0xfd)
    a, b = ip.packed[:2]
    return a in (0, 10, 127) or a == 172 and 16 <= b <= 31 or (a, b) in ((192, 168), (169, 254))


def _origin_parts(origin):
    if not isinstance(origin, str) or not origin or len(origin) > 8192:
        return None
    try:
        url = urlsplit(origin)
        if url.scheme not in {"http", "https"} or url.path not in {"", "/"} or url.query or url.fragment:
            return None
        host = (url.hostname or "").rstrip(".").lower()
        if not host or "\\" in url.netloc:
            return None
        # Accessing port validates it. Firefox supplies a browser-normalized authority.
        port = url.port
        if ":" not in host and not host.isascii():
            # UTS #46 also maps ideographic/full-width separators to ASCII dots.
            # Remove the DNS root marker after mapping, as in our browser rule.
            host = idna.encode(host, uts46=True).decode("ascii").rstrip(".")
        return url.scheme, host, port, bool(url.username or url.password)
    except (ValueError, idna.IDNAError):
        return None


def official_redirect_brand(origin):
    """Identify a canonical, standard-port origin solely for matching redirect visits."""
    parts = _origin_parts(origin)
    if not parts:
        return None
    scheme, host, port, userinfo = parts
    if userinfo or port not in {None, 80 if scheme == "http" else 443}:
        return None
    return _official_brand(host)


def classify_navigation(origin):
    """Accept only scheme + authority. Returns fixed UI codes without retaining input."""
    parts = _origin_parts(origin)
    if not parts:
        return None
    scheme, host, _, userinfo = parts
    if userinfo:
        return {"level": "high", "code": "URL_USERINFO", "brand": None}
    brand = _brand_claim(host)
    if brand:
        return {"level": "high", "code": "BRAND_IMPERSONATION", "brand": brand}
    if scheme == "http" and not _local_host(host):
        return {"level": "caution", "code": "HTTP_INSECURE", "brand": None}
    return None
