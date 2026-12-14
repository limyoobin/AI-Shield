"""Bounded, offline extraction of WordprocessingML stories for plain-text inspection."""
import posixpath
import re
import struct
import zipfile
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from ai_shield.files.document_package import (
    MAX_DEPTH,
    PackageBudget,
    PackageHold,
    check,
    read_document_xml,
    read_document_zip,
    safe_part_name,
)
from ai_shield.shared import MAX_FILE_BYTES, make_finding

WORD_EXTENSIONS = {".doc", ".docx", ".docm"}
_CFB = bytes.fromhex("d0cf11e0a1b11ae1")
_CT = "{http://schemas.openxmlformats.org/package/2006/content-types}"
_PR = "{http://schemas.openxmlformats.org/package/2006/relationships}"
_R = {"http://schemas.openxmlformats.org/officeDocument/2006/relationships",
      "http://purl.oclc.org/ooxml/officeDocument/relationships"}
_W = {"http://schemas.openxmlformats.org/wordprocessingml/2006/main",
      "http://purl.oclc.org/ooxml/wordprocessingml/main"}
_HIDE_TAGS = {"{" + ns + "}" + flag for ns in _W for flag in ("vanish", "webHidden")}
_PREFIX = "application/vnd.openxmlformats-officedocument.wordprocessingml."
_STORIES = {"document.main": ("document", "officeDocument"), "header": ("hdr", "header"),
            "footer": ("ftr", "footer"), "comments": ("comments", "comments"),
            "footnotes": ("footnotes", "footnotes"), "endnotes": ("endnotes", "endnotes")}
_STORY_TYPES = {_PREFIX + mime + "+xml": names for mime, names in _STORIES.items()}
_MEDIA = {".png", ".jpeg", ".jpg", ".gif", ".tif", ".tiff", ".bmp", ".webp", ".emf", ".wmf", ".svg"}
_MESSAGES = {
    "LEGACY_DOCUMENT": "구형 Word DOC의 본문을 검사할 수 없습니다. 열람 권한이 있다면 DOCX 사본으로 검사하세요.",
    "MACRO_CONTAINER": "매크로를 담을 수 있는 Word 형식입니다. 매크로 없는 DOCX 사본으로 검사하세요.",
    "PROTECTED_DOCUMENT": "보호된 문서이거나 일반 DOCX 본문을 읽을 수 없는 복합 문서입니다.",
    "FORMAT_MISMATCH": "Word 확장자와 내부 형식 또는 주 문서의 형식 선언이 일치하지 않습니다.",
    "RESOURCE_LIMIT": "압축 해제량이나 문서 구조가 검사 한도를 넘습니다.",
    "INPUT_LIMIT": "문서 크기가 검사 한도를 넘습니다.",
    "TEXT_LIMIT": "추출할 본문이 텍스트 검사 한도를 넘습니다.",
    "NO_TEXT": "검사 가능한 Word 본문을 찾을 수 없습니다.",
    "PACKAGE_INDEX": "Word 문서의 본문, 형식 선언 또는 부품 간 연결을 일관되게 확인할 수 없습니다.",
    "CONTAINER_INVALID": "Word 컨테이너의 구조나 압축 항목을 검증하지 못했습니다.",
    "UNSAFE_ARCHIVE_PATH": "압축 문서 안에 중복되거나 모호한 경로가 있습니다.",
    "INVALID_XML": "Word 내부 XML을 읽을 수 없습니다.",
    "UNSAFE_XML": "Word 내부 XML에 허용하지 않는 문서 유형·개체 선언이 있습니다.",
    "PARSER_UNAVAILABLE": "로컬 XML 검사기를 사용할 수 없습니다.",
    "ACTIVE_CONTENT": "매크로 또는 실행 가능한 문서 구성요소가 있습니다.",
    "EXTERNAL_REFERENCE": "외부 위치를 가리키는 문서 연결이 있어 대상을 확인해야 합니다.",
    "EMBEDDED_OBJECT": "문서에 첨부 개체 또는 확인할 수 없는 바이너리가 있습니다.",
    "EMBEDDED_MEDIA": "Word에 삽입된 그림의 글자와 QR은 검사하지 못해 검토가 필요합니다.",
    "UNSUPPORTED_FEATURE": "숨은 내용, 변경 추적, 필드 또는 미지원 문서 기능의 표시 결과를 확인할 수 없습니다.",
    "COMMENT_REVIEW": "Word 메모에서 확인할 항목이 발견됐습니다.",
    "HIDDEN_TEXT": "Word의 일반 보기 또는 웹 보기에서 숨기는 글자가 있습니다. 인용된 구절의 내용과 작성 의도를 확인하세요.",
}


def word_hold_message(reason_codes):
    return next((_MESSAGES[code[5:]] for code in reason_codes
                 if code.startswith("WORD_") and code[5:] in _MESSAGES), None)


def _finding(code, status):
    return make_finding("WORD_" + code, "document_structure", "HIGH" if status == "BLOCK" else "MEDIUM",
                        {"kind": "file"}, _MESSAGES[code])


def _types(root, members):
    check(root.tag == _CT + "Types", "PACKAGE_INDEX")
    defaults, overrides = {}, {}
    for item in root:
        mime = item.get("ContentType", "").lower()
        check(mime and not len(item), "PACKAGE_INDEX")
        check("macroenabled" not in mime and "vbaproject" not in mime and "activex" not in mime, "ACTIVE_CONTENT", "BLOCK")
        if item.tag == _CT + "Default":
            ext = item.get("Extension", "").casefold()
            check(ext and ext not in defaults, "PACKAGE_INDEX")
            defaults[ext] = mime
        else:
            name = item.get("PartName", "")
            check(item.tag == _CT + "Override" and name.startswith("/"), "PACKAGE_INDEX")
            key = safe_part_name(name[1:])
            check(key in members and key not in overrides, "PACKAGE_INDEX")
            overrides[key] = mime
    result = {}
    for key in members:
        if key == "[content_types].xml":
            continue
        result[key] = overrides.get(key, defaults.get(key.rsplit(".", 1)[-1], ""))
        check(bool(result[key]), "PACKAGE_INDEX")
    return result


def _relationships(xmls, members):
    edges = {}
    for name, root in xmls.items():
        if not name.endswith(".rels"):
            continue
        if name == "_rels/.rels":
            owner = ""
        else:
            parent, base = posixpath.split(name)
            check(posixpath.basename(parent) == "_rels", "PACKAGE_INDEX")
            owner = posixpath.join(posixpath.dirname(parent), base[:-5])
            check(owner in members, "PACKAGE_INDEX")
        check(root.tag == _PR + "Relationships", "PACKAGE_INDEX")
        by_id = {}
        for item in root:
            rid, rel = item.get("Id"), item.get("Type", "")
            check(item.tag == _PR + "Relationship" and rid and rid not in by_id and rel, "PACKAGE_INDEX")
            check(item.get("TargetMode", "Internal").casefold() == "internal", "EXTERNAL_REFERENCE")
            target = item.get("Target", "")
            url = urlsplit(target)
            check(target and not (url.scheme or url.netloc or url.query or url.fragment or "\\" in target
                                  or "%" in target or target.startswith("//")), "EXTERNAL_REFERENCE")
            base = "" if target.startswith("/") else posixpath.dirname(owner)
            path = safe_part_name(posixpath.normpath(posixpath.join(base, target.lstrip("/"))))
            check(path in members, "PACKAGE_INDEX")
            by_id[rid] = rel, path
        edges[owner] = by_id
    return edges


def _one(node, tag):
    children = node.findall(tag) if node is not None else []
    check(len(children) <= 1, "INVALID_XML")
    return children[0] if children else None


def _on_off(value):
    check(value in {"true", "1", "on", "false", "0", "off"}, "INVALID_XML")
    return value in {"true", "1", "on"}


def _visibility_flags(properties, w):
    flags = []
    for name in ("vanish", "webHidden"):
        flag = _one(properties, w + name)
        flags.append(None if flag is None else _on_off(flag.get(w + "val", "true")))
    return tuple(flags)


def _reference(properties, w, tag):
    node = _one(properties, w + tag)
    return node.get(w + "val") if node is not None else None


class _WordVisibility:
    """Resolve only the two visibility properties needed to locate hidden words."""

    def __init__(self, styles):
        self.base = False, False
        self.defaults, self.styles, self.cache = {}, {}, {}
        if styles is None:
            return
        check(styles.tag in {"{" + ns + "}styles" for ns in _W}, "INVALID_XML")
        w = styles.tag[:-len("styles")]
        defaults = styles.find(w + "docDefaults/" + w + "rPrDefault/" + w + "rPr")
        self.base = tuple(bool(flag) for flag in _visibility_flags(defaults, w))
        handled = {defaults}
        for node in styles.findall(w + "style"):
            kind, key = node.get(w + "type"), node.get(w + "styleId")
            if kind not in {"paragraph", "character"}:
                continue
            check(key and (kind, key) not in self.styles, "INVALID_XML")
            if _on_off(node.get(w + "default", "false")):
                self.defaults[kind] = key
            props = _one(node, w + "rPr")
            handled.add(props)
            self.styles[kind, key] = _reference(node, w, "basedOn"), _visibility_flags(props, w)
        # Conditional table, numbering or other visibility rules cannot be
        # attributed to particular characters by this plain-text reader.
        flags = {w + "vanish", w + "webHidden"}
        for node in styles.iter():
            if any(child.tag in flags for child in node):
                check(node in handled, "UNSUPPORTED_FEATURE")

    def styled(self, kind, key, previous):
        if key is None or (kind, key) not in self.styles:
            key = self.defaults.get(kind)
        path = []
        while (kind, key) in self.styles and (kind, key) not in self.cache:
            check(key not in path and len(path) < MAX_DEPTH, "UNSUPPORTED_FEATURE")
            path.append(key)
            key = self.styles[kind, key][0]
        # In a style, enabled vanish toggles the inherited value. webHidden
        # is an ordinary on/off property. Direct run properties override both.
        flips, web = self.cache.get((kind, key), (False, None))
        for key in reversed(path):
            vanish, setting = self.styles[kind, key][1]
            flips ^= bool(vanish)
            if setting is not None:
                web = setting
            self.cache[kind, key] = flips, web
        return previous[0] ^ flips, previous[1] if web is None else web

    def hidden(self, paragraph, character, direct):
        level = self.styled("paragraph", paragraph, self.base)
        level = self.styled("character", character, level)
        return any(old if setting is None else setting for old, setting in zip(level, direct))


def _story_text(root, namespace, budget, styles):
    # Text runs split by styling concatenate, while paragraph, tab and line
    # boundaries retain the offsets used later for evidence and DLP.
    w = "{" + namespace + "}"
    pieces, hidden_ranges = [], []
    offset = 0
    stack = [(root, False, None, None, False)]
    while stack:
        node, closing, parent, paragraph, hidden = stack.pop()
        value = ""
        if closing:
            if node.tag == w + "p":
                value = "\n"
        else:
            check(not node.tail or not node.tail.strip(), "INVALID_XML")
            if node.tag in {w + "p", w + "r", w + "rPr", w + "vanish", w + "webHidden"}:
                check(not (node.text and node.text.strip()), "UNSUPPORTED_FEATURE")
            if node.tag == w + "p":
                ppr = _one(node, w + "pPr")
                paragraph = _reference(ppr, w, "pStyle")
                hidden = False
            elif node.tag == w + "r":
                props = _one(node, w + "rPr")
                character = _reference(props, w, "rStyle")
                direct = _visibility_flags(props, w)
                hidden = any(style.hidden(paragraph, character, direct) for style in styles)
            elif node.tag == w + "rPr":
                if any(child.tag in {w + "vanish", w + "webHidden"} for child in node):
                    # A paragraph mark can itself be hidden without hiding its words.
                    check(parent in {w + "r", w + "pPr"}, "UNSUPPORTED_FEATURE")
            elif node.tag in {w + "vanish", w + "webHidden"}:
                check(parent == w + "rPr" and not len(node), "UNSUPPORTED_FEATURE")
                _on_off(node.get(w + "val", "true"))
            elif node.tag == w + "t":
                check(not len(node), "INVALID_XML")
                value = node.text or ""
            elif node.tag in {w + "br", w + "cr", w + "tab", w + "noBreakHyphen", w + "softHyphen"}:
                value = {w + "br": "\n", w + "cr": "\n", w + "tab": "\t",
                         w + "noBreakHyphen": "‑", w + "softHyphen": "\u00ad"}[node.tag]
            elif node.tag in {w + "del", w + "ins", w + "delText", w + "moveFrom", w + "moveTo",
                              w + "dataBinding", w + "subDoc", w + "sym", w + "altChunk"}:
                raise PackageHold("UNSUPPORTED_FEATURE")
            elif node.tag in {w + "fldSimple", w + "instrText"}:
                code = node.get(w + "instr", "") if node.tag == w + "fldSimple" else (node.text or "")
                check(re.fullmatch(r"\s*(?:PAGE|NUMPAGES|SECTIONPAGES)(?:\s+\\\*\s+MERGEFORMAT)?\s*", code, re.I),
                      "UNSUPPORTED_FEATURE")
            elif node.tag.rsplit("}", 1)[-1] in {"AlternateContent", "oMath", "oMathPara", "oleObject", "object"}:
                raise PackageHold("UNSUPPORTED_FEATURE")
            elif node.text and node.text.strip():
                raise PackageHold("UNSUPPORTED_FEATURE")
            stack.append((node, True, parent, paragraph, hidden))
            stack.extend((child, False, node.tag, paragraph, hidden) for child in reversed(node))
        if value:
            budget.text(value)
            pieces.append(value)
            end = offset + len(value)
            if hidden:
                if hidden_ranges and hidden_ranges[-1][1] == offset:
                    hidden_ranges[-1] = hidden_ranges[-1][0], end
                else:
                    hidden_ranges.append((offset, end))
            offset = end
    raw = "".join(pieces)
    text = raw.strip("\n")
    shift = len(raw) - len(raw.lstrip("\n"))
    spans = [(max(start - shift, 0), min(end - shift, len(text))) for start, end in hidden_ranges]
    return text, [(start, end) for start, end in spans if start < end and text[start:end].strip()]


def _read(data, budget):
    members, count = read_document_zip(data, budget, require_contiguous=True)
    check("[content_types].xml" in members and "_rels/.rels" in members, "FORMAT_MISMATCH", "BLOCK")
    xmls = {}
    embedded_media = False
    for key, raw in members.items():
        suffix = PurePosixPath(key).suffix
        check("vbaproject" not in key and "/activex/" not in key
              and suffix not in {".exe", ".dll", ".js", ".vbs", ".cmd", ".bat", ".ps1", ".hta"}, "ACTIVE_CONTENT", "BLOCK")
        check("/embeddings/" not in key, "EMBEDDED_OBJECT")
        if key.startswith(("word/charts/", "word/diagrams/", "word/drawings/", "word/ink/")):
            # Graphic parts can display their own text outside the Word story.
            embedded_media = True
            if suffix == ".xml" or key.endswith(".rels"):
                xmls[key] = read_document_xml(raw, budget)
            else:
                check(suffix in _MEDIA, "EMBEDDED_OBJECT")
        elif key.startswith("word/media/") and suffix in _MEDIA:
            embedded_media = True
        elif key.startswith("docprops/thumbnail.") and suffix in {".jpeg", ".jpg", ".png", ".wmf"}:
            continue
        elif key.endswith((".xml", ".rels")):
            xmls[key] = read_document_xml(raw, budget)
        else:
            raise PackageHold("EMBEDDED_OBJECT")
    types = _types(xmls["[content_types].xml"], members)
    embedded_media |= any("drawingml.chart" in mime or "drawingml.diagram" in mime
                          or mime.startswith("image/") and not key.startswith("docprops/thumbnail.")
                          for key, mime in types.items())
    edges = _relationships(xmls, members)
    roles = {path: _STORY_TYPES[mime] for path, mime in types.items() if mime in _STORY_TYPES}
    main_parts = [path for path, (tag, _) in roles.items() if tag == "document"]
    check(len(main_parts) == 1, "FORMAT_MISMATCH", "BLOCK")
    main = main_parts[0]
    root_targets = [dest for rel, dest in edges.get("", {}).values()
                    if rel in {ns + "/officeDocument" for ns in _R}]
    check(root_targets == [main], "PACKAGE_INDEX")
    for path, (_, relation) in roles.items():
        owner = "" if path == main else main
        check(any(t in {ns + "/" + relation for ns in _R} and dest == path
                  for t, dest in edges.get(owner, {}).values()), "PACKAGE_INDEX")
    styles_keys, styles = set(), []
    for relations, mime in (({ns + "/styles" for ns in _R}, _PREFIX + "styles+xml"),
                            ({"http://schemas.microsoft.com/office/2007/relationships/stylesWithEffects"},
                             "application/vnd.ms-word.styleswitheffects+xml")):
        targets = [dest for rel, dest in edges.get(main, {}).values() if rel in relations]
        check(len(targets) <= 1, "PACKAGE_INDEX")
        for key in targets:
            check(key in xmls and types[key] == mime, "PACKAGE_INDEX")
            styles_keys.add(key)
            styles.append(_WordVisibility(xmls[key]))
    if not styles:
        styles.append(_WordVisibility(None))
    documents = []
    comments = []
    offsets = {"body": 0, "comments": 0}
    hidden_ranges = {"body": [], "comments": []}
    for key in [main] + sorted(p for p in roles if p != main):
        root = xmls.get(key)
        expected = roles[key][0]
        check(root is not None and root.tag in {"{" + ns + "}" + expected for ns in _W}, "INVALID_XML")
        namespace = root.tag[1:root.tag.index("}")]
        if expected == "document":
            bodies = root.findall("{" + namespace + "}body")
            check(len(bodies) == 1, "INVALID_XML")
            root = bodies[0]
        for node in root.iter():
            for attr, rid in node.attrib.items():
                if attr.startswith(tuple("{" + ns + "}" for ns in _R)):
                    check(rid in edges.get(key, {}), "PACKAGE_INDEX")
        text, spans = _story_text(root, namespace, budget, styles)
        if text:
            budget.text("\n")
            source = "comments" if expected == "comments" else "body"
            base = offsets[source]
            hidden_ranges[source].extend((base + start, base + end) for start, end in spans)
            offsets[source] += len(text) + 1
            (comments if source == "comments" else documents).append(text)
    for key, root in xmls.items():
        if key in roles:
            continue
        for node in root.iter():
            check(node.tag not in {"{" + ns + "}t" for ns in _W}, "UNSUPPORTED_FEATURE")
            if key not in styles_keys and node.tag in _HIDE_TAGS:
                raise PackageHold("UNSUPPORTED_FEATURE")
            if node.tag in {"{" + ns + "}documentProtection" for ns in _W}:
                check(not any(k.endswith("}enforcement") and val.casefold() in {"1", "true", "on"}
                              for k, val in node.attrib.items()), "PROTECTED_DOCUMENT")
    text = "\n".join(documents)
    check(bool(text.strip()), "EMBEDDED_MEDIA" if embedded_media else "NO_TEXT")
    return text, "\n".join(comments), embedded_media, hidden_ranges, {"story_part_count": len(roles),
               "archive_entry_count": count, "xml_node_count": budget.nodes, "extracted_characters": len(text)}


def inspect_word(filename, data):
    ext = PurePosixPath(filename).suffix.lower()
    fmt = "cfb" if data.startswith(_CFB) else "zip" if data.startswith(b"PK\x03\x04") else "unknown"
    result = {"format": fmt, "text": None, "findings": [], "reason_codes": [],
              "limitations": ["Word 문서에서는 검사·정제한 TXT만 전달합니다. 메모는 별도로 검사하며 TXT에서 제외합니다.",
                              "머리글·바닥글·각주·미주는 본문 뒤에 이어서 읽습니다. 일반·웹 보기의 숨김 글씨 서식을 확인합니다. 페이지 배치와 미리보기 그림은 검사 범위 밖입니다."],
              "details": {"text_only": True, "original_file_available": False, "parser": "bounded-word-2"}}
    try:
        check(0 < len(data) <= MAX_FILE_BYTES, "INPUT_LIMIT")
        check(ext != ".doc", "LEGACY_DOCUMENT")
        check(ext != ".docm", "MACRO_CONTAINER")
        check(fmt != "cfb", "PROTECTED_DOCUMENT")
        text, comments, media, hidden_ranges, details = _read(data, PackageBudget())
        hidden_count = sum(map(len, hidden_ranges.values()))
        result.update(format="docx", status="EXTRACTED", text=text, comment_text=comments, hidden_ranges=hidden_ranges,
                      incomplete=media or bool(hidden_count))
        result["details"].update(details)
        if hidden_count:
            result["details"]["hidden_range_count"] = hidden_count
            result["reason_codes"].append("WORD_HIDDEN_TEXT")
            for source, spans in hidden_ranges.items():
                for start, end in spans[:8]:
                    location = {"kind": "text", "start": start, "end": end}
                    if source == "comments":
                        location["source_field"] = "word_comments"
                    result["findings"].append(make_finding("WORD_HIDDEN_TEXT", "document_structure", "MEDIUM", location,
                                                          _MESSAGES["HIDDEN_TEXT"]))
        if media:
            result["reason_codes"].append("WORD_EMBEDDED_MEDIA")
            result["findings"].append(_finding("EMBEDDED_MEDIA", "REVIEW"))
        return result
    except PackageHold as exc:
        code, status = exc.code, exc.status
    except (zipfile.BadZipFile, EOFError, OSError, ValueError, KeyError, IndexError, struct.error, OverflowError, RecursionError):
        code, status = "CONTAINER_INVALID", "REVIEW"
    result.update(status=status, reason_codes=["WORD_" + code], findings=[_finding(code, status)])
    return result
