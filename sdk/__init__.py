"""Offline, rule-based redaction. The host owns authorization and token storage."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from typing import NamedTuple

__all__ = ["mask", "redact", "restore"]
_LABEL = {
    "phone": "手机号",
    "id_card": "身份证号",
    "bank_card": "银行卡号",
    "address": "详细地址",
    "name": "姓名",
}
_SLOT = re.compile(r"〔(" + "|".join(_LABEL.values()) + r")_([1-9][0-9]{0,6})〕")
_FOLD = str.maketrans("０１２３４５６７８９Ｘｘ＋－‐‑‒–—−　\u00a0", "0123456789Xx+-------  ")
# Fold one code point to one code point to preserve offsets for seal/restore.
_FOLD.update(str.maketrans("\u2009\u202f＝｜", "  =|"))
_SEP = r"[ \t-]{0,3}"
_PHONE = rf"(?:(?:\+?86|0086){_SEP})?1(?:{_SEP}[0-9]){{10}}"
# Prefer a complete phone followed by a second long identifier over a card-like prefix.
_NUMBER = re.compile(
    rf"(?<![0-9])(?:{_PHONE}(?=[ \t]+[0-9](?:{_SEP}[0-9]){{10}})|"
    rf"[0-9](?:{_SEP}[0-9]){{16}}{_SEP}[Xx]|"
    rf"[0-9](?:{_SEP}[0-9]){{14,18}}|{_PHONE})(?![0-9])"
)
_CARD_CUE = re.compile(
    r"(?:银行卡|卡号|储蓄卡|借记卡|信用卡|收款卡|bank card|card number)[\s:#：=是为]*$", re.IGNORECASE
)
_ID_CUE = re.compile(r"(?:身份证|证件|身份号码|ID card)(?:号(?:码)?)?[\s:#：=是为]*$", re.IGNORECASE)
_OTHER_CUE = re.compile(
    r"(?:(?:订单|工单|批次|运单|快递|流水|货架|商品|产品|设备|版本|合同)(?:号|编号|编码|序号)?|参考(?:编号|编码))[\s#:：=是为]*$"
)
_FILL = r"[ \t]*(?:(?:是|叫|为|[:：=])[ \t]*){0,2}"
_ADDRESS_CUE = re.compile(
    r"(?:住址|地址|住在|居住于|现居(?:住地)?|我住|寄(?:送)?到|送到|寄至|送至|居住地|所在地|"
    r"面试地点|配送至|address\b|live at\b)" + _FILL,
    re.IGNORECASE,
)
_NAME_CUE = re.compile(
    r"(?:姓名|中文名|英文名|外文名|全名|名字|名叫|我叫|我是|本人叫|联系人|联络人|收货人|收件人|申请人|持卡人|应聘者|求职者|"
    r"候选人|负责人|报名人|骑手名|真实姓名|请联系|称呼|\bname\b(?:[ \t]+is\b)?|\bapplicant(?:[ \t]+name)?\b|"
    r"\bcontact(?:[ \t]+name)?\b|\bcall me\b|\bi am\b|\bi['’]m\b)" + _FILL,
    re.IGNORECASE,
)
_HAN = r"[\u3400-\u9fff]"
_LAT = r"[A-Za-zÀ-ÖØ-öø-ÿĀ-ž]"
_LAT_PART = rf"{_LAT}{{1,30}}(?:['’\-]{_LAT}{{1,30}}){{0,2}}"
_WESTERN = re.compile(rf"{_LAT_PART}(?:[ \t]{{1,3}}{_LAT_PART}){{0,4}}")
_TITLE = re.compile(rf"(?<!{_HAN})({_HAN}{{2,4}})(?:先生|女士|师傅|同学|老师)")
_COMPOUND = re.compile(rf"{_HAN}{{1,9}}(?:[ \t]?[·•][ \t]?{_HAN}{{1,9}}){{1,3}}")
_HAN_NAME = re.compile(rf"{_HAN}(?:[ \t]{{0,3}}{_HAN}){{1,3}}")
_OBJECT_NAME = re.compile(
    r"\b(?:file|product|project|device|folder|variable|column|field)[ \t]+$", re.IGNORECASE
)
_NOT_NAME = re.compile(
    r"(?:姓名|名字|待填|待定|待补|暂[无缺]|未[知填提确登]|保密|不便|不详|不填|不可见|不公开|无姓名|"
    r"已隐|已脱|请填|请输|必填|可选|可以|骑手|司机|外卖|学生|招聘专员|招聘人员|志愿者|配送员|报名|本人|应聘|客服|"
    r"电话|手机|方式|地址|为空|匿名|示例|同上|none\b|unknown\b|not\b|is\b|pending\b|n/a\b)",
    re.IGNORECASE,
)
_NAME_STOP = re.compile(
    r"先生|女士|师傅|老师|同学|的|想|来自|现在|现居|住|在|应聘|报名|电话|手机|"
    r"联系|证件|地址|身份证|银行卡|已|请|可以|号码|[ \t]+(?:tel|mobile|phone|address|is|at|works)\b",
    re.IGNORECASE,
)
_FIELD = re.compile(
    r"[\n\r，,。；;！!？?（）()|、\[\]【】]|手机|电话|联系(?:人|方式)|"
    r"身份证|银行卡|收件人|收货人|申请人|姓名|证件号|邮编|[ \t]+(?:phone|mobile|name|(?:contact|applicant)[ \t]+name)\b",
    re.IGNORECASE,
)
_ADDR_DETAIL = re.compile(
    r"(?:街道|巷|弄|路|街|村|小区|花园|园区|社区|大厦|公寓|广场|大道|栋|幢|楼|单元|座|室|号院|胡同|里弄|产业园|\b(?:st|street|rd|road|ave|avenue|lane|apt|block)\b)",
    re.IGNORECASE,
)
_ADDR_NUM = re.compile(r"[0-9零一二三四五六七八九十百〇甲乙丙丁]|[A-Z](?:座|楼|栋|区)")
_LOC_HEAD = re.compile(
    rf"(?:^|[\n\r，,。；;：:])\s*(?P<loc>{_HAN}{{1,8}}(?:省|市|区|县|镇|路|街|巷|村))"
)
_LIMIT = 131_072


class _Span(NamedTuple):
    start: int
    end: int
    kind: str


def _check_text(text: str) -> None:
    if not isinstance(text, str):
        raise TypeError("expected text")
    if len(text) > _LIMIT:
        raise ValueError("text exceeds SDK limit")


def _digits(value: str) -> str:
    return re.sub(r"[ \t+-]", "", value.translate(_FOLD)).upper()


def _numbers(text: str):
    for m in _NUMBER.finditer(text):
        raw = _digits(m[0])
        context = text[max(0, m.start() - 24) : m.start()]
        if _OTHER_CUE.search(context):
            continue
        if len(raw) in (11, 13, 15) and (len(raw) != 15 or raw.startswith("00861")):
            kind = "phone"
        elif len(raw) == 15:
            if not _ID_CUE.search(context):
                continue
            kind = "id_card"
        elif (
            len(raw) == 18
            and not _CARD_CUE.search(context)
            and (raw.endswith("X") or _ID_CUE.search(context) or raw[6:8] in {"18", "19", "20"})
        ):
            kind = "id_card"
        else:
            kind = "bank_card"
        yield _Span(m.start(), m.end(), kind)


def _hide(text: str, spans: list[_Span]) -> str:
    out = list(text)
    for start, end, _ in spans:
        out[start:end] = "\n" * (end - start)
    return "".join(out)


def _addresses(text: str):
    seen = -1
    starts = sorted(
        [(m.end(), True) for m in _ADDRESS_CUE.finditer(text)]
        + [
            (m.start("loc"), False)
            for m in _LOC_HEAD.finditer(text)
            if not _ADDRESS_CUE.search(m["loc"])
        ]
    )
    for start, labeled in starts:
        if start < seen:
            continue
        part = _FIELD.split(text[start : start + 129], maxsplit=1)[0].rstrip(" \t.")
        if len(part) > 128:
            raise ValueError("address segment exceeds SDK limit")
        if len(part) < 4 or not _ADDR_DETAIL.search(part):
            continue
        if not _ADDR_NUM.search(part) and (not labeled or not re.search(r"省|市|区|县|镇", part)):
            continue
        seen = start + len(part)
        yield _Span(start, seen, "address")


def _names(text: str):
    seen = -1
    for cue in _NAME_CUE.finditer(text):
        if cue[0][:4].lower() == "name" and _OBJECT_NAME.search(
            text[max(0, cue.start() - 24) : cue.start()]
        ):
            continue
        start = cue.end()
        if start < seen:
            continue
        part = text[start : start + 96]
        if _NOT_NAME.match(part):
            continue
        part = _NAME_STOP.split(part, maxsplit=1)[0].rstrip()
        name = _COMPOUND.match(part) or _WESTERN.match(part) or _HAN_NAME.match(part)
        if not name or len(name[0].strip()) < 2:
            continue
        if (
            len(part) > name.end()
            and re.match(r"[\u3400-\u9fff]", part[name.end()])
            and not _WESTERN.fullmatch(name[0])
        ):
            continue
        seen = start + name.end()
        yield _Span(start, seen, "name")


def _locate(text: str) -> list[_Span]:
    """Offsets are Python Unicode string indices, never UTF-8 byte offsets."""
    _check_text(text)
    norm = text.translate(_FOLD)
    found = list(_numbers(norm))
    found.extend(_addresses(_hide(norm, found)))
    found.extend(_names(_hide(norm, found)))
    found.extend(_Span(m.start(1), m.end(1), "name") for m in _TITLE.finditer(_hide(norm, found)))
    return sorted(found)


def redact(text: str, seal: Callable[[str, str], str]) -> tuple[str, dict[str, str]]:
    """Seal recognized values. Repeated identical (kind, raw text) reuse a slot."""
    _check_text(text)
    if "〔" in text or "〕" in text:
        raise ValueError("reserved placeholder delimiters")
    table: dict[str, str] = {}
    slots: dict[tuple[str, str], str] = {}
    used: set[str] = set()
    counts = dict.fromkeys(_LABEL, 0)
    chunks = []
    pos = 0
    for start, end, kind in _locate(text):
        raw = text[start:end]
        key = kind, raw
        if key not in slots:
            token = seal(kind, raw)
            if (
                not isinstance(token, str)
                or not token.strip()
                or token in used
                or "〔" in token
                or "〕" in token
                or raw in token
            ):
                raise ValueError("unsafe or duplicate token")
            counts[kind] += 1
            slot = f"〔{_LABEL[kind]}_{counts[kind]}〕"
            table[slot] = token
            slots[key] = slot
            used.add(token)
        chunks.extend((text[pos:start], slots[key]))
        pos = end
    chunks.append(text[pos:])
    output = "".join(chunks)
    _check_text(output)
    return output, table


def restore(text: str, mapping: Mapping[str, str], reveal: Callable[[str], str]) -> str:
    """Validate all slot names before resolving any token. Authorization is external."""
    _check_text(text)
    if not isinstance(mapping, Mapping):
        raise TypeError("expected mapping")
    table = dict(mapping)
    slots = list(dict.fromkeys(m[0] for m in _SLOT.finditer(text)))
    rest = _SLOT.sub("", text)
    if "〔" in rest or "〕" in rest or set(table) != set(slots):
        raise ValueError("placeholder mismatch")
    if any(not isinstance(t, str) or not t.strip() or "〔" in t or "〕" in t for t in table.values()):
        raise ValueError("invalid token")
    if len(set(table.values())) != len(table):
        raise ValueError("conflicting tokens")
    values: dict[str, str] = {}
    for slot in slots:
        value = reveal(table[slot])
        if not isinstance(value, str) or not value or "〔" in value or "〕" in value:
            raise ValueError("invalid revealed value")
        values[slot] = value
    return _SLOT.sub(lambda m: values[m[0]], text)


def mask(kind: str, value: str) -> str:
    """Conservative display only. Invalid sizes never fall back to plaintext."""
    _check_text(value)
    if kind not in _LABEL:
        raise ValueError("unsupported kind")
    if kind == "name":
        name = value.strip()
        return name[:1] + "*" * (len(name) - 1) if len(name) >= 2 else "*"
    if kind == "address":
        return "******"
    compact = _digits(value)
    if kind == "phone" and re.fullmatch(r"(?:86|0086)?1[0-9]{10}", compact):
        return compact[-11:-8] + "****" + compact[-4:]
    if kind == "id_card" and re.fullmatch(r"[0-9]{14}(?:[0-9]{3})?[0-9X]", compact):
        return compact[:3] + "*" * (len(compact) - 7) + compact[-4:]
    if kind == "bank_card" and re.fullmatch(r"[0-9]{16,19}", compact):
        return "*" * (len(compact) - 4) + compact[-4:]
    return "******"
