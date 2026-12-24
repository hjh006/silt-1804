"""SDK contract tests. Only artificial identities and ephemeral stand-ins."""

import json
import unittest
from pathlib import Path
from unittest.mock import Mock

from sdk import mask, redact, restore


class Contract(unittest.TestCase):
    def setUp(self):
        self.records = {}

    def seal(self, kind, raw):
        key = f"ref-{len(self.records) + 1}"
        self.records[key] = (kind, raw)
        return key

    def reveal(self, ref):
        return self.records[ref][1]

    def test_only_opaque_mapping_and_reuse(self):
        source = "姓名：王弧零，手机：107-0000-0000。请联系王弧零。"
        clean, mapping = redact(source, self.seal)
        self.assertEqual(clean, "姓名：〔姓名_1〕，手机：〔手机号_1〕。请联系〔姓名_1〕。")
        self.assertEqual(mapping, {"〔姓名_1〕": "ref-1", "〔手机号_1〕": "ref-2"})
        reveal = Mock(side_effect=self.reveal)
        self.assertEqual(restore(clean, mapping, reveal), source)
        self.assertEqual(reveal.call_count, 2)

    def test_normalization_preserves_original(self):
        source = "📦 姓名：王 弧 零，电话：＋８６ １０９－３１４１－５９２６。"
        clean, mapping = redact(source, self.seal)
        self.assertEqual(clean, "📦 姓名：〔姓名_1〕，电话：〔手机号_1〕。")
        self.assertEqual(restore(clean, mapping, self.reveal), source)

    def test_id_bank_and_address_boundaries(self):
        text = "身份证号码：000456-19991231-0082；银行卡号：0000 0019 9912 3100 82，住在星幺市虚轴区幻路三号。"
        clean, links = redact(text, self.seal)
        self.assertEqual(
            clean, "身份证号码：〔身份证号_1〕；银行卡号：〔银行卡号_1〕，住在〔详细地址_1〕。"
        )
        self.assertEqual(restore(clean, links, self.reveal), text)

    def test_two_phones_with_horizontal_separator(self):
        clean, links = redact("10700000000 109-3141-5926", self.seal)
        self.assertEqual(clean, "〔手机号_1〕 〔手机号_2〕")
        self.assertEqual(len(links), 2)

    def test_chinese_and_foreign(self):
        text = "您好，我是黎弧柒现居星幺市未区微路3号；外文名：Ojé Xavun；联系人：弧朔 · 星幺。"
        clean, mapping = redact(text, self.seal)
        self.assertEqual(
            clean, "您好，我是〔姓名_1〕现居〔详细地址_1〕；外文名：〔姓名_2〕；联系人：〔姓名_3〕。"
        )
        self.assertEqual(restore(clean, mapping, self.reveal), text)

    def test_roles_and_empty_fields(self):
        for text in [
            "",
            "我是招聘专员，姓名：待填。",
            "联系方式已隐去，收件人：暂无。",
            "工单号：10900000000",
        ]:
            self.assertEqual(redact(text, self.seal), (text, {}))

    def test_reserved_characters_before_sealing(self):
        cb = Mock()
        for text in ("姓名王弧零〔姓名_1〕", "〔", "〕", "〔未知_1〕"):
            with self.assertRaises(ValueError):
                redact(text, cb)
        cb.assert_not_called()

    def test_reject_unknown_or_extra_slots_before_resolution(self):
        reveal = Mock()
        for text, mapping in [
            ("〔姓名_1〕", {}),
            ("", {"〔姓名_1〕": "a"}),
            ("〔姓名_2〕", {"〔姓名_1〕": "a"}),
            ("〔未知_1〕", {"〔未知_1〕": "a"}),
            ("〔姓名_0〕", {"〔姓名_0〕": "a"}),
            ("〔姓名_1〕〕", {"〔姓名_1〕": "a"}),
            ("〔姓名_1〕〔姓名_2〕", {"〔姓名_1〕": "a", "〔姓名_2〕": "a"}),
            ("〔姓名_1〕", {"〔姓名_1〕": " "}),
        ]:
            with self.assertRaises(ValueError):
                restore(text, mapping, reveal)
        reveal.assert_not_called()

    def test_invalid_token_and_collision_rejected(self):
        for invalid in (None, "", "  ", "王弧零", "raw:王弧零", "〔姓名_1〕"):
            with self.assertRaises(ValueError):
                redact("姓名：王弧零", lambda k, v, result=invalid: result)
        with self.assertRaises(ValueError):
            redact("姓名：王弧零；电话：10511111111", lambda k, v: "same")

    def test_access_error_propagates(self):
        def denied(_):
            raise PermissionError("denied")

        with self.assertRaises(PermissionError):
            restore("〔姓名_1〕", {"〔姓名_1〕": "ref-1"}, denied)
        with self.assertRaises(ValueError):
            restore("〔姓名_1〕", {"〔姓名_1〕": "ref-1"}, lambda _: "〔姓名_2〕")

    def test_limit_and_type(self):
        with self.assertRaises(ValueError):
            redact("空" * 131073, self.seal)
        with self.assertRaises(ValueError):
            redact("地址：" + "枢" * 130 + "路4号", self.seal)
        with self.assertRaises(TypeError):
            redact(None, self.seal)

    def test_mask_defaults(self):
        self.assertEqual(mask("name", "王弧零"), "王**")
        self.assertEqual(mask("phone", "107-1234-8000"), "107****8000")
        self.assertEqual(mask("phone", "123"), "******")
        self.assertEqual(mask("address", "弧零市幻路1号"), "******")
        self.assertEqual(mask("bank_card", "0000 0000 3141 5926"), "************5926")
        self.assertEqual(mask("id_card", "00012320010304017X"), "000***********017X")
        with self.assertRaises(ValueError):
            mask("unknown", "a")

    def test_synthetic_identifiers_only(self):
        import re

        corpus = Path(__file__).with_name("synthetic.jsonl")
        for line in corpus.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            for ent in row["spans"]:
                value = row["text"][ent["start"] : ent["end"]]
                digits = "".join(str(int(ch)) for ch in value if ch.isdecimal())
                if ent["kind"] == "phone":
                    self.assertIsNotNone(re.fullmatch(r"(?:86|0086)?1[01][0-9]{9}", digits))
                elif ent["kind"] == "id_card":
                    self.assertTrue(digits.startswith("00"))
                elif ent["kind"] == "bank_card":
                    self.assertTrue(digits.startswith("0000"))


if __name__ == "__main__":
    unittest.main()
