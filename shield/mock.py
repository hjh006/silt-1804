"""Closed mock: only a deterministic list of placeholders can leave the adapter."""

import re

SLOT = re.compile(r"〔(?:姓名|手机号|身份证号?|银行卡号?|详细地址|地址)_[1-9][0-9]*〕")


def local_completion(slots, *, base_url="mock://local", model="synthetic"):
    if base_url != "mock://local" or model != "synthetic":
        raise ValueError("local mock only")
    if not isinstance(slots, list) or not 1 <= len(slots) <= 128:
        raise ValueError("provide a list of placeholders")
    if any(not isinstance(s, str) or not SLOT.fullmatch(s) for s in slots):
        raise ValueError("free text not accepted")
    return {"model": model, "choices": [{"message": {"role": "assistant", "content": " ".join(slots)}}]}
