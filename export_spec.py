import json
from pathlib import Path
from tempfile import TemporaryDirectory

from shield.api import make_app
from shield.storage import Store

with TemporaryDirectory() as d:
    st = Store(d)
    spec = make_app(st).openapi()
    st.close()
Path(__file__).with_name("docs").joinpath("openapi.json").write_text(
    json.dumps(spec, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf8"
)
