"""Start a temporary offline console for Chromium QA."""

from pathlib import Path
from tempfile import TemporaryDirectory

from clouddrift.console import serve
from clouddrift.demo import demo
from clouddrift.storage import Store

root = Path(__file__).resolve().parents[2]
scratch = root / ".clouddrift"
scratch.mkdir(exist_ok=True)
with TemporaryDirectory(prefix="browser-fixtures-", dir=scratch) as data:
    store = Store(Path(data), "fixture")
    demo(store)
    serve(Path(data), "fixture", None, 8771, root / "web/dist")
