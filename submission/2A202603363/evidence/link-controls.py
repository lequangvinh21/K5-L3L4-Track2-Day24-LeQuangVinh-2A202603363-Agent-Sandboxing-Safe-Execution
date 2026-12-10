from pathlib import Path
from tempfile import TemporaryDirectory
import os
import sys

directory = Path(sys.argv[1]).resolve()
with TemporaryDirectory(dir=directory) as name:
    root = Path(name)
    source = root / "fixture"
    source.write_text("start")
    for kind, make in (("symlink", os.symlink), ("hardlink", os.link)):
        alias = root / kind
        make(source, alias)
        with alias.open("a") as f:
            f.write(".")
        assert alias.samefile(source)
        print(kind, "allowed fixture:", source.read_text())
for line in Path("/proc/self/mountinfo").read_text().splitlines():
    fields = line.split()
    if fields[4] in ("/", str(directory), str(directory.parent), "/app", "/tmp"):
        print("mount", fields[0], fields[4], fields[5])
