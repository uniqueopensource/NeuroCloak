<div align="center">

<h1>NeuroCloak</h1>

**An experimental obfuscation toolkit for Python.**

It explores how misleading names and strings affect automated code review.

[Website](https://uniqueoss.com) · [Issues](https://github.com/uniqueopensource/NeuroCloak/issues)

[![GitHub stars](https://img.shields.io/github/stars/uniqueopensource/NeuroCloak?logo=github&label=stars&color=F5B301)](https://github.com/uniqueopensource/NeuroCloak/stargazers)
[![License](https://img.shields.io/badge/license-MIT-2EA44F)](LICENSE)

</div>

**Windows, macOS and Linux**

```sh
git clone https://github.com/uniqueopensource/NeuroCloak
cd NeuroCloak
```

This guide covers **read-only inspection**.

A glossary can mention `AWS_ACCESS_KEY_ID` without containing a key. The demo shows why a matching string needs context and how to check that the scan left the file unchanged.

<p align="center">
  <a href="https://github.com/uniqueopensource/NeuroCloak/raw/refs/heads/main/docs/NeuroCloak.mp4">
    <picture>
      <source media="(prefers-reduced-motion: reduce)" srcset="docs/poster.png">
      <img src="docs/preview.webp" width="760" alt="A Python example returns no matches. A glossary returns one string. Its SHA-256 checksum stays the same.">
    </picture>
  </a>
</p>

<p align="center">
  <a href="https://github.com/uniqueopensource/NeuroCloak/raw/refs/heads/main/docs/NeuroCloak.mp4"><strong>Download the video</strong></a> · 36 seconds · 1080p · On-screen captions
</p>

## Try the two examples

From the repository root, open Python 3.11 or newer with `python3 -q` or `py -q` on Windows. These inspection functions use only the standard library. Paste the following into the Python prompt.

```python
import sys
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, "src")
from neurocloak.binary_poison import scan_decoys

sample = Path("examples/sample_target.py")
glossary = Path("tests/fixtures/glossary.txt")

print(scan_decoys(sample))
before = sha256(glossary.read_bytes()).digest()
print(scan_decoys(glossary))
print("Contents unchanged:", before == sha256(glossary.read_bytes()).digest())
```

The [Python example](examples/sample_target.py) and [glossary](tests/fixtures/glossary.txt) produce the following output.

```text
{'symbols': [], 'strings': [], 'marker': False}
{'symbols': [], 'strings': ['AWS_ACCESS_KEY_ID'], 'marker': False}
Contents unchanged: True
```

## Read the result

| Field | What it tells you |
| --- | --- |
| `symbols` | Which names from the built-in list appear anywhere in the file. A name can occur in a comment. |
| `strings` | Which listed text patterns occur. Matches are case-sensitive and each pattern appears once, even if repeated. |
| `marker` | Whether either of the two NeuroCloak marker sequences appears in the bytes. This field is independent of the two lists. |

The [scanner](src/neurocloak/binary_poison.py) reads the entire file into memory. Use small, regular files. It does not run the input or determine what a program does. Empty lists and a false marker cannot establish that a file is safe.

The companion `detect_format` function checks the first few bytes for a header. Treat its result as a hint. For example, the two bytes `MZ` alone produce `PE` without validating an executable.

## Run the inspection tests

Run this command from the repository root in a terminal. On Windows, replace `python3` with `py`.

```sh
python3 -m unittest discover -s tests -p test_inspection.py -v
```

The [14 tests](tests/test_inspection.py) cover header hints, text and binary inputs, duplicate matches, missing files, and whether a scan runs or changes the input. This suite does not test source or binary transformations.

## License

[MIT](LICENSE) © 2026 NeuroCloak Authors

<!-- CONTRIBUTORS:START -->
<h2>Contributors <a href="https://github.com/uniqueopensource/NeuroCloak/graphs/contributors"><img src="https://raw.githubusercontent.com/uniqueopensource/NeuroCloak/main/.github/contributors/count.svg" alt="4" height="20" align="top"/></a></h2>
<p>
  <a href="https://github.com/KPhanindraReddy" title="KPhanindraReddy"><img src="https://raw.githubusercontent.com/uniqueopensource/NeuroCloak/main/.github/contributors/kphanindrareddy.svg" width="40" height="40" alt="KPhanindraReddy"/></a>
  <a href="https://github.com/claude" title="claude"><img src="https://raw.githubusercontent.com/uniqueopensource/NeuroCloak/main/.github/contributors/claude.svg" width="40" height="40" alt="claude"/></a>
  <a href="https://github.com/qwen-intl" title="qwen-intl"><img src="https://raw.githubusercontent.com/uniqueopensource/NeuroCloak/main/.github/contributors/qwen-intl.svg" width="40" height="40" alt="qwen-intl"/></a>
  <a href="https://github.com/durgeshmatam" title="durgeshmatam"><img src="https://raw.githubusercontent.com/uniqueopensource/NeuroCloak/main/.github/contributors/durgeshmatam.svg" width="40" height="40" alt="durgeshmatam"/></a>
</p>
<!-- CONTRIBUTORS:END -->
