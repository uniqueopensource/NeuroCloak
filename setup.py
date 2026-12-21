"""setuptools build script for NeuroCloak.

The Rust core (``src/rust_bin``) is built *opportunistically*: when a Rust
toolchain and ``setuptools-rust`` are installed, the PyO3 cdylib
``neurocloak._rust_bin`` is compiled into the wheel.  Otherwise the package
installs as pure Python and :mod:`neurocloak.binary_poison` transparently
falls back to the LIEF / overlay-appender backends.
"""

from __future__ import annotations

import os
from pathlib import Path

from setuptools import setup

HERE = Path(__file__).resolve().parent
RUST_DIR = HERE / "src" / "rust_bin"


def _rust_ext():
    """Return an Extension for the Rust core, or ``None`` if unavailable."""
    if os.environ.get("NEUROCLEAK_SKIP_RUST") == "1" or os.environ.get("NEUROCLOSEAK_SKIP_RUST") == "1":  # legacy typo guard
        return None
    if not (RUST_DIR / "Cargo.toml").is_file():
        return None
    if not (os.path.isfile(os.path.expanduser("~/.cargo/bin/cargo"))
            or _which("cargo")):
        print("[neurocloak] cargo not found - installing pure-Python core only")
        return None
    try:
        from setuptools_rust import Binding, RustExtension  # type: ignore
    except ImportError:
        print("[neurocloak] setuptools-rust missing - install it to build the "
              "Rust core (pip install neurocloak[rust-build])")
        return None
    return RustExtension(
        target="neurocloak._rust_bin",
        path=str(RUST_DIR / "Cargo.toml"),
        binding=Binding.PyO3,
        debug=False,
    )


def _which(name: str) -> str | None:
    from shutil import which
    return which(name)


def _build_ext():
    ext = _rust_ext()
    return [ext] if ext is not None else []


setup(
    name="neurocloak",
    rust_extensions=_build_ext(),
    zip_safe=False,
)
