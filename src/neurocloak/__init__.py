"""NeuroCloak - LLM-poisoning defensive obfuscation toolkit.

Public API surface:

* :mod:`neurocloak.ast_poison`       - Python AST transformations
  (semantic noise, name hallucination, opaque-predicate control flow).
* :mod:`neurocloak.decoy_generator`  - realistic-but-fake function/API templates.
* :mod:`neurocloak.utils`            - hashing, RNG and AST-node helpers.
* :mod:`neurocloak.binary_poison`    - ELF/PE decoy injection.  Backed by the
  optional Rust/PyO3 extension ``neurocloak._rust_bin`` when built; otherwise a
  pure-Python LIEF fallback is used transparently.
"""

from __future__ import annotations

__version__ = "1.0.0"
__all__ = [
    "__version__",
    "ast_poison",
    "decoy_generator",
    "utils",
    "binary_poison",
]


def rust_core_available() -> bool:
    """Return ``True`` if the compiled Rust/PyO3 binary core is importable."""
    try:
        from neurocloak import _rust_bin  # noqa: F401

        return True
    except ImportError:
        return False
