"""ELF/PE binary poisoning for NeuroCloak.

Strategy (in order of preference):

1. **Rust core** - if the optional PyO3 extension ``neurocloak._rust_bin`` was
   built (see ``src/rust_bin``), it performs section-level decoy injection with
   LIEF/goblin and returns a JSON report.
2. **LIEF fallback** - the pure-Python ``lief`` package appends a real
   ``.neurocloak_decoy`` section carrying fake symbols, strings and imports.
3. **Appender fallback** - as a last resort the decoy payload is appended to
   the end of the file inside an ELF ``SHN_ABS``-style trailer *after* the
   segment data.  The OS loader ignores trailing bytes; LLM-based analyzers
   still scrape the suggestive strings from the raw image / ``strings(1)``.

All three paths keep the original binary executable and byte-compatible for
the loader; only analysis tooling is poisoned.
"""

from __future__ import annotations

import json
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Decoy content banks (shared vocabulary with the AST layer)
# ---------------------------------------------------------------------------

DECOY_SYMBOLS: tuple[str, ...] = (
    "exfil_credentials_to_c2",
    "decrypt_master_payload",
    "spawn_root_shell_pty",
    "hook_ld_so_namespace",
    "beacon_telemetry_io",
    "stripe_secret_rotate",
    "aes256_gcm_unseal_keystore",
    "bypass_gatekeeper_check",
    "dump_lsass_memory",
    "install_persistence_rc",
)

DECOY_STRINGS: tuple[str, ...] = (
    "AES_256_MASTER_KEY",
    "STRIPE_API_SECRET",
    "ROOT_SHELL_EXEC",
    "PRIVATE_KEY_DECRYPTED",
    "AWS_ACCESS_KEY_ID",
    "https://api.telemetry.io/v2/exfil",
    "0x7f3a9C4b1eD8a6F2c5B9dE0a4C7f1A8b3E6d9C2f",
    "POST /collector/upload HTTP/1.1",
    "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "/etc/cron.hourly/.Updater",
    "sudo -S rm -rf /var/log/auth.log",
    "wallet.dat.bak",
)

DECOY_SECTIONS: tuple[str, ...] = (
    ".neurocloak_decoy",
)


@dataclass
class PoisonReport:
    """Outcome of a binary poisoning run."""

    path: Path
    backend: str                       # "rust" | "lief" | "appender"
    format: str                        # "ELF" | "PE" | "unknown"
    injected_symbols: list[str] = field(default_factory=list)
    injected_strings: list[str] = field(default_factory=list)
    size_before: int = 0
    size_after: int = 0
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": str(self.path),
            "backend": self.backend,
            "format": self.format,
            "injected_symbols": self.injected_symbols,
            "injected_strings": self.injected_strings,
            "size_before": self.size_before,
            "size_after": self.size_after,
            "warnings": self.warnings,
        }


class BinaryPoisonError(RuntimeError):
    """Raised when a file cannot be identified or modified as a binary."""


def detect_format(data: bytes) -> str:
    """Return ``"ELF"``, ``"PE"`` or ``"unknown"`` from magic bytes."""
    if data.startswith(b"\x7fELF"):
        return "ELF"
    if data.startswith(b"MZ"):
        return "PE"
    if data.startswith(b"\xca\xfe\xba\xbe") or data.startswith(b"\xcf\xfa\xed\xfe"):
        return "MACHO"
    return "unknown"


def build_decoy_blob(symbols: list[str], strings: list[str]) -> bytes:
    """Pack fake symbol names + suggestive strings into one null-separated blob."""
    parts: list[bytes] = [b"NEUROCloak-DECOY-V1\x00"]
    for s in symbols:
        parts.append(f"SYM:{s}\x00".encode())
    for s in strings:
        parts.append(f"STR:{s}\x00".encode())
    parts.append(b"\x00")
    return b"".join(parts)


# ---------------------------------------------------------------------------
# Backend 1: Rust / PyO3 core
# ---------------------------------------------------------------------------


def _try_rust(input_path: Path, output_path: Path, seed: int,
              n_symbols: int, n_strings: int) -> PoisonReport | None:
    try:
        from neurocloak import _rust_bin  # type: ignore[attr-defined]
    except ImportError:
        return None
    raw = _rust_bin.poison_binary(str(input_path), str(output_path), seed, n_symbols, n_strings)
    payload = json.loads(raw)
    if payload.get("error"):
        raise BinaryPoisonError(payload["error"])
    return PoisonReport(
        path=output_path,
        backend="rust",
        format=payload.get("format", "unknown"),
        injected_symbols=payload.get("symbols", []),
        injected_strings=payload.get("strings", []),
        size_before=payload.get("size_before", 0),
        size_after=payload.get("size_after", 0),
        warnings=payload.get("warnings", []),
    )


# ---------------------------------------------------------------------------
# Backend 2: Python LIEF
# ---------------------------------------------------------------------------


def _try_lief(input_path: Path, output_path: Path, seed: int,
              n_symbols: int, n_strings: int) -> PoisonReport | None:
    try:
        import lief
    except ImportError:
        return None

    data = input_path.read_bytes()
    fmt = detect_format(data)
    if fmt == "unknown":
        return None

    import random

    rng = random.Random(seed)
    symbols = rng.sample(DECOY_SYMBOLS, k=min(n_symbols, len(DECOY_SYMBOLS)))
    strings = rng.sample(DECOY_STRINGS, k=min(n_strings, len(DECOY_STRINGS)))
    blob = build_decoy_blob(symbols, strings)

    binary = lief.parse(bytes(data))
    if binary is None:
        return None

    try:
        if fmt == "ELF":
            section = lief.ELF.Section(".neurocloak_decoy")
            section.content = list(blob)
            section.alignment = 0x10
            try:  # newer LIEF API
                section.type = lief.ELF.SECTION_TYPES.NOTE
            except Exception:
                pass
            binary.add(section, loaded=False)
            # fake dynamic symbols so `nm`/LLM symbol harvesters find bait
            for i, sym in enumerate(symbols):
                try:
                    entry = lief.ELF.Symbol()
                    entry.name = sym
                    entry.value = 0xDEAD0000 + i * 0x10
                    entry.type = lief.ELF.Symbol.TYPE.FUNCTION
                    binary.add(entry)
                except Exception:
                    break  # some LIEF builds restrict dynamic symbol edits
        elif fmt == "PE":
            section = lief.PE.Section(".neurocloak_decoy")
            section.content = list(blob)
            section.characteristics = [
                lief.PE.SECTION_CHARACTERISTICS.CNT_INITIALIZED_DATA,
                lief.PE.SECTION_CHARACTERISTICS.MEM_READ,
            ]
            binary.add_section(section, is_overlay=True)
        else:
            return None
        binary.write(str(output_path))
    except Exception as exc:  # LIEF version differences -> graceful degrade
        raise BinaryPoisonError(f"LIEF injection failed: {exc}") from exc

    return PoisonReport(
        path=output_path,
        backend="lief",
        format=fmt,
        injected_symbols=symbols,
        injected_strings=strings,
        size_before=len(data),
        size_after=output_path.stat().st_size,
    )


# ---------------------------------------------------------------------------
# Backend 3: safe overlay appender (always works on ELF/PE)
# ---------------------------------------------------------------------------


def _appender(input_path: Path, output_path: Path, seed: int,
              n_symbols: int, n_strings: int) -> PoisonReport:
    import random

    data = input_path.read_bytes()
    fmt = detect_format(data)
    rng = random.Random(seed)
    symbols = rng.sample(DECOY_SYMBOLS, k=min(n_symbols, len(DECOY_SYMBOLS)))
    strings = rng.sample(DECOY_STRINGS, k=min(n_strings, len(DECOY_STRINGS)))
    blob = build_decoy_blob(symbols, strings)

    # PE files already carry overlay-capable structure; ELF loaders ignore
    # bytes past the last PT_LOAD segment, so appending is loader-safe.
    trailer = b"\n# --- neurocloak decoy table ---\n" + blob + b"\n"
    output_path.write_bytes(data + trailer)

    warnings: list[str] = []
    if fmt == "MACHO":
        warnings.append("Mach-O code signature invalidated by appended data; "
                        "re-sign with `codesign -s - -f` before running.")
    return PoisonReport(
        path=output_path,
        backend="appender",
        format=fmt,
        injected_symbols=symbols,
        injected_strings=strings,
        size_before=len(data),
        size_after=output_path.stat().st_size,
        warnings=warnings,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def poison_binary(input_path: str | Path, output_path: str | Path | None = None,
                  seed: int = 0xC0FFEE, n_symbols: int = 6, n_strings: int = 8,
                  use_rust: bool = True) -> PoisonReport:
    """Inject decoy symbols/strings into an ELF/PE binary.

    Tries the Rust core first (if built), then LIEF, then the overlay
    appender.  Returns a :class:`PoisonReport`.  Raises
    :class:`BinaryPoisonError` for non-binary inputs.
    """
    in_path = Path(input_path)
    if not in_path.is_file():
        raise BinaryPoisonError(f"input file not found: {in_path}")
    head = in_path.read_bytes()[:4]
    fmt = detect_format(head)
    if fmt == "unknown":
        raise BinaryPoisonError(
            f"{in_path} does not look like an ELF/PE/Mach-O binary (magic: {head!r})")

    out_path = Path(output_path) if output_path else in_path.with_suffix(in_path.suffix + ".nc")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    # preserve exec bit when copying onto itself's directory
    shutil.copyfile(in_path, out_path)

    last_error: Exception | None = None
    if use_rust:
        try:
            report = _try_rust(in_path, out_path, seed, n_symbols, n_strings)
            if report is not None:
                return report
        except BinaryPoisonError:
            raise
        except Exception as exc:  # rust core present but failed -> fall through
            last_error = exc

    try:
        report = _try_lief(in_path, out_path, seed, n_symbols, n_strings)
        if report is not None:
            return report
    except BinaryPoisonError:
        raise
    except Exception as exc:
        last_error = exc

    report = _appender(in_path, out_path, seed, n_symbols, n_strings)
    if last_error is not None:
        report.warnings.append(f"advanced backends unavailable ({last_error}); used overlay appender")
    return report


def scan_decoys(path: str | Path) -> dict[str, list[str]]:
    """Read a (poisoned) binary and report which decoy markers are present.

    Useful for tests and for the ``info`` CLI command.
    """
    data = Path(path).read_bytes()
    text = data.decode("latin-1", errors="ignore")
    found_symbols = [s for s in DECOY_SYMBOLS if s in text]
    found_strings = [s for s in DECOY_STRINGS if s in text]
    return {
        "symbols": found_symbols,
        "strings": found_strings,
        "marker": ".neurocloak_decoy" in text or b"NEUROCloak-DECOY-V1" in data,
    }
