"""NeuroCloak command-line interface (Typer + Rich).

Commands
--------
* ``obfuscate-py``  - poison a Python source file / directory (AST layer)
* ``obfuscate-bin`` - inject decoy symbols/strings into an ELF/PE binary
* ``info``          - show toolchain status and/or scan a target for decoys
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

from neurocloak import __version__, rust_core_available
from neurocloak.ast_poison import PoisonConfig, poison_source
from neurocloak.binary_poison import BinaryPoisonError, detect_format, poison_binary, scan_decoys

app = typer.Typer(
    name="neurocloak",
    help="LLM-poisoning defensive obfuscation toolkit. "
         "Derail AI reverse-engineering agents with semantic noise, opaque "
         "predicates, decoy APIs and fake binary symbols.",
    add_completion=False,
    no_args_is_help=True,
)

console = Console()
err_console = Console(stderr=True, style="bold red")


def _fail(message: str, code: int = 1) -> None:
    err_console.print(f"[bold red]✗[/] {message}")
    raise typer.Exit(code=code)


# ---------------------------------------------------------------------------
# obfuscate-py
# ---------------------------------------------------------------------------


@app.command("obfuscate-py")
def obfuscate_py(
    input: Path = typer.Argument(..., exists=True, readable=True,
                                 help="Python file (or directory of .py files) to poison."),
    output: Optional[Path] = typer.Option(None, "--output", "-o",
                                          help="Output file (single input) or directory (tree)."),
    seed: Optional[int] = typer.Option(None, "--seed", "-s",
                                       help="Deterministic RNG seed for reproducible runs."),
    decoys: int = typer.Option(3, "--decoys", "-d", min=0, max=25,
                               help="Number of module-level decoy functions to inject."),
    wrap_rate: float = typer.Option(0.35, "--wrap-rate", min=0.0, max=1.0,
                                    help="Probability a live statement is wrapped in a true opaque predicate."),
    dead_rate: float = typer.Option(0.5, "--dead-rate", min=0.0, max=1.0,
                                    help="Probability a wrapped block grows a false-predicate dead branch."),
    no_flatten: bool = typer.Option(False, "--no-flatten",
                                    help="Disable control-flow flattening."),
    no_rename: bool = typer.Option(False, "--no-rename",
                                   help="Disable variable/function name hallucination."),
    inplace: bool = typer.Option(False, "--inplace",
                                 help="Overwrite the input file(s) instead of writing *.nc.py."),
    dry_run: bool = typer.Option(False, "--dry-run",
                                 help="Print stats without writing anything."),
) -> None:
    """Poison Python source with semantic noise, decoys and opaque predicates."""
    files = [input] if input.is_file() else sorted(input.rglob("*.py"))
    if not files:
        _fail(f"no Python files found under {input}")

    total_stats = {"renames": 0, "opaque_wraps": 0, "dead_branches": 0, "flattened": 0, "decoys": 0}
    table = Table(title="obfuscate-py results", header_style="bold magenta")
    for col in ("file", "lines in", "lines out", "renames", "wraps", "dead", "flat", "decoys", "status"):
        table.add_column(col)

    for f in files:
        try:
            src = f.read_text(encoding="utf-8")
        except OSError as exc:
            _fail(f"cannot read {f}: {exc}")
            return
        cfg = PoisonConfig(
            seed=seed,
            decoy_functions=decoys,
            opaque_wrap_rate=wrap_rate,
            dead_branch_rate=dead_rate,
            flatten_functions=not no_flatten,
            rename_symbols=not no_rename,
        )
        try:
            out_src, stats = poison_source(src, cfg)
        except SyntaxError as exc:
            table.add_row(str(f), "-", "-", "-", "-", "-", "-", "-", f"[red]parse error: {exc}[/]")
            continue
        except Exception as exc:  # defensive: never lose the whole run on one file
            table.add_row(str(f), "-", "-", "-", "-", "-", "-", "-", f"[red]{exc}[/]")
            continue

        compile(out_src, str(f), "exec")  # guarantee we only emit valid Python

        if inplace:
            dest = f
        elif output is not None:
            dest = output if len(files) == 1 and output.suffix else output / f.name
        else:
            dest = f.with_name(f.stem + ".nc.py")

        if not dry_run:
            try:
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(out_src, encoding="utf-8")
                status = f"[green]→ {dest}[/]"
            except OSError as exc:
                status = f"[red]write failed: {exc}[/]"
        else:
            status = "[cyan]dry-run[/]"

        for k in total_stats:
            total_stats[k] += stats.get(k, 0)
        table.add_row(
            str(f), str(len(src.splitlines())), str(len(out_src.splitlines())),
            str(stats.get("renames", 0)), str(stats.get("opaque_wraps", 0)),
            str(stats.get("dead_branches", 0)), str(stats.get("flattened", 0)),
            str(stats.get("decoys", 0)), status,
        )

    console.print(table)
    console.print(Panel.fit(
        "[bold]Totals:[/] "
        f"renames={total_stats['renames']} wraps={total_stats['opaque_wraps']} "
        f"dead_branches={total_stats['dead_branches']} flattened={total_stats['flattened']} "
        f"decoys={total_stats['decoys']}",
        title="NeuroCloak AST poisoning", border_style="magenta"))


# ---------------------------------------------------------------------------
# obfuscate-bin
# ---------------------------------------------------------------------------


@app.command("obfuscate-bin")
def obfuscate_bin(
    input: Path = typer.Argument(..., exists=True, readable=True, dir_okay=False,
                                 help="ELF or PE binary to poison."),
    output: Optional[Path] = typer.Option(None, "--output", "-o",
                                          help="Destination path (default: <input>.nc)."),
    seed: int = typer.Option(0xC0FFEE, "--seed", "-s", help="RNG seed for decoy selection."),
    n_symbols: int = typer.Option(6, "--symbols", min=1, max=10,
                                  help="How many fake function symbols to inject."),
    n_strings: int = typer.Option(8, "--strings", min=1, max=12,
                                  help="How many suggestive fake strings to inject."),
    no_rust: bool = typer.Option(False, "--no-rust",
                                 help="Skip the Rust core even if it is built."),
    verify: bool = typer.Option(True, "--verify/--no-verify",
                                help="Re-scan the output to confirm decoys are present."),
) -> None:
    """Inject fake symbols, strings and section data into an ELF/PE binary."""
    try:
        report = poison_binary(input, output, seed=seed, n_symbols=n_symbols,
                               n_strings=n_strings, use_rust=not no_rust)
    except BinaryPoisonError as exc:
        _fail(str(exc))
        return

    t = Table(title=f"binary poison report ({report.format})", header_style="bold cyan")
    t.add_column("field"); t.add_column("value")
    t.add_row("backend", report.backend)
    t.add_row("format", report.format)
    t.add_row("size", f"{report.size_before} → {report.size_after} bytes")
    t.add_row("fake symbols", ", ".join(report.injected_symbols) or "-")
    t.add_row("fake strings", ", ".join(report.injected_strings) or "-")
    console.print(t)

    if report.warnings:
        for w in report.warnings:
            console.print(f"[yellow]⚠ {w}[/]")

    if verify:
        scan = scan_decoys(report.path)
        ok = scan["marker"] or scan["symbols"] or scan["strings"]
        if ok:
            console.print(f"[green]✓ verified[/] {len(scan['symbols'])} symbols / "
                          f"{len(scan['strings'])} strings recoverable from "
                          f"{report.path}")
        else:
            console.print("[yellow]⚠ verification could not find decoy markers "
                          "(they may be compressed away) - output still written.[/]")

    # keep the poisoned binary runnable when it came from an executable input
    try:
        import os, stat
        mode = input.stat().st_mode
        if mode & stat.S_IXUSR:
            os.chmod(report.path, mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# info
# ---------------------------------------------------------------------------


@app.command("info")
def info(
    target: Optional[Path] = typer.Argument(None, exists=False,
                                            help="Optional file to inspect (source or binary)."),
    show_sample: bool = typer.Option(False, "--show-sample",
                                      help="Render a short example of poisoned output."),
) -> None:
    """Show NeuroCloak version, backend availability and optional target analysis."""
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold cyan"); grid.add_column()
    grid.add_row("neurocloak", __version__)
    grid.add_row("python", sys.version.split()[0])
    grid.add_row("rust core (_rust_bin)",
                 "[green]available[/]" if rust_core_available()
                 else "[dim]not built - LIEF/appender fallback active[/]")
    try:
        import lief
        grid.add_row("lief", getattr(lief, "__version__", "installed"))
    except ImportError:
        grid.add_row("lief", "[yellow]missing[/] (pip install lief)")
    console.print(Panel(grid, title="NeuroCloak environment", border_style="cyan"))

    if target is not None:
        p = Path(target)
        if not p.is_file():
            _fail(f"{p} not found")
        head = p.read_bytes()[:4]
        fmt = detect_format(head)
        if fmt == "unknown" and p.suffix == ".py":
            src = p.read_text(encoding="utf-8", errors="replace")
            scan = scan_decoys(p)
            console.print(Panel(
                f"Python source, {len(src.splitlines())} lines\n"
                f"decoy markers present: {'yes' if scan['strings'] or scan['symbols'] else 'no'}",
                title=str(p), border_style="green"))
        else:
            scan = scan_decoys(p)
            console.print(Panel(
                f"format: {fmt}\n"
                f"suspect symbols: {', '.join(scan['symbols']) or '-'}\n"
                f"suspect strings: {', '.join(scan['strings']) or '-'}",
                title=f"decoy scan: {p}", border_style="yellow"))

    if show_sample:
        sample = Path(__file__).resolve().parents[2] / "examples" / "sample_target.py"
        if sample.is_file():
            out_src, _ = poison_source(sample.read_text(), PoisonConfig(seed=7))
            snippet = "\n".join(out_src.splitlines()[:40]) + "\n…"
            console.print(Syntax(snippet, "python", theme="monokai",
                                 line_numbers=True))
        else:
            console.print("[yellow]examples/sample_target.py not found[/]")


def app_main() -> None:  # pragma: no cover - console-script shim
    app()


if __name__ == "__main__":
    app_main()
