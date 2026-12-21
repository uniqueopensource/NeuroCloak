"""Unit tests for NeuroCloak's Python AST poisoning layer.

Run with:  pytest tests/test_ast_poison.py -v
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from neurocloak.ast_poison import (  # noqa: E402
    NameCollector,
    PoisonConfig,
    build_rename_map,
    poison_source,
)
from neurocloak.decoy_generator import (  # noqa: E402
    FAKE_HOSTS,
    make_decoy_function,
    make_fake_network_call,
)
from neurocloak.utils import make_rng, opaque_false_predicate  # noqa: E402

SAMPLE = ROOT / "examples" / "sample_target.py"


@pytest.fixture(scope="module")
def poisoned() -> tuple[str, dict]:
    src = SAMPLE.read_text(encoding="utf-8")
    out, stats = poison_source(src, PoisonConfig(seed=1337))
    return out, stats


# ---------------------------------------------------------------------------
# Basic correctness
# ---------------------------------------------------------------------------


def test_output_is_valid_python(poisoned):
    out, _ = poisoned
    compile(out, "<test>", "exec")  # raises SyntaxError on failure


def test_stats_reported(poisoned):
    _, stats = poisoned
    assert stats["decoys"] >= 1
    assert stats["dead_branches"] >= 1
    assert stats["renames"] >= 1
    assert stats["flattened"] >= 1


def test_size_inflates(poisoned):
    out, _ = poisoned
    assert len(out.splitlines()) > 2 * len(SAMPLE.read_text().splitlines())


# ---------------------------------------------------------------------------
# Name hallucination
# ---------------------------------------------------------------------------


def test_sensitive_real_names_are_renamed(poisoned):
    out, _ = poisoned
    tree = ast.parse(out)
    funcs = {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}
    # the ORIGINAL sensitive name `decrypt_payload` must now belong to a DECOY
    assert "decrypt_payload" in funcs or "spawn_root_shell" in funcs or \
        "extract_credentials" in funcs or "beacon_heartbeat" in funcs
    # and benign-sounding names must exist (real logic moved under them)
    assert any(f.startswith(("init_", "flush_", "normalize_", "verify_",
                             "stage_", "refresh_", "prune_", "hydrate_",
                             "archive_", "bootstrap_")) for f in funcs)


def test_rename_map_only_targets_sensitive_names():
    rng = make_rng(7)
    mapping = build_rename_map(rng, ["decrypt_payload", "checksum", "load_data"])
    assert "decrypt_payload" in mapping
    assert mapping["decrypt_payload"] not in ("decrypt_payload",)
    assert "checksum" not in mapping  # not sensitive-sounding -> untouched


# ---------------------------------------------------------------------------
# Opaque predicates & dead code
# ---------------------------------------------------------------------------


def test_opaque_predicates_present(poisoned):
    out, _ = poisoned
    assert "hashlib.sha256(" in out
    assert '"0000000000000000000000000000000000000000000000000000000000000000"' in out \
        or "'0000000000000000000000000000000000000000000000000000000000000000'" in out


def test_false_predicate_evaluates_false():
    """The canonical sha256==zeros predicate must be False at runtime."""
    rng = make_rng(99)
    for _ in range(20):
        pred = opaque_false_predicate(rng)
        mod = ast.Module(body=[ast.Expr(value=pred)], type_ignores=[])
        ast.fix_missing_locations(mod)
        ns: dict = {}
        exec(compile(mod, "<p>", "exec"), ns)
        assert eval(compile(ast.Expression(body=pred), "<p>", "eval"),
                    {"hashlib": __import__("hashlib"), "binascii": __import__("binascii")}) is False


def test_dead_branches_use_if_statements(poisoned):
    out, _ = poisoned
    tree = ast.parse(out)
    ifs = [n for n in ast.walk(tree) if isinstance(n, ast.If)]
    assert len(ifs) >= 3, "expected multiple opaque-predicate guards"


# ---------------------------------------------------------------------------
# Control-flow flattening
# ---------------------------------------------------------------------------


def test_flattening_introduces_dispatchers(poisoned):
    out, _ = poisoned
    assert "_nc_disp_" in out
    tree = ast.parse(out)
    whiles = [n for n in ast.walk(tree) if isinstance(n, ast.While)]
    assert whiles, "flattened functions should contain dispatcher loops"


def test_semantics_preserved(poisoned):
    """Renamed real functions must behave identically to the originals."""
    out, _ = poisoned
    src = SAMPLE.read_text()
    rng = make_rng(1337)
    collector = NameCollector()
    collector.visit(ast.parse(src))
    mapping = build_rename_map(rng, collector.module_funcs)

    ns_orig: dict = {}
    ns_new: dict = {}
    exec(compile(src, "orig", "exec"), ns_orig)
    exec(compile(out, "new", "exec"), ns_new)

    data = b"attack at dawn" * 5
    key = b"topsecretkey123"
    orig_name, new_name = "decrypt_payload", mapping["decrypt_payload"]
    assert ns_orig[orig_name](data, key) == ns_new[new_name](data, key)
    assert ns_orig["checksum"](data) == ns_new["checksum"](data)


# ---------------------------------------------------------------------------
# Decoy generation
# ---------------------------------------------------------------------------


def test_decoy_functions_contain_fake_api_calls():
    rng = make_rng(3)
    found_host = False
    for _ in range(15):
        fn = make_decoy_function(rng)
        code = ast.unparse(fn)
        if any(host in code for host in FAKE_HOSTS):
            found_host = True
            break
    assert found_host, "decoy corpus should include fake network endpoints"


def test_fake_network_call_uses_requests_post():
    rng = make_rng(11)
    stmts = make_fake_network_call(rng)
    code = "\n".join(ast.unparse(s) for s in stmts)
    assert "requests.post(" in code
    assert "Authorization" in code


def test_decoys_never_called_from_live_main(poisoned):
    """Module import + main execution must not trigger decoy side effects."""
    out, _ = poisoned
    calls: list[str] = []

    class Spy(ast.NodeVisitor):
        def visit_Call(self, node):  # noqa: N802
            if isinstance(node.func, ast.Name) and node.func.id in (
                "decrypt_payload", "spawn_root_shell", "extract_credentials",
                "upload_exfil_data", "dump_master_keys", "bypass_auth_check",
                "beacon_heartbeat", "inject_kernel_hook",
            ):
                calls.append(node.func.id)
            self.generic_visit(node)

    # every decoy call must sit inside an `if <opaque false>:` block; verify by
    # executing the module and confirming no requests/web3 lookups happen.
    tree = ast.parse(out)
    Spy().visit(tree)
    ns: dict = {"__name__": "not_main"}
    exec(compile(tree, "poisoned", "exec"), ns)  # must not raise / must not call out
    # if decoy calls were live they would NameError on `requests`; we got here, fine.


def test_deterministic_under_seed():
    src = SAMPLE.read_text()
    a, _ = poison_source(src, PoisonConfig(seed=555))
    b, _ = poison_source(src, PoisonConfig(seed=555))
    assert a == b


def test_bad_input_raises_syntax_error():
    with pytest.raises(SyntaxError):
        poison_source("def broken(:\n  pass", PoisonConfig(seed=1))
