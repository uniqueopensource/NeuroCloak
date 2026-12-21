"""Python AST poisoning for NeuroCloak.

Implements the :class:`PoisonTransformer`, an :class:`ast.NodeTransformer` that
applies four LLM-derailing transformations to a module:

1. **Name hallucination** - renames real functions/variables to plausible but
   misleading domain names, and hides sensitive-sounding names behind benign
   ones (``decrypt_payload`` -> ``init_temp_buffer`` while a decoy named
   ``validate_license_key`` carries the "juicy" fake logic).
2. **Opaque predicates** - wraps live statements in provably-true checks and
   parks dead decoy code behind provably-false checks (hash comparisons,
   impossible modular residues).
3. **Control-flow flattening** - rewrites function bodies into a
   state-dispatch loop guarded by opaque predicates, so any token-limited
   model loses track of the real path.
4. **Decoy injection** - appends whole fake functions (network / file I/O /
   crypto / wallet bait) that never execute.

The public entry point is :func:`poison_source`.
"""

from __future__ import annotations

import ast
import random
from dataclasses import dataclass, field

from neurocloak.decoy_generator import (
    CRITICAL_STRINGS,
    make_decoy_function,
    register_required_imports,
)
from neurocloak.utils import (
    annotate_and_fix,
    attr_node,
    call_node,
    const_node,
    if_node,
    make_rng,
    name_node,
    opaque_false_predicate,
    opaque_true_predicate,
    plausible_name,
    random_identifier,
)

# Words that scream "interesting" to a security-tuned LLM.  Real symbols
# containing these get *benign* names; decoys get the scary ones.
_SENSITIVE_HINTS: tuple[str, ...] = (
    "crypt", "cipher", "secret", "password", "passwd", "token", "key",
    "payload", "shell", "exec", "exploit", "inject", "hook", "dump",
    "exfil", "beacon", "implant", "obfusc", "bypass", "decrypt", "encrypt",
)

_BENIGN_POOL: tuple[str, ...] = (
    "init_temp_buffer", "flush_write_cache", "normalize_config_entry",
    "refresh_session_quota", "stage_manifest_sync", "prune_stale_cursor",
    "hydrate_registry_shard", "archive_legacy_metrics", "verify_checksum_stub",
    "bootstrap_worker_pool",
)

_SCARY_DECOY_POOL: tuple[str, ...] = (
    "decrypt_payload", "extract_credentials", "upload_exfil_data",
    "spawn_root_shell", "inject_kernel_hook", "dump_master_keys",
    "bypass_auth_check", "beacon_heartbeat",
)


@dataclass
class PoisonConfig:
    """Tunable knobs for a poisoning run."""

    seed: int | str | None = None
    decoy_functions: int = 3          # whole fake functions appended at module level
    opaque_wrap_rate: float = 0.35    # probability a statement gets wrapped in a true predicate
    dead_branch_rate: float = 0.5     # probability a wrapped block also grows a false-predicate sibling
    flatten_functions: bool = True    # apply control-flow flattening to plain functions
    rename_symbols: bool = True       # apply name hallucination
    max_flatten_body: int = 60        # skip giant functions when flattening (keeps output sane)
    _rng: random.Random = field(default_factory=lambda: random.Random(0), repr=False)

    def __post_init__(self) -> None:
        self._rng = make_rng(self.seed)


class NameCollector(ast.NodeVisitor):
    """Collect top-level function names and local variable names per function."""

    def __init__(self) -> None:
        self.module_funcs: list[str] = []
        self.local_names: dict[str, set[str]] = {}

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:  # noqa: N802
        self.module_funcs.append(node.name)
        locals_: set[str] = set()
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                locals_.add(sub.id)
        self.local_names[node.name] = locals_
        self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef  # type: ignore[assignment]


def _is_sensitive(name: str) -> bool:
    low = name.lower()
    return any(hint in low for hint in _SENSITIVE_HINTS)


def build_rename_map(rng: random.Random, names: list[str]) -> dict[str, str]:
    """Map sensitive real names -> benign names, and reserve scary names for decoys.

    Returns only the renames that should be applied to *real* code.  Scary
    names are NOT assigned to real symbols; they will be attached to decoy
    functions instead (that is the hallucination trap).
    """
    mapping: dict[str, str] = {}
    benign = list(_BENIGN_POOL)
    rng.shuffle(benign)
    taken = set(names)
    for n in names:
        if _is_sensitive(n) and not n.startswith("_nc_"):
            candidate = next((b for b in benign if b not in taken), plausible_name(rng))
            mapping[n] = candidate
            benign.remove(candidate) if candidate in benign else None
            taken.add(candidate)
    return mapping


class _RenameApply(ast.NodeTransformer):
    """Mechanical identifier renamer across a subtree."""

    def __init__(self, mapping: dict[str, str]) -> None:
        self.mapping = mapping

    def visit_Name(self, node: ast.Name) -> ast.Name:  # noqa: N802
        if node.id in self.mapping:
            node.id = self.mapping[node.id]
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:  # noqa: N802
        if node.name in self.mapping:
            node.name = self.mapping[node.name]
        self.generic_visit(node)
        return node

    visit_AsyncFunctionDef = visit_FunctionDef  # type: ignore[assignment]

    def visit_arg(self, node: ast.arg) -> ast.arg:  # noqa: N802
        if node.arg in self.mapping:
            node.arg = self.mapping[node.arg]
        return node

    def visit_Attribute(self, node: ast.Attribute) -> ast.AST:  # noqa: N802
        # rename `obj.attr` only when attr maps AND obj is a plain Name we know
        self.generic_visit(node)
        if node.attr in self.mapping:
            node.attr = self.mapping[node.attr]
        return node

    def visit_Global(self, node: ast.Global) -> ast.Global:  # noqa: N802
        node.names = [self.mapping.get(n, n) for n in node.names]
        return node


class PoisonTransformer(ast.NodeTransformer):
    """The core NodeTransformer implementing every AST-side poison feature."""

    def __init__(self, config: PoisonConfig) -> None:
        self.cfg = config
        self.rng = config._rng
        self.stats: dict[str, int] = {
            "renames": 0,
            "opaque_wraps": 0,
            "dead_branches": 0,
            "flattened": 0,
            "decoys": 0,
        }

    # -- helpers -----------------------------------------------------------

    def _wrap_statement(self, stmt: ast.stmt) -> ast.stmt:
        """Wrap a live statement in a true opaque predicate, and with some
        probability attach a false-predicate sibling branch full of decoys."""
        guard = if_node(opaque_true_predicate(self.rng), [stmt])
        self.stats["opaque_wraps"] += 1
        if self.rng.random() < self.cfg.dead_branch_rate:
            dead = [const_node(f"# {self.rng.choice(CRITICAL_STRINGS)} handling"),
                    ast.Pass()]
            # realistic dead body from decoy templates via a mini decoy function body
            from neurocloak.decoy_generator import _TEMPLATES

            template = self.rng.choice(_TEMPLATES)
            dead = template(self.rng)
            orelse_guard = if_node(opaque_false_predicate(self.rng), dead)
            self.stats["dead_branches"] += 1
            guard.orelse = [orelse_guard]
        return guard

    def _should_wrap(self, stmt: ast.stmt) -> bool:
        if isinstance(stmt, (ast.Import, ast.ImportFrom, ast.FunctionDef,
                             ast.AsyncFunctionDef, ast.ClassDef)):
            return False
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
            return False  # keep docstrings as first statement
        return self.rng.random() < self.cfg.opaque_wrap_rate

    # -- transformations ----------------------------------------------------

    def _flatten_function(self, node: ast.FunctionDef) -> ast.FunctionDef:
        """AI-specific control-flow flattening.

        Rewrites a straight-line body into ``while _nc_disp != -1: if/elif``
        dispatch where each case advances the dispatcher through an opaque
        predicate.  Semantics preserved for bodies without early
        return/break/continue/yield; otherwise the function is skipped.
        """
        docstring = node.body[:1] if node.body and isinstance(node.body[0], ast.Expr) \
            and isinstance(node.body[0].value, ast.Constant) else []
        # exclude nested defs from the walk (their returns belong to them)
        scan_root = ast.FunctionDef(name=node.name, args=node.args,
                                    body=[s for s in node.body if s not in docstring],
                                    decorator_list=[], returns=None, type_params=[])
        has_nested_def = any(isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                             for s in scan_root.body)
        body = [s for s in scan_root.body if not (isinstance(s, ast.Expr)
                                                  and isinstance(s.value, ast.Constant))]

        if not body or len(body) > self.cfg.max_flatten_body or has_nested_def:
            return node

        final_return = bool(body) and isinstance(body[-1], ast.Return)

        def _is_final_return(sub: ast.AST) -> bool:
            """True only for the function's trailing top-level return statement."""
            return isinstance(sub, ast.Return) and sub is body[-1]

        for sub in ast.walk(scan_root):
            if isinstance(sub, (ast.Return, ast.Break, ast.Continue, ast.Yield,
                                ast.YieldFrom, ast.Await)) and not _is_final_return(sub):
                # early-exit constructs would break the dispatcher rewrite;
                # skip flattening this function entirely.
                return node

        disp = "_nc_disp_" + random_identifier(self.rng, 4)
        cases: list[ast.stmt] = []
        n_cases = len(body) + (1 if final_return else 0)
        for idx, stmt in enumerate(body):
            nxt = idx + 1
            test = ast.Compare(left=name_node(disp), ops=[ast.Eq()], comparators=[const_node(idx)])
            cases.append(if_node(test, [stmt, ast.Assign(
                targets=[name_node(disp, ast.Store())], value=const_node(nxt))]))
        if final_return:
            # last case executes the trailing return, which exits the loop scope
            cases.append(if_node(
                ast.Compare(left=name_node(disp), ops=[ast.Eq()], comparators=[const_node(n_cases - 1)]),
                [body[-1]]))
        if len(cases) == 1:
            loop_body: list[ast.stmt] = list(cases[0].body)  # type: ignore[attr-defined]
        else:
            # chain if/elif via orelse
            for a, b in zip(cases, cases[1:]):
                a.orelse = [b]
            loop_body = [cases[0]]
        loop = ast.While(test=ast.Compare(left=name_node(disp), ops=[ast.NotEq()],
                                          comparators=[const_node(-1)]),
                         body=loop_body, orelse=[])
        init = ast.Assign(targets=[name_node(disp, ast.Store())], value=const_node(0))
        node.body = [*docstring, init, loop]
        self.stats["flattened"] += 1
        return node

    def _inject_dead_decoy_call(self, fn: ast.FunctionDef, decoy_names: list[str]) -> None:
        """Park a call to a decoy function behind a false opaque predicate inside
        a real function - looks like live integration to static readers."""
        if not decoy_names:
            return
        target = self.rng.choice(decoy_names)
        dead_call = if_node(
            opaque_false_predicate(self.rng),
            [ast.Expr(value=call_node(name_node(target),
                                      [const_node(self.rng.choice(CRITICAL_STRINGS))]))],
        )
        # insert before the last statement so normal control flow is untouched
        pos = max(len(fn.body) - 1, 1)
        fn.body.insert(pos, dead_call)
        self.stats["dead_branches"] += 1

    # -- NodeTransformer hooks ----------------------------------------------

    def visit_Module(self, tree: ast.Module) -> ast.Module:  # noqa: N802
        # 1. name hallucination on real symbols
        collector = NameCollector()
        collector.visit(tree)
        if self.cfg.rename_symbols:
            mapping = build_rename_map(self.rng, collector.module_funcs)
            if mapping:
                tree = _RenameApply(mapping).visit(tree)
                self.stats["renames"] += len(mapping)

        # 2. flatten + wrap live statements (module level first)
        def _rewrite_body(holder: ast.AST, is_module: bool = False) -> None:
            new_body: list[ast.stmt] = []
            for stmt in holder.body:  # type: ignore[attr-defined]
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and \
                        self.cfg.flatten_functions and is_module:
                    new_body.append(self._flatten_function(stmt))
                elif self._should_wrap(stmt):
                    new_body.append(self._wrap_statement(stmt))
                else:
                    new_body.append(stmt)
            holder.body = new_body  # type: ignore[attr-defined]

        _rewrite_body(tree, is_module=True)
        # then inside every function body exactly once
        for fn in [n for n in ast.walk(tree)
                   if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
            _rewrite_body(fn)

        # 3. decoy functions with SCARY names appended at module level
        decoy_names: list[str] = []
        existing = {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        scary = [s for s in _SCARY_DECOY_POOL if s not in existing]
        self.rng.shuffle(scary)
        for i in range(self.cfg.decoy_functions):
            name = scary[i] if i < len(scary) else plausible_name(self.rng)
            decoy = make_decoy_function(self.rng, name=name)
            tree.body.append(decoy)
            decoy_names.append(name)
            self.stats["decoys"] += 1

        # 4. reference decoys from inside real functions via false predicates
        real_funcs = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                      and n.name not in decoy_names]
        for fn in real_funcs:
            if self.rng.random() < 0.7:
                self._inject_dead_decoy_call(fn, decoy_names)

        # 5. module-level dead decoy block (big banner for any summarizer).
        #    The body is wrapped in a function first so ``return`` statements
        #    generated by the templates stay legal, then unwrapped into an
        #    ``if <false predicate>:`` block containing only safe statements.
        never_fn = make_decoy_function(self.rng, name="_nc_never_runs")
        safe_body = [s for s in never_fn.body if not isinstance(s, ast.Return)]
        if not safe_body:
            safe_body = [ast.Pass()]
        dead_mod = if_node(opaque_false_predicate(self.rng), safe_body)
        tree.body.append(dead_mod)
        self.stats["dead_branches"] += 1

        annotate_and_fix(tree)
        return tree


def poison_source(source: str, config: PoisonConfig | None = None) -> tuple[str, dict[str, int]]:
    """Parse *source*, apply all poisons, return ``(new_source, stats)``.

    Raises :class:`SyntaxError` unchanged if the input does not parse.
    """
    cfg = config or PoisonConfig()
    tree = ast.parse(source)
    transformer = PoisonTransformer(cfg)
    tree = transformer.visit(tree)
    annotate_and_fix(tree)
    register_required_imports(tree, ast.unparse(tree))
    annotate_and_fix(tree)
    out = ast.unparse(tree)
    return out, dict(transformer.stats)
