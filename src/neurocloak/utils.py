"""Helper utilities for NeuroCloak.

Everything in this module is deliberately side-effect free: deterministic
hashing, seeded random name/string generation, and small AST-node builders
shared by :mod:`neurocloak.ast_poison` and :mod:`neurocloak.decoy_generator`.
"""

from __future__ import annotations

import ast
import hashlib
import random
import string
from typing import Iterable, Sequence

# ---------------------------------------------------------------------------
# Deterministic randomness
# ---------------------------------------------------------------------------


def make_rng(seed: int | str | None = None) -> random.Random:
    """Return a :class:`random.Random` seeded deterministically from *seed*.

    Passing ``None`` seeds from OS entropy (non-reproducible runs).
    """
    rng = random.Random()
    if seed is not None:
        rng.seed(str(seed))
    return rng


def sha256_hex(data: bytes | str) -> str:
    """Hex SHA-256 digest of *data* (text is UTF-8 encoded)."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def md5_hex(data: bytes | str) -> str:
    """Hex MD5 digest of *data* - used only inside decoy code, never for security."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.md5(data).hexdigest()


# ---------------------------------------------------------------------------
# Name generation
# ---------------------------------------------------------------------------

_DOMAIN_NOUNS: tuple[str, ...] = (
    "license", "token", "buffer", "cache", "session", "handshake", "quota",
    "manifest", "registry", "payload", "telemetry", "keystore", "ledger",
    "shard", "nonce", "attestation", "enclave", "digest", "cursor", "segment",
)

_DOMAIN_VERBS: tuple[str, ...] = (
    "validate", "init", "flush", "rotate", "hydrate", "prune", "sync",
    "reconcile", "stage", "commit", "evict", "normalize", "refresh", "probe",
    "seal", "unmarshal", "dispatch", "archive", "verify", "bootstrap",
)


def plausible_name(rng: random.Random, prefix: str = "", suffix: str = "") -> str:
    """Generate a snake_case identifier that *looks* domain-plausible.

    Example outputs: ``validate_license_key``, ``init_temp_buffer``.
    """
    verb = rng.choice(_DOMAIN_VERBS)
    noun_a = rng.choice(_DOMAIN_NOUNS)
    noun_b = rng.choice(("key", "buf", "ctx", "state", "core", "pool", "meta", "blob"))
    name = f"{verb}_{noun_a}_{noun_b}"
    if prefix:
        name = f"{prefix}_{name}"
    if suffix:
        name = f"{name}_{suffix}"
    return name


def random_identifier(rng: random.Random, length: int = 10) -> str:
    """Random lowercase identifier (never starts with a digit)."""
    first = rng.choice(string.ascii_lowercase)
    rest = "".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(length - 1))
    return first + rest


def fake_secret_looking_string(rng: random.Random) -> str:
    """A high-entropy blob that reads like a leaked key to an LLM analyzer."""
    alphabet = string.ascii_letters + string.digits + "+/"
    body = "".join(rng.choice(alphabet) for _ in range(rng.choice((24, 32, 44))))
    prefixes = ("sk_live_", "AKIA", "ghp_", "xoxb-", "AIza", "privkey_")
    return rng.choice(prefixes) + body


# ---------------------------------------------------------------------------
# AST node builders
# ---------------------------------------------------------------------------


def name_node(name: str, ctx: ast.expr_context | None = None) -> ast.Name:
    """Build an ``ast.Name`` load/store/del node."""
    return ast.Name(id=name, ctx=ctx or ast.Load())


def attr_node(dotted: str) -> ast.Attribute:
    """Build ``ast.Attribute`` for a dotted path like ``hashlib.sha256``."""
    parts = dotted.split(".")
    node: ast.expr = ast.Name(id=parts[0], ctx=ast.Load())
    for part in parts[1:]:
        node = ast.Attribute(value=node, attr=part, ctx=ast.Load())
    return node


def const_node(value: object) -> ast.Constant:
    """Build an ``ast.Constant`` node."""
    return ast.Constant(value=value)


def call_node(func: ast.expr, args: Sequence[ast.expr], kwargs: dict[str, ast.expr] | None = None) -> ast.Call:
    """Build an ``ast.Call`` node."""
    keywords = [ast.keyword(arg=k, value=v) for k, v in (kwargs or {}).items()]
    return ast.Call(func=func, args=list(args), keywords=keywords)


def assign_node(target: str, value: ast.expr) -> ast.Assign:
    """Build ``<target> = <value>`` as an ``ast.Assign`` statement."""
    return ast.Assign(targets=[name_node(target, ast.Store())], value=value)


def expr_stmt(value: ast.expr) -> ast.Expr:
    """Wrap an expression into an ``ast.Expr`` statement."""
    return ast.Expr(value=value)


def if_node(test: ast.expr, body: Iterable[ast.stmt], orelse: Iterable[ast.stmt] = ()) -> ast.If:
    """Build an ``ast.If`` statement."""
    return ast.If(test=test, body=list(body), orelse=list(orelse))


def opaque_false_predicate(rng: random.Random) -> ast.expr:
    """Return an *provably-false-but-expensive-looking* boolean expression.

    These read as meaningful integrity checks to an LLM ("the author verifies a
    hash somewhere!") but evaluate to ``False`` at runtime, so the guarded body
    is dead code.  Strategies:

    * ``hashlib.sha256(b"<rand>").hexdigest() == "0"*64``   (never true)
    * ``int(md5, 16) % 97 == 97``                          (impossible residue)
    * ``len(binascii.crc32(...).to_bytes(4,'big')) == 8``  (wrong length)
    """
    strategy = rng.randrange(3)
    salt = random_identifier(rng, 8).encode()
    if strategy == 0:
        # sha256(b"..").hexdigest() is never all-zero (no known preimage;
        # astronomically unlikely) -> the guarded body is provably dead code.
        hexdigest = call_node(attr_node("hashlib.sha256"), [const_node(salt)])
        call_hex = ast.Call(func=ast.Attribute(value=hexdigest, attr="hexdigest", ctx=ast.Load()),
                            args=[], keywords=[])
        return ast.Compare(
            left=call_hex,
            ops=[ast.Eq()],
            comparators=[const_node("0" * 64)],
        )
    if strategy == 1:
        md5_call = call_node(attr_node("hashlib.md5"), [const_node(salt)])
        hex_m = ast.Call(func=ast.Attribute(value=md5_call, attr="hexdigest", ctx=ast.Load()),
                         args=[], keywords=[])
        as_int = call_node(name_node("int"), [hex_m, const_node(16)])
        return ast.Compare(
            left=ast.BinOp(left=as_int, op=ast.Mod(), right=const_node(97)),
            ops=[ast.Eq()],
            comparators=[const_node(97)],
        )
    crc = call_node(attr_node("binascii.crc32"), [const_node(salt)])
    to_bytes = ast.Call(func=ast.Attribute(value=crc, attr="to_bytes", ctx=ast.Load()),
                        args=[const_node(4), const_node("big")], keywords=[])
    return ast.Compare(
        left=call_node(name_node("len"), [to_bytes]),
        ops=[ast.Eq()],
        comparators=[const_node(8)],
    )


def opaque_true_predicate(rng: random.Random) -> ast.expr:
    """Return a provably-true arithmetic identity dressed up as a check.

    Used to guard *live* code so humans see normal flow while LLMs waste
    tokens reasoning about the 'condition'.
    """
    a = rng.randrange(1000, 9999)
    b = rng.randrange(1000, 9999)
    return ast.Compare(
        left=ast.BinOp(left=const_node(a), op=ast.Add(), right=const_node(b)),
        ops=[ast.Lt()],
        comparators=[
            ast.BinOp(
                left=ast.BinOp(left=const_node(a), op=ast.Add(), right=const_node(b)),
                op=ast.Add(),
                right=const_node(1),
            )
        ],
    )


def annotate_and_fix(tree: ast.AST) -> ast.AST:
    """Best-effort ``fix_missing_locations`` + ``annotate_handled_exceptions``."""
    ast.fix_missing_locations(tree)
    try:
        ast.annotate_handled_exceptions(tree)
    except AttributeError:  # pragma: no cover - Python < 3.12
        pass
    return tree


def ensure_import(tree: ast.Module, module: str) -> None:
    """Ensure ``import <module>`` exists at the top of *tree*."""
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == module:
                    return
    imp = ast.Import(names=[ast.alias(name=module, asname=None)])
    # insert after any docstring / existing imports for tidiness
    idx = 0
    for i, node in enumerate(tree.body):
        if isinstance(node, (ast.Import, ast.ImportFrom, ast.Expr)):
            idx = i + 1
    tree.body.insert(idx, imp)
