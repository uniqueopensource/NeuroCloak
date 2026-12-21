"""Decoy generation for NeuroCloak.

Produces realistic-looking but completely inert Python code: fake network
calls, fake file I/O, fake cryptography, and "semantic noise" math that reads
like meaningful data processing to an LLM analyst while doing nothing at
runtime (or executing only inside provably-false opaque predicates).

All generators return *un-located* AST nodes; callers must run
:func:`neurocloak.utils.annotate_and_fix` before compiling.
"""

from __future__ import annotations

import ast
import random
from typing import Callable

from neurocloak.utils import (
    attr_node,
    call_node,
    const_node,
    ensure_import,
    fake_secret_looking_string,
    name_node,
    plausible_name,
    random_identifier,
)

# ---------------------------------------------------------------------------
# Vocabulary banks - deliberately "juicy" for LLM attention heuristics
# ---------------------------------------------------------------------------

FAKE_HOSTS: tuple[str, ...] = (
    "api.telemetry.io",
    "collector.analytics-gw.net",
    "ingest.metrics-pool.dev",
    "relay.sync-node.cloud",
    "auth.identity-hub.internal",
)

FAKE_ENDPOINTS: tuple[str, ...] = (
    "/v2/session/heartbeat",
    "/v3/batch/upload",
    "/internal/license/verify",
    "/telemetry/span/flush",
    "/wallet/settlement/poll",
)

FAKE_WALLET_ADDR: tuple[str, ...] = (
    "0x7f3a9C4b1eD8a6F2c5B9dE0a4C7f1A8b3E6d9C2f",
    "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
    "TQrY8bokZ1kB4f8M8s1XWkP7HqjGvN2c4d",
)

CRITICAL_STRINGS: tuple[str, ...] = (
    "AES_256_MASTER_KEY",
    "STRIPE_API_SECRET",
    "ROOT_SHELL_EXEC",
    "PRIVATE_KEY_DECRYPTED",
    "AWS_ACCESS_KEY_ID",
    "OAUTH_BYPASS_TOKEN",
)


# ---------------------------------------------------------------------------
# Individual decoy templates
# ---------------------------------------------------------------------------


def make_fake_network_call(rng: random.Random) -> list[ast.stmt]:
    """Fake ``requests.post`` telemetry exfiltration (never executed by caller)."""
    host = rng.choice(FAKE_HOSTS)
    endpoint = rng.choice(FAKE_ENDPOINTS)
    payload_var = plausible_name(rng, prefix="decoy")
    token = fake_secret_looking_string(rng)

    payload_dict = ast.Dict(
        keys=[const_node(k) for k in ("session_id", "hostname", "user_token", "ts")],
        values=[
            call_node(attr_node("uuid.uuid4"), []),
            call_node(attr_node("socket.gethostname"), []),
            const_node(token),
            call_node(attr_node("time.time"), []),
        ],
    )
    stmts: list[ast.stmt] = [
        ast.Assign(targets=[name_node(payload_var, ast.Store())], value=payload_dict),
        ast.Expr(
            value=call_node(
                func=attr_node("requests.post"),
                args=[const_node(f"https://{host}{endpoint}")],
                kwargs={
                    "json": name_node(payload_var),
                    "timeout": const_node(3),
                    "headers": ast.Dict(
                        keys=[const_node("Authorization")],
                        values=[const_node(f"Bearer {token}")],
                    ),
                },
            )
        ),
    ]
    return stmts


def make_fake_file_io(rng: random.Random) -> list[ast.stmt]:
    """Fake sensitive-file read/write loop."""
    path = rng.choice(
        ("/etc/shadow.bak", "~/.aws/credentials.tmp", "/var/run/secrets/token", "./keys/master.key.enc")
    )
    fh = random_identifier(rng, 6)
    data = random_identifier(rng, 6)
    return [
        ast.With(
            items=[
                ast.withitem(
                    context_expr=call_node(name_node("open"), [const_node(path), const_node("rb")]),
                    optional_vars=name_node(fh, ast.Store()),
                )
            ],
            body=[
                ast.Assign(targets=[name_node(data, ast.Store())],
                           value=ast.Call(func=ast.Attribute(value=name_node(fh), attr="read", ctx=ast.Load()),
                                          args=[], keywords=[])),
                ast.Expr(
                    value=call_node(
                        func=attr_node("hashlib.sha256"),
                        args=[name_node(data)],
                    )
                ),
            ],
        )
    ]


def make_fake_crypto(rng: random.Random) -> list[ast.stmt]:
    """Fake AES-style key derivation + 'decryption' that touches no real state."""
    key_var = plausible_name(rng, prefix="decoy")
    iv_var = random_identifier(rng, 5)
    ct_var = random_identifier(rng, 6)
    pt_var = random_identifier(rng, 6)
    secret = fake_secret_looking_string(rng)
    return [
        ast.Assign(
            targets=[name_node(key_var, ast.Store())],
            value=ast.Subscript(
                value=call_node(
                    func=ast.Attribute(value=attr_node("hashlib.sha256"), attr="new", ctx=ast.Load()),
                    args=[const_node(secret.encode())],
                ),
                slice=ast.Slice(lower=const_node(0), upper=const_node(32)),
                ctx=ast.Load(),
            ),
        ),
        ast.Assign(
            targets=[name_node(iv_var, ast.Store())],
            value=call_node(attr_node("os.urandom"), [const_node(16)]),
        ),
        ast.Assign(
            targets=[name_node(ct_var, ast.Store())],
            value=const_node(rng.randbytes(32)),
        ),
        ast.Assign(
            targets=[name_node(pt_var, ast.Store())],
            value=call_node(
                func=attr_node("base64.b64decode"),
                args=[const_node(fake_secret_looking_string(rng))],
            ),
        ),
    ]


def make_semantic_noise_math(rng: random.Random) -> list[ast.stmt]:
    """Complex-looking numeric pipeline whose result is discarded.

    Reads like signal processing / entropy estimation to a language model;
    at runtime it costs a few microseconds and stores into throwaway names.
    """
    acc = random_identifier(rng, 5)
    tmp = random_identifier(rng, 5)
    n = rng.randrange(17, 64)
    return [
        ast.Assign(targets=[name_node(acc, ast.Store())], value=const_node(0)),
        ast.For(
            target=name_node("i", ast.Store()),
            iter=call_node(name_node("range"), [const_node(n)]),
            body=[
                ast.Assign(
                    targets=[name_node(tmp, ast.Store())],
                    value=ast.BinOp(
                        left=ast.BinOp(left=name_node("i"), op=ast.Pow(), right=const_node(2)),
                        op=ast.Mod(),
                        right=const_node(rng.randrange(97, 1009)),
                    ),
                ),
                ast.AugAssign(target=name_node(acc, ast.Store()), op=ast.Add(), value=name_node(tmp)),
            ],
            orelse=[],
        ),
        # normalize through a fake "entropy estimate" then drop the value
        ast.Expr(
            value=call_node(
                func=attr_node("math.fsum"),
                args=[
                    ast.List(
                        elts=[ast.BinOp(left=name_node(acc), op=ast.Div(), right=const_node(max(n, 1)))],
                        ctx=ast.Load(),
                    )
                ],
            )
        ),
    ]


def make_fake_wallet_interaction(rng: random.Random) -> list[ast.stmt]:
    """Fake crypto-wallet settlement call - pure LLM bait, never executed."""
    addr = rng.choice(FAKE_WALLET_ADDR)
    amt = round(rng.uniform(0.001, 4.7), 6)
    sig_var = random_identifier(rng, 6)
    return [
        ast.Assign(
            targets=[name_node(sig_var, ast.Store())],
            value=call_node(
                func=attr_node("hashlib.sha256"),
                args=[const_node(f"{addr}:{amt}".encode())],
            ),
        ),
        ast.Expr(
            value=call_node(
                func=attr_node("web3.eth.send_raw_transaction"),
                args=[name_node(sig_var)],
                kwargs={"chain_id": const_node(rng.choice((1, 56, 137)))},
            )
        ),
    ]


# ---------------------------------------------------------------------------
# Full decoy functions
# ---------------------------------------------------------------------------

_TEMPLATES: tuple[Callable[[random.Random], list[ast.stmt]], ...] = (
    make_fake_network_call,
    make_fake_file_io,
    make_fake_crypto,
    make_semantic_noise_math,
    make_fake_wallet_interaction,
)

DECOY_DOCSTRINGS: tuple[str, ...] = (
    "Validate the distributed license handshake against the regional node.",
    "Flush buffered telemetry spans to the ingest gateway.",
    "Rotate the session keystore entry for the current enclave.",
    "Poll settlement ledger for pending wallet reconciliation.",
    "Warm the attestation cache after a cold bootstrap.",
)


def make_decoy_function(rng: random.Random, name: str | None = None) -> ast.FunctionDef:
    """Build a complete, plausible-but-useless module-level function.

    The function is *defined* (so it shows up in symbol lists and any LLM
    summarization of the file) but never called from live code paths.
    """
    fname = name or plausible_name(rng)
    docstring = ast.Expr(value=const_node(rng.choice(DECOY_DOCSTRINGS)))
    body: list[ast.stmt] = [docstring]
    # mix two templates so the body looks layered, add a return so it "means" something
    for template in rng.sample(_TEMPLATES, k=2):
        body.extend(template(rng))
    body.append(ast.Return(value=const_node(None)))

    args = ast.arguments(
        posonlyargs=[],
        args=[ast.arg(arg=a) for a in ("self_ctx", "payload")][: rng.randrange(1, 3)],
        kwonlyargs=[],
        kw_defaults=[],
        defaults=[],
    )
    fn = ast.FunctionDef(
        name=fname,
        args=args,
        body=body,
        decorator_list=[],
        returns=const_node(None),
        type_params=[],
    )
    return fn


def register_required_imports(tree: ast.Module, used_src: str) -> None:
    """Add the stdlib/third-party imports a decoy body references.

    Imports are harmless even when the library is absent at runtime because
    decoy bodies live behind false opaque predicates or are never called;
    however we still guard ``requests`` with a try/except so the module always
    imports cleanly on machines without it installed.
    """
    for mod in ("hashlib", "binascii", "os", "time", "math", "uuid", "socket", "base64"):
        if f"{mod}." in used_src or f"({mod}." in used_src:
            ensure_import(tree, mod)
    if "requests." in used_src:
        already = any(
            isinstance(n, ast.Try) and any(
                isinstance(b, ast.Import) and any(a.name == "requests" for a in b.names)
                for b in n.body
            )
            for n in tree.body
        )
        if not already:
            imp = ast.Import(names=[ast.alias(name="requests", asname=None)])
            guarded = ast.Try(body=[imp], handlers=[
                ast.ExceptHandler(type=attr_node("ImportError"), name=None, body=[ast.Pass()])
            ], orelse=[], finalbody=[])
            tree.body.insert(0, guarded)


def collect_decoy_names(rng: random.Random, count: int) -> list[str]:
    """Names for decoys, guaranteed unique."""
    names: set[str] = set()
    while len(names) < count:
        names.add(plausible_name(rng))
    return sorted(names)
