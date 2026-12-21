//! NeuroCloak binary decoy injection core.
//!
//! Exposes one function to Python:
//!
//! ```python
//! from neurocloak import _rust_bin
//! report_json = _rust_bin.poison_binary("in.bin", "out.bin", seed=0xC0FFEE,
//!                                       n_symbols=6, n_strings=8)
//! ```
//!
//! The module is compiled as a PyO3 `cdylib` named `_rust_bin` and picked up
//! automatically by :mod:`neurocloak.binary_poison` when present.  When it is
//! absent the Python side transparently falls back to LIEF / overlay appender.

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;

mod binary_poison;

use binary_poison::{poison_binary, PoisonReport};

/// Poison an ELF/PE/Mach-O file with a `.neurocloak_decoy` section full of
/// fake symbols and suggestive strings.  Returns a JSON report string so the
/// Python side never needs custom type bindings.
#[pyfunction]
#[pyo3(signature = (input_path, output_path, seed, n_symbols=6, n_strings=8))]
fn poison_binary_py(
    input_path: &str,
    output_path: &str,
    seed: u64,
    n_symbols: usize,
    n_strings: usize,
) -> PyResult<String> {
    let result: std::result::Result<PoisonReport, String> =
        poison_binary(input_path, output_path, seed, n_symbols, n_strings);
    match result {
        Ok(report) => serde_json::to_string(&report).map_err(|e| {
            PyRuntimeError::new_err(format!("serialization failed: {e}"))
        }),
        Err(msg) => Err(PyRuntimeError::new_err(msg)),
    }
}

/// Return the crate version so `neurocloak info` can display it.
#[pyfunction]
fn core_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// NeuroCloak Rust binary core.
#[pymodule]
#[pyo3(name = "_rust_bin")]
fn rust_bin(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(poison_binary_py, m)?)?;
    m.add_function(wrap_pyfunction!(core_version, m)?)?;
    m.add("__doc__", "NeuroCloak binary decoy injection core (Rust)")?;
    Ok(())
}
