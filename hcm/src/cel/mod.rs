//! CEL, the Common Expression Language, as Envoy evaluates it over a stream's attributes:
//! <https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/advanced/attributes>.
//! Expressions come as text or as the tree a parser made of text, and are evaluated as cel-cpp,
//! which Envoy links, evaluates them.

pub mod ast;
pub mod attributes;
pub mod export;
pub mod parser;
pub mod program;
mod strings;
pub(crate) mod time;
pub mod value;

pub use program::{Options, Program};

#[cfg(test)]
pub(crate) mod tests;
