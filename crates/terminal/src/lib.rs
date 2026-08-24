#![warn(missing_docs)]

//! The Terminal layer of the Virtual Computing Engine (VCE).
//!
//! This crate implements the **Terminal** layer of the Virtual Computing
//! Engine: the reference implementation of the engine's generic terminal
//! interface (`engine::io::Terminal`). It provides
//! screen buffers, cursor, scrollback, alternate screen, ANSI/VT-style
//! control sequence parsing, and host byte-sequence key parsing.
//!
//! The model is pure state — it never touches a host terminal. A host
//! adapter (an application) feeds parsed [`KeyEvent`]s in and renders the
//! screen buffers out; the Shell and interactive programs (like `nano`)
//! consume the [`Terminal`] facade. The interface and its data types
//! ([`Key`], [`KeyEvent`], [`Size`], [`InputMode`]) live in the Engine, so
//! the OS and Shell layers depend only on `engine`; this crate is where the
//! rendering lives.
//!
//! # Modules
//!
//! - [`key`] — host byte-sequence parsing into [`KeyEvent`]s.
//! - [`screen`] — cells, styles, and screen buffers.
//! - [`ansi`] — a control-sequence parser writing into a screen buffer.
//! - [`terminal`] — the [`TerminalModel`], the reference [`Terminal`] implementation.

pub mod ansi;
pub mod key;
pub mod screen;
pub mod terminal;

pub use crate::key::KeyEventParser;
pub use crate::screen::{Cell, Color, ScreenBuffer, Style};
pub use crate::terminal::{SCROLLBACK_LIMIT, TerminalModel};
pub use engine::io::{InputMode, Key, KeyEvent, Size, Terminal};

/// The default screen width (columns) at boot.
pub const DEFAULT_COLUMNS: u16 = 80;

/// The default screen height (rows) at boot.
pub const DEFAULT_ROWS: u16 = 24;
