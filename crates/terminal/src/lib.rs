#![warn(missing_docs)]

//! The Terminal layer of the Virtual Computing Engine (VCE).
//!
//! This crate implements the **Terminal** layer of the architecture described
//! in `vce_tech_spec.md` (spec §31–§36): a virtual terminal model with screen
//! buffers, cursor, scrollback, alternate screen, ANSI/VT-style control
//! sequence parsing, and structured key events.
//!
//! The model is pure state — it never touches a host terminal. A host
//! adapter (an application) feeds parsed [`KeyEvent`]s in and renders the
//! screen buffers out; the Shell and interactive programs (like `nano`)
//! consume the [`Terminal`] facade.
//!
//! # Modules
//!
//! - [`key`] — structured key events and parsing of host byte sequences.
//! - [`screen`] — cells, styles, and screen buffers.
//! - [`ansi`] — a control-sequence parser writing into a screen buffer.
//! - [`terminal`] — the [`Terminal`] facade and [`TerminalModel`].

pub mod ansi;
pub mod key;
pub mod screen;
pub mod terminal;

pub use crate::key::{Key, KeyEvent, KeyEventParser};
pub use crate::screen::{Cell, Color, ScreenBuffer, Size, Style};
pub use crate::terminal::{InputMode, Terminal, TerminalModel};

/// The default screen width (columns) at boot.
pub const DEFAULT_COLUMNS: u16 = 80;

/// The default screen height (rows) at boot.
pub const DEFAULT_ROWS: u16 = 24;
