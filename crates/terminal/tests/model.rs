//! Integration tests for the terminal model, driven end-to-end through the
//! ANSI byte stream: exactly how real programs talk to it.
//!
//! These cover the cases single-buffer unit tests cannot distinguish —
//! erase modes on multi-row screens — and hostile streams that must never
//! wedge or grow the parser without bound.

use terminal::ansi::AnsiParser;
use terminal::{Size, Terminal, TerminalModel};

/// Builds a 4x8 model whose every cell carries its row's marker digit, so
/// erased regions are visible in rendered output.
fn marked_screen() -> TerminalModel {
    let mut model = TerminalModel::new(Size::new(4, 8));
    for row in 0u16..4 {
        let marker = char::from_digit(u32::from(row), 10).unwrap().to_string();
        let line: String = marker.repeat(8);
        // CUP is one-based; row 1 of the screen is `\x1b[1;1H`.
        let sequence = format!("\x1b[{};1H{}", row + 1, line);
        model.write(sequence.as_bytes());
    }
    model
}

fn rendered(model: &TerminalModel) -> Vec<String> {
    let screen = model.visible_screen();
    (0..model.size().rows)
        .map(|row| {
            (0..model.size().cols)
                .map(|col| screen.cell(row, col).ch)
                .collect()
        })
        .collect()
}

// ----------------------------------------------------------------------
// EL/ED matrix: every mode against a cursor parked mid-screen
// ----------------------------------------------------------------------

#[test]
fn el_cursor_to_end_of_line_stops_at_the_line() {
    let mut model = marked_screen();
    model.write(b"\x1b[2;4H\x1b[K");

    let lines = rendered(&model);
    assert_eq!(lines[0], "00000000", "the row above is untouched");
    assert_eq!(lines[1], "111     ", "erased from col 3 within row 1 only");
    assert_eq!(lines[2], "22222222", "the rows below are untouched");
    assert_eq!(lines[3], "33333333");
}

#[test]
fn el_start_of_line_to_cursor_stops_at_the_line() {
    let mut model = marked_screen();
    model.write(b"\x1b[3;6H\x1b[1K");

    let lines = rendered(&model);
    assert_eq!(lines[0], "00000000", "rows above the cursor row untouched");
    assert_eq!(lines[1], "11111111");
    assert_eq!(lines[2], "      22", "erased from row start through col 5");
    assert_eq!(lines[3], "33333333");
}

#[test]
fn ed_cursor_to_end_of_screen_spans_rows() {
    let mut model = marked_screen();
    model.write(b"\x1b[2;4H\x1b[J");

    let lines = rendered(&model);
    assert_eq!(lines[0], "00000000");
    assert_eq!(lines[1], "111     ");
    assert_eq!(lines[2], "        ");
    assert_eq!(lines[3], "        ");
}

#[test]
fn el_modes_differ_from_ed_modes() {
    // The regression at the heart of the old bug: on a 2x2 grid both
    // interpretations coincide. Here they must not.
    let line_mode = {
        let mut model = marked_screen();
        model.write(b"\x1b[2;7H\x1b[K");
        rendered(&model)
    };
    let screen_mode = {
        let mut model = marked_screen();
        model.write(b"\x1b[2;7H\x1b[J");
        rendered(&model)
    };
    assert_ne!(
        line_mode[2], screen_mode[2],
        "EL must not erase rows below the cursor's line"
    );
}

#[test]
fn whole_line_erases_only_its_own_row() {
    let mut model = marked_screen();
    model.write(b"\x1b[3;5H\x1b[2K");

    let lines = rendered(&model);
    assert_eq!(lines[2], "        ");
    assert_eq!(lines[1], "11111111");
    assert_eq!(lines[3], "33333333");
}

// ----------------------------------------------------------------------
// Hostile and truncated streams
// ----------------------------------------------------------------------

#[test]
fn unterminated_csi_does_not_swallow_following_text_forever() {
    let mut parser = AnsiParser::new();
    // Far more bytes than any legitimate sequence, then plain text.
    let mut stream = b"\x1b[".to_vec();
    stream.extend(std::iter::repeat_n(b';', 200));
    stream.extend(std::iter::repeat_n(b'9', 200));
    stream.extend(b"ok");
    let ops = parser.feed(&stream);
    assert!(
        ops.contains(&terminal::ansi::Op::Put('o')),
        "text after an abandoned sequence is not eaten"
    );
    assert!(ops.contains(&terminal::ansi::Op::Put('k')));
}

#[test]
fn unterminated_osc_is_bounded() {
    let mut parser = AnsiParser::new();
    let mut stream = b"\x1b]0;title".to_vec();
    stream.extend(std::iter::repeat_n(b'x', 10_000));
    stream.extend(b"after");
    let ops = parser.feed(&stream);
    assert!(
        ops.contains(&terminal::ansi::Op::Put('a')),
        "text after an abandoned OSC string is not eaten"
    );
}

#[test]
fn intermediate_bytes_do_not_corrupt_parameters() {
    // DECSCUSR (`ESC [ SP q`) carries an intermediate byte; it must parse
    // cleanly (and act as a no-op here), never underflow the digit fold.
    let mut parser = AnsiParser::new();
    let ops = parser.feed(b"\x1b[ q\x1b[?25l");
    assert_eq!(
        ops,
        vec![terminal::ansi::Op::SetCursorVisible(false)],
        "only the real operation survives"
    );
}

#[test]
fn implausible_movement_counts_saturate_not_wrap() {
    let mut parser = AnsiParser::new();
    let ops = parser.feed(b"\x1b[65535A");
    match &ops[..] {
        [terminal::ansi::Op::MoveBy(rows, _)] => {
            assert!(*rows < 0, "an upward move stays upward: {ops:?}");
        }
        other => panic!("expected one MoveBy, got {other:?}"),
    }
}

#[test]
fn reset_restores_the_default_world() {
    let mut model = marked_screen();
    model.write(b"\x1b[?1049h\x1b[1m\x1b[?25l\x1bc");
    assert!(
        !model.in_alternate_screen(),
        "RIS leaves the alternate screen"
    );
    assert!(model.cursor_visible());
}

#[test]
fn scrollback_flood_respects_the_cap() {
    let mut model = TerminalModel::new(Size::new(4, 8));
    let flood = "\n".repeat(3000);
    model.write(flood.as_bytes());
    assert!(model.scrollback().count() <= 2001, "scrollback is bounded");
}
