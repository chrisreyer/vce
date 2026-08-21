//! Cells, styles, and screen buffers.

/// The dimensions of a screen, in rows and columns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Size {
    /// The number of rows (height).
    pub rows: u16,
    /// The number of columns (width).
    pub cols: u16,
}

impl Size {
    /// Creates a size.
    pub fn new(rows: u16, cols: u16) -> Self {
        Self { rows, cols }
    }
}

/// An ANSI color.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Color {
    /// The terminal's default foreground/background color.
    Default,
    /// A standard color (0–7) or bright color (8–15).
    Standard(u8),
    /// A 24-bit color.
    Rgb(u8, u8, u8),
}

/// Text style attributes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Style {
    /// The foreground color.
    pub fg: Color,
    /// The background color.
    pub bg: Color,
    /// Bold / intense.
    pub bold: bool,
    /// Underline.
    pub underline: bool,
    /// Reverse video.
    pub reverse: bool,
}

impl Style {
    /// The default style (default colors, no attributes).
    pub fn plain() -> Self {
        Self {
            fg: Color::Default,
            bg: Color::Default,
            bold: false,
            underline: false,
            reverse: false,
        }
    }
}

impl Default for Style {
    fn default() -> Self {
        Self::plain()
    }
}

/// One screen cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cell {
    /// The displayed character (a space for empty cells).
    pub ch: char,
    /// The cell's style.
    pub style: Style,
}

impl Cell {
    /// A blank cell in the plain style.
    pub fn blank() -> Self {
        Self {
            ch: ' ',
            style: Style::plain(),
        }
    }
}

impl Default for Cell {
    fn default() -> Self {
        Self::blank()
    }
}

/// A rectangular grid of cells with a cursor.
///
/// The cursor is stored in the same coordinate space as the cells: rows and
/// columns are zero-based, the cursor sits *on* a cell.
#[derive(Clone, Debug)]
pub struct ScreenBuffer {
    rows: u16,
    cols: u16,
    cells: Vec<Cell>,
    cursor_row: u16,
    cursor_col: u16,
    /// Whether the cursor has written in the last column and will wrap on
    /// the next write or line feed.
    wrap_pending: bool,
}

impl ScreenBuffer {
    /// Creates a blank buffer of the given size with the cursor at the
    /// origin (top-left).
    ///
    /// Degenerate sizes (zero rows or columns, as a host terminal may report
    /// before its window is sized) are clamped to a minimum of 1×1 so every
    /// operation is well-defined.
    pub fn new(size: Size) -> Self {
        let rows = size.rows.max(1);
        let cols = size.cols.max(1);
        Self {
            rows,
            cols,
            cells: vec![Cell::blank(); usize::from(rows) * usize::from(cols)],
            cursor_row: 0,
            cursor_col: 0,
            wrap_pending: false,
        }
    }

    /// The buffer size.
    pub fn size(&self) -> Size {
        Size::new(self.rows, self.cols)
    }

    /// Resizes the buffer, clamping the cursor and preserving content that
    /// fits.
    pub fn resize(&mut self, size: Size) {
        let mut resized = Self::new(size);
        let rows = usize::from(self.rows.min(size.rows));
        let cols = usize::from(self.cols.min(size.cols));
        for row in 0..rows {
            for col in 0..cols {
                resized.cells[row * usize::from(size.cols) + col] =
                    self.cells[row * usize::from(self.cols) + col];
            }
        }
        resized.cursor_row = self.cursor_row.min(size.rows.saturating_sub(1));
        resized.cursor_col = self.cursor_col.min(size.cols.saturating_sub(1));
        *self = resized;
    }

    /// The cell at the cursor.
    pub fn cursor_cell(&self) -> Cell {
        self.cell(self.cursor_row, self.cursor_col)
    }

    /// The cell at a position.
    pub fn cell(&self, row: u16, col: u16) -> Cell {
        self.cells
            .get(usize::from(row) * usize::from(self.cols) + usize::from(col))
            .copied()
            .unwrap_or(Cell::blank())
    }

    /// Writes a cell at the cursor, with the given style, advancing the
    /// cursor (wrapping at the right edge).
    ///
    /// Wrapping is *pending* (the VT behavior): after writing in the last
    /// column the cursor stays there and the wrap happens on the next write
    /// or line feed. A full-width line therefore occupies exactly one row,
    /// and a trailing `\n` moves to the next line without double-advancing
    /// the scrollback.
    ///
    /// When the write scrolls the buffer, the dropped line is returned for
    /// scrollback capture.
    pub fn put(&mut self, ch: char, style: Style) -> Vec<Cell> {
        if self.wrap_pending {
            self.cursor_col = 0;
            self.cursor_row += 1;
            self.wrap_pending = false;
            if self.cursor_row >= self.rows {
                self.cursor_row = self.rows - 1;
                let dropped = self.scroll_up();
                let index = usize::from(self.cursor_row) * usize::from(self.cols);
                self.cells[index] = Cell { ch, style };
                self.cursor_col = 1;
                return dropped;
            }
        }
        let index =
            usize::from(self.cursor_row) * usize::from(self.cols) + usize::from(self.cursor_col);
        if let Some(cell) = self.cells.get_mut(index) {
            *cell = Cell { ch, style };
        }
        self.cursor_col += 1;
        if self.cursor_col >= self.cols {
            self.cursor_col = self.cols - 1;
            self.wrap_pending = true;
        }
        Vec::new()
    }

    /// Sets the cursor position, clamped to the buffer. Explicit cursor
    /// placement cancels any pending wrap.
    pub fn move_cursor(&mut self, row: u16, col: u16) {
        self.cursor_row = row.min(self.rows.saturating_sub(1));
        self.cursor_col = col.min(self.cols.saturating_sub(1));
        self.wrap_pending = false;
    }

    /// Returns the cursor position.
    pub fn cursor(&self) -> (u16, u16) {
        (self.cursor_row, self.cursor_col)
    }

    /// Moves the cursor relative to its current position, clamping the
    /// result.
    pub fn move_cursor_by(&mut self, rows: i16, cols: i16) {
        let row = i32::from(self.cursor_row) + i32::from(rows);
        let col = i32::from(self.cursor_col) + i32::from(cols);
        self.move_cursor(
            row.clamp(0, i32::from(self.rows) - 1) as u16,
            col.clamp(0, i32::from(self.cols) - 1) as u16,
        );
    }

    /// Erases cells and returns the erased rows for scrollback capture.
    ///
    /// `mode` follows the ANSI `EL`/`ED` conventions.
    pub fn erase(&mut self, mode: EraseMode) -> Vec<Vec<Cell>> {
        match mode {
            EraseMode::CursorToEndOfLine => {
                let start = usize::from(self.cursor_row) * usize::from(self.cols)
                    + usize::from(self.cursor_col);
                for cell in &mut self.cells[start..] {
                    *cell = Cell::blank();
                }
            }
            EraseMode::StartOfLineToCursor => {
                let end = usize::from(self.cursor_row) * usize::from(self.cols)
                    + usize::from(self.cursor_col)
                    + 1;
                for cell in &mut self.cells[..end] {
                    *cell = Cell::blank();
                }
            }
            EraseMode::WholeLine => {
                let start = usize::from(self.cursor_row) * usize::from(self.cols);
                for cell in &mut self.cells[start..start + usize::from(self.cols)] {
                    *cell = Cell::blank();
                }
            }
            EraseMode::CursorToEndOfScreen => {
                let start = usize::from(self.cursor_row) * usize::from(self.cols)
                    + usize::from(self.cursor_col);
                for cell in &mut self.cells[start..] {
                    *cell = Cell::blank();
                }
            }
            EraseMode::StartOfScreenToCursor => {
                let end = usize::from(self.cursor_row) * usize::from(self.cols)
                    + usize::from(self.cursor_col)
                    + 1;
                for cell in &mut self.cells[..end] {
                    *cell = Cell::blank();
                }
            }
            EraseMode::WholeScreen => {
                for cell in &mut self.cells {
                    *cell = Cell::blank();
                }
            }
            EraseMode::Scrollback => {}
        }
        Vec::new()
    }

    /// Inserts `count` blank cells at the cursor, shifting the rest of the
    /// line right (ICH).
    pub fn insert_cells(&mut self, count: u16) {
        let count = usize::from(count.min(self.cols));
        let row_start = usize::from(self.cursor_row) * usize::from(self.cols);
        let col = usize::from(self.cursor_col);
        let row_end = row_start + usize::from(self.cols);
        let insert = count.min(usize::from(self.cols) - col);
        for index in (row_start + col..row_end - insert).rev() {
            self.cells[index + insert] = self.cells[index];
        }
        for cell in &mut self.cells[row_start + col..row_start + col + insert] {
            *cell = Cell::blank();
        }
    }

    /// Deletes `count` cells at the cursor, shifting the rest of the line
    /// left (DCH).
    pub fn delete_cells(&mut self, count: u16) {
        let count = usize::from(count.min(self.cols));
        let row_start = usize::from(self.cursor_row) * usize::from(self.cols);
        let col = usize::from(self.cursor_col);
        let row_end = row_start + usize::from(self.cols);
        let delete = count.min(usize::from(self.cols) - col);
        for index in row_start + col..row_end - delete {
            self.cells[index] = self.cells[index + delete];
        }
        for cell in &mut self.cells[row_end - delete..row_end] {
            *cell = Cell::blank();
        }
    }

    /// Inserts `count` blank lines at the cursor, shifting the rest down
    /// (IL); lines pushed past the bottom are dropped.
    pub fn insert_lines(&mut self, count: u16) {
        let count = usize::from(count).min(usize::from(self.rows) - usize::from(self.cursor_row));
        let cols = usize::from(self.cols);
        let rows = usize::from(self.rows);
        let at = usize::from(self.cursor_row);
        for index in (at..rows - count).rev() {
            let source = index * cols;
            let target = (index + count) * cols;
            for col in 0..cols {
                self.cells[target + col] = self.cells[source + col];
            }
        }
        for index in at..at + count {
            for col in 0..cols {
                self.cells[index * cols + col] = Cell::blank();
            }
        }
    }

    /// Deletes `count` lines at the cursor, shifting the rest up and
    /// filling the bottom with blanks (DL).
    pub fn delete_lines(&mut self, count: u16) {
        let count = usize::from(count).min(usize::from(self.rows) - usize::from(self.cursor_row));
        let cols = usize::from(self.cols);
        let rows = usize::from(self.rows);
        let at = usize::from(self.cursor_row);
        for index in at..rows - count {
            let source = (index + count) * cols;
            let target = index * cols;
            for col in 0..cols {
                self.cells[target + col] = self.cells[source + col];
            }
        }
        for index in rows - count..rows {
            for col in 0..cols {
                self.cells[index * cols + col] = Cell::blank();
            }
        }
    }

    /// Scrolls the buffer up by one line, dropping the top line.
    ///
    /// The dropped line is returned so the model can capture it into
    /// scrollback.
    pub fn scroll_up(&mut self) -> Vec<Cell> {
        let cols = usize::from(self.cols);
        let dropped: Vec<Cell> = self.cells[..cols].to_vec();
        self.cells.drain(..cols);
        self.cells.extend(std::iter::repeat_n(Cell::blank(), cols));
        dropped
    }

    /// Returns the visible rows as cell rows.
    pub fn rows(&self) -> impl Iterator<Item = &[Cell]> {
        let cols = usize::from(self.cols);
        self.cells.chunks_exact(cols)
    }

    /// Renders the buffer as plain text (styles dropped), useful for tests
    /// and non-interactive fallbacks.
    pub fn to_text(&self) -> String {
        let mut text = String::new();
        for (index, cell) in self.cells.iter().enumerate() {
            if index % usize::from(self.cols) == 0 && index > 0 {
                text.push('\n');
            }
            text.push(cell.ch);
        }
        text
    }
}

/// The ANSI erase modes (`EL` and `ED`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EraseMode {
    /// From the cursor to the end of the line.
    CursorToEndOfLine,
    /// From the start of the line to the cursor.
    StartOfLineToCursor,
    /// The whole line.
    WholeLine,
    /// From the cursor to the end of the screen.
    CursorToEndOfScreen,
    /// From the start of the screen to the cursor.
    StartOfScreenToCursor,
    /// The whole screen.
    WholeScreen,
    /// The scrollback buffer only.
    Scrollback,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_buffer_is_blank() {
        let buffer = ScreenBuffer::new(Size::new(3, 4));
        assert_eq!(buffer.to_text(), "    \n    \n    ");
        assert_eq!(buffer.cursor(), (0, 0));
    }

    #[test]
    fn put_advances_and_wraps() {
        let mut buffer = ScreenBuffer::new(Size::new(2, 3));
        for ch in ['a', 'b', 'c', 'd'] {
            buffer.put(ch, Style::plain());
        }
        assert_eq!(buffer.cursor(), (1, 1));
        assert_eq!(buffer.cell(0, 2).ch, 'c');
        assert_eq!(buffer.cell(1, 0).ch, 'd');
    }

    #[test]
    fn scrolling_drops_the_top_line() {
        let mut buffer = ScreenBuffer::new(Size::new(2, 2));
        buffer.put('a', Style::plain());
        buffer.put('b', Style::plain());
        // The wrap is pending: the cursor stays in the last column and a
        // full-width line occupies exactly one row until the next write.
        assert_eq!(buffer.cursor(), (0, 1));
        assert_eq!(buffer.cell(0, 0).ch, 'a');
        assert_eq!(buffer.cell(0, 1).ch, 'b');
        let dropped = buffer.scroll_up();
        assert_eq!(dropped[0].ch, 'a');
        assert_eq!(dropped[1].ch, 'b');
        assert_eq!(buffer.to_text(), "  \n  ");
        // The pending wrap fires on the next write.
        buffer.put('a', Style::plain());
        buffer.put('b', Style::plain());
        buffer.put('c', Style::plain());
        assert_eq!(buffer.cursor(), (1, 1));
        assert_eq!(buffer.cell(1, 0).ch, 'c');
    }

    #[test]
    fn insert_and_delete_cells_and_lines() {
        let mut buffer = ScreenBuffer::new(Size::new(3, 5));
        for (index, ch) in "abcde".chars().enumerate() {
            buffer.move_cursor(0, index as u16);
            buffer.put(ch, Style::plain());
        }
        buffer.move_cursor(0, 1);
        buffer.insert_cells(2);
        let row: String = buffer.rows().next().unwrap().iter().map(|c| c.ch).collect();
        // Cells pushed past the right edge are dropped.
        assert_eq!(row, "a  bc");
        buffer.move_cursor(0, 1);
        buffer.delete_cells(2);
        let row: String = buffer.rows().next().unwrap().iter().map(|c| c.ch).collect();
        assert_eq!(row, "abc  ");
        // Insert lines at the top pushes everything down.
        buffer.move_cursor(0, 0);
        buffer.insert_lines(1);
        let rows: Vec<String> = buffer
            .rows()
            .map(|r| r.iter().map(|c| c.ch).collect::<String>())
            .collect();
        assert_eq!(rows[0], "     ");
        assert_eq!(rows[1], "abc  ");
        // Delete lines pulls everything up.
        buffer.move_cursor(0, 0);
        buffer.delete_lines(1);
        let rows: Vec<String> = buffer
            .rows()
            .map(|r| r.iter().map(|c| c.ch).collect::<String>())
            .collect();
        assert_eq!(rows[0], "abc  ");
    }

    #[test]
    fn resize_preserves_content() {
        let mut buffer = ScreenBuffer::new(Size::new(2, 2));
        buffer.put('a', Style::plain());
        buffer.put('b', Style::plain());
        buffer.resize(Size::new(1, 4));
        assert_eq!(buffer.to_text(), "ab  ");
    }

    #[test]
    fn erase_modes_clear_the_right_regions() {
        let mut buffer = ScreenBuffer::new(Size::new(2, 2));
        buffer.put('a', Style::plain());
        buffer.put('b', Style::plain());
        buffer.move_cursor(0, 1);
        buffer.erase(EraseMode::CursorToEndOfLine);
        assert_eq!(buffer.to_text(), "a \n  ");
    }
}
