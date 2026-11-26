//! The `sed` command: GNU stream editing.
//!
//! Supports what administrators actually type: `-n`, `-i[SUFFIX]`, `-E`/`-r`,
//! `-e`, reading files or standard input; addresses (`N`, `$`, `/re/`,
//! `/re/I`, ranges `a,b` and `a,+N`, negation `!`); and the commands
//! `s///` (flags `g`, `p`, `I`, `N`), `d`, `p`, `q`, `Q`, `a`, `i`, `c`,
//! `=`, and `y`. Patterns are POSIX regular expressions
//! ([`crate::unix::pattern`]). Grouping with `{}` is not implemented and is
//! reported as an unknown command rather than misinterpreted.

use regex::Regex;

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};
use crate::unix::pattern::{self, Dialect};

/// The `sed` command.
pub struct Sed;

impl Command for Sed {
    fn name(&self) -> &'static str {
        "sed"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut quiet = false;
        let mut in_place: Option<String> = None;
        let mut dialect = Dialect::Basic;
        let mut scripts: Vec<String> = Vec::new();
        let mut files: Vec<String> = Vec::new();
        let args: Vec<String> = context.argv.iter().skip(1).cloned().collect();
        let mut index = 0;
        let mut options_done = false;
        while index < args.len() {
            let arg = &args[index];
            index += 1;
            if options_done || arg == "-" || !arg.starts_with('-') {
                files.push(arg.clone());
                continue;
            }
            if arg == "--" {
                options_done = true;
                continue;
            }
            if let Some(long) = arg.strip_prefix("--") {
                match long.split_once('=') {
                    Some(("in-place", suffix)) => in_place = Some(suffix.to_owned()),
                    Some(("expression", script)) => scripts.push(script.to_owned()),
                    None if long == "in-place" => in_place = Some(String::new()),
                    None if long == "quiet" || long == "silent" => quiet = true,
                    None if long == "regexp-extended" => dialect = Dialect::Extended,
                    None if long == "expression" => match args.get(index) {
                        Some(script) => {
                            scripts.push(script.clone());
                            index += 1;
                        }
                        None => {
                            return usage(context, "option '--expression' requires an argument");
                        }
                    },
                    _ => return usage(context, &format!("unrecognized option '{arg}'")),
                }
                continue;
            }
            let flags: Vec<char> = arg[1..].chars().collect();
            let mut position = 0;
            while position < flags.len() {
                match flags[position] {
                    'n' => quiet = true,
                    'E' | 'r' => dialect = Dialect::Extended,
                    's' => {}
                    'i' => {
                        // GNU attaches the optional suffix (`-i.bak`); BSD
                        // (macOS) takes it as the next argument, so the
                        // no-backup form there is `-i ''`.
                        let attached: String = flags[position + 1..].iter().collect();
                        in_place = Some(if attached.is_empty() && context.os.name() == "macOS" {
                            let suffix = args.get(index).cloned().unwrap_or_default();
                            index += 1;
                            suffix
                        } else {
                            attached
                        });
                        break;
                    }
                    'e' => {
                        let rest: String = flags[position + 1..].iter().collect();
                        if !rest.is_empty() {
                            scripts.push(rest);
                        } else if let Some(script) = args.get(index) {
                            scripts.push(script.clone());
                            index += 1;
                        } else {
                            return usage(context, "option requires an argument -- 'e'");
                        }
                        break;
                    }
                    other => return usage(context, &format!("invalid option -- '{other}'")),
                }
                position += 1;
            }
        }
        if scripts.is_empty() {
            if files.is_empty() {
                return usage(context, "no script specified");
            }
            scripts.push(files.remove(0));
        }
        let mut program = match parse_program(&scripts.join("\n"), dialect) {
            Ok(program) => program,
            Err(message) => {
                let _ = context
                    .stderr
                    .write(format!("sed: -e expression #1, char 0: {message}\n").as_bytes());
                return Ok(ExitStatus::FAILURE);
            }
        };

        let mut status = ExitStatus::SUCCESS;
        if let Some(suffix) = in_place {
            if files.is_empty() {
                let _ = context.stderr.write(b"sed: no input files\n");
                return Ok(ExitStatus::FAILURE);
            }
            for file in &files {
                let Some(text) = read_input(context, file, &mut status) else {
                    continue;
                };
                program.reset();
                let output = program.run(&[text.as_str()], quiet);
                if let Err(error) = write_in_place(context, file, &suffix, &text, &output.text) {
                    let _ = context
                        .stderr
                        .write(format!("sed: couldn't edit {file}: {error}\n").as_bytes());
                    status = ExitStatus::new(4);
                }
                if let Some(code) = output.exit {
                    return Ok(ExitStatus::new(code));
                }
            }
            return Ok(status);
        }

        if files.is_empty() {
            files.push("-".to_owned());
        }
        let mut inputs = Vec::new();
        for file in &files {
            if let Some(text) = read_input(context, file, &mut status) {
                inputs.push(text);
            }
        }
        let borrowed: Vec<&str> = inputs.iter().map(String::as_str).collect();
        let output = program.run(&borrowed, quiet);
        let _ = context.stdout.write(output.text.as_bytes());
        Ok(output.exit.map_or(status, ExitStatus::new))
    }
}

fn usage(
    context: &mut CommandContext<'_, '_, '_, '_>,
    message: &str,
) -> Result<ExitStatus, OsError> {
    let _ = context.stderr.write(
        format!(
            "sed: {message}\nUsage: sed [OPTION]... {{script-only-if-no-other-script}} [input-file]...\n"
        )
        .as_bytes(),
    );
    Ok(ExitStatus::FAILURE)
}

fn read_input(
    context: &mut CommandContext<'_, '_, '_, '_>,
    file: &str,
    status: &mut ExitStatus,
) -> Option<String> {
    if file == "-" {
        let mut bytes = Vec::new();
        let _ = context.stdin.read_to_end(&mut bytes);
        return Some(String::from_utf8_lossy(&bytes).into_owned());
    }
    let actor = Some(context.credentials.actor());
    let result = context.resolve_path(file).and_then(|path| {
        let object = context.os.engine().lookup(actor, &path)?;
        Ok(context.os.engine().read(actor, object)?)
    });
    match result {
        Ok(Some(bytes)) => Some(String::from_utf8_lossy(&bytes).into_owned()),
        Ok(None) => {
            let _ = context
                .stderr
                .write(format!("sed: couldn't edit {file}: not a regular file\n").as_bytes());
            *status = ExitStatus::new(4);
            None
        }
        Err(error) => {
            let _ = context
                .stderr
                .write(format!("sed: can't read {file}: {error}\n").as_bytes());
            *status = ExitStatus::USAGE;
            None
        }
    }
}

fn write_in_place(
    context: &mut CommandContext<'_, '_, '_, '_>,
    file: &str,
    suffix: &str,
    original: &str,
    text: &str,
) -> Result<(), OsError> {
    let actor = Some(context.credentials.actor());
    let path = context.resolve_path(file)?;
    let object = context.os.engine().lookup(actor, &path)?;
    if !suffix.is_empty() {
        let backup = if suffix.contains('*') {
            suffix.replace('*', path.name().unwrap_or(file))
        } else {
            format!("{file}{suffix}")
        };
        let backup_path = context.resolve_path(&backup)?;
        match context.os.engine().lookup(actor, &backup_path) {
            Ok(existing) => {
                context
                    .os
                    .engine()
                    .write(actor, existing, original.as_bytes().to_vec())?;
            }
            Err(_) => {
                let parent_path = backup_path.parent().unwrap_or_else(|| path.clone());
                let parent = context.os.engine().lookup(actor, &parent_path)?;
                let name = engine::Name::new(backup_path.name().unwrap_or(&backup))?;
                context.os.create_file(
                    context.credentials,
                    parent,
                    name,
                    Some(original.as_bytes().to_vec()),
                    crate::unix::mode::FileMode::FILE_644,
                )?;
            }
        }
    }
    context
        .os
        .engine()
        .write(actor, object, text.as_bytes().to_vec())?;
    Ok(())
}

/// A line selector.
enum Address {
    Line(usize),
    Last,
    Pattern(Regex),
}

/// The end of a range.
enum RangeEnd {
    Address(Address),
    Relative(usize),
}

enum Replacement {
    Literal(String),
    Whole,
    Group(usize),
}

enum Action {
    Substitute {
        regex: Regex,
        replacement: Vec<Replacement>,
        global: bool,
        occurrence: usize,
        print: bool,
    },
    Translate(Vec<(char, char)>),
    Delete,
    Print,
    LineNumber,
    Quit {
        code: u8,
        print: bool,
    },
    Append(String),
    Insert(String),
    Change(String),
}

struct Item {
    start: Option<Address>,
    end: Option<RangeEnd>,
    negate: bool,
    action: Action,
    /// `Some` while a range is open; the inner value is the closing line
    /// of a relative (`,+N`) range.
    active_until: Option<Option<usize>>,
}

struct Program {
    items: Vec<Item>,
}

struct Output {
    text: String,
    exit: Option<u8>,
}

fn emit(out: &mut String, text: &str) {
    out.push_str(text);
    out.push('\n');
}

impl Program {
    fn reset(&mut self) {
        for item in &mut self.items {
            item.active_until = None;
        }
    }

    /// Runs the program over the concatenated inputs.
    fn run(&mut self, inputs: &[&str], quiet: bool) -> Output {
        let lines: Vec<&str> = inputs.iter().flat_map(|text| text.lines()).collect();
        let ends_with_newline = inputs
            .iter()
            .rev()
            .find(|text| !text.is_empty())
            .is_none_or(|text| text.ends_with('\n'));
        let total = lines.len();
        let mut out = String::new();
        for (offset, line) in lines.iter().enumerate() {
            let number = offset + 1;
            let mut space = (*line).to_owned();
            let mut appended: Vec<String> = Vec::new();
            let mut autoprint = !quiet;
            let mut quit: Option<(u8, bool)> = None;
            for item in &mut self.items {
                if !item.selects(number, total, &space) {
                    continue;
                }
                match &item.action {
                    Action::Substitute {
                        regex,
                        replacement,
                        global,
                        occurrence,
                        print,
                    } => {
                        if let Some(result) =
                            substitute(&space, regex, replacement, *global, *occurrence)
                        {
                            space = result;
                            if *print {
                                emit(&mut out, &space);
                            }
                        }
                    }
                    Action::Translate(pairs) => {
                        space = space
                            .chars()
                            .map(|ch| {
                                pairs
                                    .iter()
                                    .find(|(from, _)| *from == ch)
                                    .map_or(ch, |pair| pair.1)
                            })
                            .collect();
                    }
                    Action::Delete => {
                        autoprint = false;
                        break;
                    }
                    Action::Print => emit(&mut out, &space),
                    Action::LineNumber => emit(&mut out, &number.to_string()),
                    Action::Append(text) => appended.push(text.clone()),
                    Action::Insert(text) => emit(&mut out, text),
                    Action::Change(text) => {
                        emit(&mut out, text);
                        autoprint = false;
                        break;
                    }
                    Action::Quit { code, print } => {
                        quit = Some((*code, *print));
                        break;
                    }
                }
            }
            if autoprint && quit.is_none_or(|(_, print)| print) {
                emit(&mut out, &space);
            }
            for text in appended {
                emit(&mut out, &text);
            }
            if let Some((code, _)) = quit {
                return Output {
                    text: out,
                    exit: (code != 0).then_some(code),
                };
            }
        }
        if !ends_with_newline && out.ends_with('\n') {
            out.pop();
        }
        Output {
            text: out,
            exit: None,
        }
    }
}

impl Address {
    fn matches(&self, number: usize, total: usize, line: &str) -> bool {
        match self {
            Address::Line(target) => *target == number,
            Address::Last => number == total,
            Address::Pattern(regex) => regex.is_match(line),
        }
    }
}

impl Item {
    fn selects(&mut self, number: usize, total: usize, line: &str) -> bool {
        let selected = match (&self.start, &self.end) {
            (None, _) => true,
            (Some(start), None) => start.matches(number, total, line),
            (Some(start), Some(end)) => {
                if let Some(until) = self.active_until {
                    let closes = match (end, until) {
                        (RangeEnd::Relative(_), Some(last)) => number >= last,
                        (RangeEnd::Relative(_), None) => true,
                        (RangeEnd::Address(Address::Line(last)), _) => number >= *last,
                        (RangeEnd::Address(address), _) => address.matches(number, total, line),
                    };
                    if closes {
                        self.active_until = None;
                    }
                    true
                } else if start.matches(number, total, line) {
                    self.active_until = match end {
                        RangeEnd::Relative(count) => (*count > 0).then_some(Some(number + count)),
                        RangeEnd::Address(Address::Line(last)) => (*last > number).then_some(None),
                        RangeEnd::Address(Address::Last) => (number < total).then_some(None),
                        RangeEnd::Address(Address::Pattern(_)) => Some(None),
                    };
                    true
                } else {
                    false
                }
            }
        };
        selected != self.negate
    }
}

fn substitute(
    line: &str,
    regex: &Regex,
    replacement: &[Replacement],
    global: bool,
    occurrence: usize,
) -> Option<String> {
    let mut result = String::new();
    let mut last = 0;
    let mut count = 0;
    let mut replaced = false;
    for captures in regex.captures_iter(line) {
        let whole = captures.get(0)?;
        count += 1;
        if count < occurrence {
            continue;
        }
        result.push_str(&line[last..whole.start()]);
        for part in replacement {
            match part {
                Replacement::Literal(text) => result.push_str(text),
                Replacement::Whole => result.push_str(whole.as_str()),
                Replacement::Group(index) => {
                    result.push_str(captures.get(*index).map_or("", |group| group.as_str()));
                }
            }
        }
        last = whole.end();
        replaced = true;
        if !global {
            break;
        }
    }
    replaced.then(|| {
        result.push_str(&line[last..]);
        result
    })
}

/// A cursor over the script text.
struct Parser {
    chars: Vec<char>,
    index: usize,
    dialect: Dialect,
}

fn parse_program(script: &str, dialect: Dialect) -> Result<Program, String> {
    let mut parser = Parser {
        chars: script.chars().collect(),
        index: 0,
        dialect,
    };
    let mut items = Vec::new();
    loop {
        parser.skip(|ch| ch.is_whitespace() || ch == ';');
        let Some(ch) = parser.peek() else {
            break;
        };
        if ch == '#' {
            parser.skip(|ch| ch != '\n');
            continue;
        }
        items.push(parser.item()?);
    }
    Ok(Program { items })
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.index).copied()
    }

    fn next(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.index += 1;
        Some(ch)
    }

    fn skip(&mut self, predicate: impl Fn(char) -> bool) {
        while self.peek().is_some_and(&predicate) {
            self.index += 1;
        }
    }

    fn number(&mut self) -> Option<usize> {
        let start = self.index;
        self.skip(|ch| ch.is_ascii_digit());
        self.chars[start..self.index]
            .iter()
            .collect::<String>()
            .parse()
            .ok()
    }

    fn address(&mut self) -> Result<Option<Address>, String> {
        let delimiter = match self.peek() {
            Some(ch) if ch.is_ascii_digit() => return Ok(self.number().map(Address::Line)),
            Some('$') => {
                self.index += 1;
                return Ok(Some(Address::Last));
            }
            Some('/') => {
                self.index += 1;
                '/'
            }
            Some('\\') => {
                self.index += 1;
                self.next().ok_or("unterminated address regex")?
            }
            _ => return Ok(None),
        };
        let body = self.delimited(delimiter, "unterminated address regex")?;
        let ignore_case = self.peek() == Some('I');
        if ignore_case {
            self.index += 1;
        }
        Ok(Some(Address::Pattern(pattern::compile(
            &body,
            self.dialect,
            ignore_case,
        )?)))
    }

    /// Reads up to an unescaped delimiter; `\delim` becomes the delimiter.
    fn delimited(&mut self, delimiter: char, error: &str) -> Result<String, String> {
        let mut body = String::new();
        let mut in_bracket = false;
        loop {
            let ch = self.next().ok_or_else(|| error.to_owned())?;
            match ch {
                '\\' if !in_bracket => {
                    let next = self.next().ok_or_else(|| error.to_owned())?;
                    if next == delimiter {
                        body.push(next);
                    } else if next == 'n' {
                        body.push('\n');
                    } else {
                        body.push('\\');
                        body.push(next);
                    }
                }
                '[' if !in_bracket => {
                    in_bracket = true;
                    body.push(ch);
                    if self.peek() == Some('^') {
                        body.push('^');
                        self.index += 1;
                    }
                    if self.peek() == Some(']') {
                        body.push(']');
                        self.index += 1;
                    }
                }
                ']' if in_bracket => {
                    in_bracket = false;
                    body.push(ch);
                }
                ch if ch == delimiter && !in_bracket => return Ok(body),
                ch => body.push(ch),
            }
        }
    }

    fn item(&mut self) -> Result<Item, String> {
        let start = self.address()?;
        let mut end = None;
        if start.is_some() && self.peek() == Some(',') {
            self.index += 1;
            end = Some(if self.peek() == Some('+') {
                self.index += 1;
                RangeEnd::Relative(self.number().ok_or("expected newer version of sed")?)
            } else {
                RangeEnd::Address(self.address()?.ok_or("unexpected `,'")?)
            });
        }
        self.skip(char::is_whitespace);
        let negate = self.peek() == Some('!');
        if negate {
            self.index += 1;
            self.skip(char::is_whitespace);
        }
        let command = self.next().ok_or("missing command")?;
        let action = match command {
            's' => self.substitution()?,
            'y' => self.translation()?,
            'd' => Action::Delete,
            'p' => Action::Print,
            '=' => Action::LineNumber,
            'q' | 'Q' => {
                self.skip(|ch| ch == ' ');
                let code = self.number().unwrap_or(0).min(255) as u8;
                Action::Quit {
                    code,
                    print: command == 'q',
                }
            }
            'a' | 'i' | 'c' => {
                let text = self.text();
                let action = match command {
                    'a' => Action::Append(text),
                    'i' => Action::Insert(text),
                    _ => Action::Change(text),
                };
                return Ok(make_item(start, end, negate, action));
            }
            other => return Err(format!("unknown command: `{other}'")),
        };
        self.skip(|ch| ch == ' ' || ch == '\t');
        match self.peek() {
            None | Some(';') | Some('\n') | Some('#') => {}
            Some(other) => return Err(format!("extra characters after command ({other})")),
        }
        Ok(make_item(start, end, negate, action))
    }

    /// The text argument of `a`, `i`, `c`: GNU one-liner or `a\` forms.
    fn text(&mut self) -> String {
        self.skip(|ch| ch == ' ' || ch == '\t');
        if self.peek() == Some('\\') {
            self.index += 1;
            if self.peek() == Some('\n') {
                self.index += 1;
            }
        }
        let mut text = String::new();
        while let Some(ch) = self.next() {
            match ch {
                '\n' => break,
                '\\' => {
                    if let Some(next) = self.next() {
                        text.push(if next == 't' { '\t' } else { next });
                    }
                }
                ch => text.push(ch),
            }
        }
        text
    }

    fn substitution(&mut self) -> Result<Action, String> {
        let delimiter = self.next().ok_or("unterminated `s' command")?;
        if delimiter == '\n' || delimiter == '\\' {
            return Err("unterminated `s' command".to_owned());
        }
        let pattern_text = self.delimited(delimiter, "unterminated `s' command")?;
        let replacement_text = self.replacement(delimiter)?;
        let mut global = false;
        let mut print = false;
        let mut ignore_case = false;
        let mut occurrence = 1;
        while let Some(ch) = self.peek() {
            match ch {
                'g' => global = true,
                'p' => print = true,
                'I' | 'i' => ignore_case = true,
                '0'..='9' => {
                    occurrence = self.number().unwrap_or(1).max(1);
                    continue;
                }
                _ => break,
            }
            self.index += 1;
        }
        Ok(Action::Substitute {
            regex: pattern::compile(&pattern_text, self.dialect, ignore_case)?,
            replacement: replacement_parts(&replacement_text),
            global,
            occurrence,
            print,
        })
    }

    /// The raw replacement text: escapes are kept for [`replacement_parts`].
    fn replacement(&mut self, delimiter: char) -> Result<String, String> {
        let mut text = String::new();
        loop {
            let ch = self.next().ok_or("unterminated `s' command")?;
            if ch == '\\' {
                let next = self.next().ok_or("unterminated `s' command")?;
                if next != delimiter {
                    text.push('\\');
                }
                text.push(next);
            } else if ch == delimiter {
                return Ok(text);
            } else {
                text.push(ch);
            }
        }
    }

    fn translation(&mut self) -> Result<Action, String> {
        let delimiter = self.next().ok_or("unterminated `y' command")?;
        let from: Vec<char> = self
            .delimited(delimiter, "unterminated `y' command")?
            .chars()
            .collect();
        let to: Vec<char> = self
            .delimited(delimiter, "unterminated `y' command")?
            .chars()
            .collect();
        if from.len() != to.len() {
            return Err("strings for `y' command are different lengths".to_owned());
        }
        Ok(Action::Translate(from.into_iter().zip(to).collect()))
    }
}

fn make_item(start: Option<Address>, end: Option<RangeEnd>, negate: bool, action: Action) -> Item {
    Item {
        start,
        end,
        negate,
        action,
        active_until: None,
    }
}

fn replacement_parts(text: &str) -> Vec<Replacement> {
    let mut parts = Vec::new();
    let mut literal = String::new();
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '&' => {
                parts.push(Replacement::Literal(std::mem::take(&mut literal)));
                parts.push(Replacement::Whole);
            }
            '\\' => match chars.next() {
                Some(digit @ '0'..='9') => {
                    parts.push(Replacement::Literal(std::mem::take(&mut literal)));
                    parts.push(Replacement::Group(digit as usize - '0' as usize));
                }
                Some('n') => literal.push('\n'),
                Some('t') => literal.push('\t'),
                Some(other) => literal.push(other),
                None => literal.push('\\'),
            },
            other => literal.push(other),
        }
    }
    parts.push(Replacement::Literal(literal));
    parts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sed(script: &str, input: &str) -> String {
        sed_with(script, input, false, Dialect::Basic)
    }

    fn sed_with(script: &str, input: &str, quiet: bool, dialect: Dialect) -> String {
        parse_program(script, dialect)
            .unwrap()
            .run(&[input], quiet)
            .text
    }

    #[test]
    fn substitutes_with_regular_expressions() {
        let defs = "PASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\n";
        assert_eq!(
            sed("s/^PASS_MAX_DAYS.*/PASS_MAX_DAYS 90/", defs),
            "PASS_MAX_DAYS 90\nPASS_MIN_DAYS\t0\n"
        );
        assert_eq!(sed("s/a/b/g", "aaa\n"), "bbb\n");
        assert_eq!(sed("s/a/b/2", "aaa\n"), "aba\n");
        assert_eq!(sed("s/[0-9]\\+/<&>/", "x 42 y\n"), "x <42> y\n");
        assert_eq!(
            sed_with(
                "s/(\\w+)=(\\w+)/\\2=\\1/",
                "a=b\n",
                false,
                Dialect::Extended
            ),
            "b=a\n"
        );
        assert_eq!(sed("s|/tmp|/var|", "/tmp/x\n"), "/var/x\n");
        assert_eq!(sed("s/\\/tmp/\\/var/", "/tmp/x\n"), "/var/x\n");
        assert_eq!(
            sed("s/YES/no/I", "PermitRootLogin yes\n"),
            "PermitRootLogin no\n"
        );
        assert_eq!(sed("s/x/y/", "no newline"), "no newline");
    }

    #[test]
    fn deletes_prints_and_addresses() {
        let text = "#c\nPort 22\n\nPermitRootLogin yes\n";
        assert_eq!(sed("/^#/d;/^$/d", text), "Port 22\nPermitRootLogin yes\n");
        assert_eq!(
            sed_with("/Root/p", text, true, Dialect::Basic),
            "PermitRootLogin yes\n"
        );
        assert_eq!(sed_with("2p", text, true, Dialect::Basic), "Port 22\n");
        assert_eq!(
            sed_with("$p", text, true, Dialect::Basic),
            "PermitRootLogin yes\n"
        );
        assert_eq!(sed("/^#/!d", text), "#c\n");
        assert_eq!(sed("2,3d", "1\n2\n3\n4\n"), "1\n4\n");
        assert_eq!(sed("/b/,+1d", "a\nb\nc\nd\n"), "a\nd\n");
        assert_eq!(sed("/b/,/c/d", "a\nb\nx\nc\nd\n"), "a\nd\n");
        assert_eq!(sed("\\|/tmp|d", "/tmp/x\nkeep\n"), "keep\n");
    }

    #[test]
    fn appends_inserts_changes_and_quits() {
        assert_eq!(sed("/a/a after", "a\nb\n"), "a\nafter\nb\n");
        assert_eq!(sed("1i before", "a\n"), "before\na\n");
        assert_eq!(sed("/a/c changed", "a\nb\n"), "changed\nb\n");
        assert_eq!(sed("$a\\\nlast", "a\n"), "a\nlast\n");
        assert_eq!(sed("1q", "a\nb\n"), "a\n");
        assert_eq!(sed("y/abc/xyz/", "aabbcc\n"), "xxyyzz\n");
        assert_eq!(sed_with("=", "a\n", true, Dialect::Basic), "1\n");
    }

    #[test]
    fn rejects_unknown_commands() {
        assert!(parse_program("k", Dialect::Basic).is_err());
        assert!(parse_program("s/a/b", Dialect::Basic).is_err());
        assert!(parse_program("{p}", Dialect::Basic).is_err());
    }
}
