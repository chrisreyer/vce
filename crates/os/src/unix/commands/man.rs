//! The `man` command.
//!
//! Displays manual pages on the alternate screen in the BSD style macOS
//! ships: a header (`LS(1)  System General Commands Manual  LS(1)`),
//! sections (NAME, SYNOPSIS, DESCRIPTION, OPTIONS, SEE ALSO, STANDARDS,
//! HISTORY, BUGS), a footer, and the `(END)` marker from the pager. The
//! page is formatted to the terminal width and pages through it with
//! `space`, the arrows, and Page Up/Down; `q`, `Enter`, or Ctrl+C quits.

use engine::Key;

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The day used in man footers (a fixed, deterministic date).
const FOOTER_DATE: &str = "August 31, 2020";

/// The pager status shown at the end of the page.
const END_MARKER: &str = "(END)";

/// Displays a manual page on the alternate screen.
pub struct Man;

impl Command for Man {
    fn name(&self) -> &'static str {
        "man"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let topic = context.argv.get(1).map(String::as_str).unwrap_or("man");
        let width = context
            .environment
            .get("COLUMNS")
            .and_then(|value| value.parse::<usize>().ok())
            .filter(|columns| *columns > 20)
            .unwrap_or(80);

        if let Some(terminal) = context.terminal.as_mut() {
            let size = terminal.size();
            let rows = usize::from(size.rows).max(5);
            // One row is reserved for the pager status line, so content
            // never overflows the screen (which would scroll the header
            // off the top).
            let view_rows = rows - 1;
            let mut offset = 0usize;

            terminal.enter_alternate_screen();
            loop {
                let (page, total) = format_page(topic, width, context.os);
                let visible = &page[offset..offset.saturating_add(view_rows).min(page.len())];
                let status = if offset + view_rows >= total {
                    END_MARKER.to_owned()
                } else {
                    format!("{}  {}/{}", END_MARKER, offset + 1, total)
                };
                let mut frame = String::new();
                frame.push_str("\x1b[2J\x1b[H");
                for line in visible {
                    frame.push_str(line);
                    frame.push_str("\x1b[K\n");
                }
                for _ in visible.len()..view_rows {
                    frame.push_str("\x1b[K\n");
                }
                // The status line occupies the last row; no trailing newline,
                // or the screen would scroll the header off the top.
                frame.push_str("\x1b[K");
                frame.push_str(&status);
                terminal.write(frame.as_bytes());

                let Some(event) = terminal.next_key() else {
                    continue;
                };
                if event.character == Some('q') || event.key == Key::Enter || event.is_ctrl_c() {
                    break;
                }
                match event.key {
                    Key::Character if event.character == Some(' ') => {
                        offset = offset
                            .saturating_add(view_rows)
                            .min(page.len().saturating_sub(1));
                    }
                    Key::PageDown => {
                        offset = offset
                            .saturating_add(view_rows)
                            .min(page.len().saturating_sub(1));
                    }
                    Key::ArrowDown => {
                        offset = offset.saturating_add(1).min(page.len().saturating_sub(1));
                    }
                    Key::PageUp => {
                        offset = offset.saturating_sub(view_rows);
                    }
                    Key::ArrowUp => {
                        offset = offset.saturating_sub(1);
                    }
                    _ => {}
                }
            }
            terminal.leave_alternate_screen();
        } else {
            let (page, _) = format_page(topic, width, context.os);
            for line in &page {
                let _ = context.stdout.write(line.as_bytes());
            }
        }

        Ok(ExitStatus::SUCCESS)
    }
}

/// Formats the manual page for a topic as wrapped lines.
///
/// Returns the page lines and the total line count (including the footer).
fn format_page(
    topic: &str,
    width: usize,
    os: &crate::unix::unix_os::UnixOs,
) -> (Vec<String>, usize) {
    let body = match topic {
        "ls" => LS_PAGE,
        "cat" => CAT_PAGE,
        "cp" => CP_PAGE,
        "mv" => MV_PAGE,
        "rm" => RM_PAGE,
        "mkdir" => MKDIR_PAGE,
        "touch" => TOUCH_PAGE,
        "chmod" => CHMOD_PAGE,
        "chown" => CHOWN_PAGE,
        "grep" => GREP_PAGE,
        "man" => MAN_PAGE,
        _ => {
            return (vec![format!("No manual entry for {topic}\n")], 1);
        }
    };
    wrap_page(body, topic, width, os)
}

/// Wraps raw roff-like text into a page: header, body, footer.
fn wrap_page(
    body: &str,
    topic: &str,
    width: usize,
    os: &crate::unix::unix_os::UnixOs,
) -> (Vec<String>, usize) {
    let title = topic.to_uppercase();
    let header = format!(
        "{title}(1)                    System General Commands Manual                    {title}(1)"
    );
    let os_label = format!("{} {}", os.name(), os.version());
    let footer = format!("{os_label}             {FOOTER_DATE}                  {os_label}");

    let mut page: Vec<String> = vec![header, String::new()];
    for section in body.split('\n') {
        if section.trim().is_empty() {
            if let Some(last) = page.last()
                && !last.is_empty()
            {
                page.push(String::new());
            }
            continue;
        }
        page.push(wrap(section, width));
    }
    if let Some(last) = page.last()
        && last.is_empty()
    {
        page.pop();
    }
    page.push(String::new());
    page.push(footer);
    let total = page.len();
    (page, total)
}

/// Wraps a single paragraph to the width (roff-style: leading indentation
/// preserved, continuation lines indented).
fn wrap(paragraph: &str, width: usize) -> String {
    let indent = paragraph.chars().take_while(|c| *c == ' ').count();
    let text = paragraph.trim_start();
    let available = width.saturating_sub(1).max(20);
    let mut words: Vec<&str> = text.split_whitespace().collect();
    if words.is_empty() {
        return String::new();
    }
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut first = true;
    while let Some(word) = words.first() {
        let candidate = if first {
            format!("{}{}", " ".repeat(indent), word)
        } else {
            format!("{current} {word}")
        };
        if candidate.chars().count() <= available || current.is_empty() {
            if first {
                current = candidate;
                first = false;
            } else {
                current = candidate;
            }
            words.remove(0);
        } else {
            lines.push(current);
            current = String::new();
            first = true;
            let _ = word;
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines.join("\n")
}

/// The `ls` manual page, condensed from the real macOS page structure.
const LS_PAGE: &str = "\
NAME
     ls — list directory contents

SYNOPSIS
     ls [-ABCFGHLOPRSTUW@abcdefghiklmnopqrstuwx1%] [file ...]

DESCRIPTION
     For each operand that names a file of a type other than directory, ls
     displays its name as well as any requested, associated information.  For
     each operand that names a file of type directory, ls displays the names
     of files contained within that directory, as well as any requested,
     associated information.

     If no operands are given, the contents of the current directory are
     displayed.  If more than one operand is given, non-directory operands
     are displayed first; directory operands are displayed before their
     contents.

     The options are as follows:
     -A      List all entries except for . and ...  Always set for the
             super-user.
     -a      Include directory entries whose names begin with a dot (.).
     -l      (The lowercase letter ``ell''.)  List in long format.  If the
             output is to a terminal, a summary total is printed.
     -h      When used with the -l option, use unit suffixes: Byte, Kilobyte,
             Megabyte, Gigabyte, Terabyte and Petabyte in order to reduce the
             number of digits to four or fewer.

FILES
     /etc/passwd     user database
     /etc/group      group database

SEE ALSO
     chflags(1), chmod(1), sort(1), xterm(1), localeconv(3), strftime(3),
     strmode(3), compat(5), termcap(5), sticky(7), symlink(7)

STANDARDS
     With the exception of options -g, -n and -o, the ls utility conforms to
     IEEE Std 1003.1-2001 (\"POSIX.1\") and IEEE Std 1003.1-2008 (\"POSIX.1\").
     The options -B, -D, -G, -I, -T, -U, -W, -Z, -b, -h, -w, -y and -,
     are non-standard extensions.

HISTORY
     An ls command appeared in Version 1 AT&T UNIX.

BUGS
     To maintain backward compatibility, the relationships between the many
     options are quite complex.  The exception mentioned in the -s option
     description might be a feature that was based on the fact that
     single-column output usually goes to something other than a terminal.
     It is debatable whether this is a design bug.";

/// The `cat` manual page.
const CAT_PAGE: &str = "\
NAME
     cat — concatenate and print files

SYNOPSIS
     cat [-benstuv] [file ...]

DESCRIPTION
     The cat utility reads files sequentially, writing them to the standard
     output.  The file operands are processed in command-line order.  If file
     is a single dash ('-') or absent, cat reads from the standard input.

     The options are as follows:
     -b      Number the non-blank output lines, starting at 1.
     -e      Display non-printing characters (see the -v option), and display
             a dollar sign ('$') at the end of each line.
     -n      Number the output lines, starting at 1.
     -s      Squeeze multiple adjacent empty lines.
     -t      Display non-printing characters (see the -v option), and display
             tab characters as '^I'.
     -u      Disable output buffering.
     -v      Display non-printing characters so they are visible.

SEE ALSO
     head(1), more(1), pr(1), tail(1)

STANDARDS
     The cat utility is expected to be a superset of the IEEE Std 1003.2
     (\"POSIX.2\") specification.

HISTORY
     A cat utility appeared in Version 1 AT&T UNIX.";

/// The `cp` manual page.
const CP_PAGE: &str = "\
NAME
     cp — copy files

SYNOPSIS
     cp [-R [-H | -L | -P]] [-fi | -n] [-apvX] source_file target_file
     cp [-R [-H | -L | -P]] [-fi | -n] [-apvX] source_file ... target_directory

DESCRIPTION
     In the first synopsis form, the cp utility copies the contents of the
     source_file to the target_file.  In the second synopsis form, the
     contents of each named source_file is copied to the destination
     directory.

     The options are as follows:
     -R      If source_file designates a directory, cp copies the directory
             and the entire subtree connected at that point.
     -f      For each existing destination pathname, remove it and create a
             new file, without prompting.
     -i      Cause cp to write a prompt to the standard error output before
             copying a file that would overwrite an existing file.
     -n      Do not overwrite an existing file.
     -p      Cause cp to preserve the modification time, access time, file
             flags, mode, user ID, and group ID.

SEE ALSO
     mv(1), rcp(1)

STANDARDS
     The cp utility is expected to be a superset of the IEEE Std 1003.2
     (\"POSIX.2\") specification.

HISTORY
     A cp command appeared in Version 1 AT&T UNIX.";

/// The `mv` manual page.
const MV_PAGE: &str = "\
NAME
     mv — move files

SYNOPSIS
     mv [-f | -i | -n] [-v] source target
     mv [-f | -i | -n] [-v] source ... directory

DESCRIPTION
     In its first form, the mv utility renames the file named by the source
     operand to the destination path named by the target operand.  In its
     second form, mv moves each file named by a source operand to a
     destination file in the existing directory named by the directory
     operand.

     The options are as follows:
     -f      Do not prompt for confirmation before overwriting the
             destination path.
     -i      Cause mv to write a prompt to standard error before moving a
             file that would overwrite an existing file.
     -n      Do not overwrite an existing file.
     -v      Cause mv to be verbose, showing files after they are moved.

SEE ALSO
     cp(1), rename(2)

STANDARDS
     The mv utility is expected to be a superset of the IEEE Std 1003.2
     (\"POSIX.2\") specification.

HISTORY
     A mv command appeared in Version 1 AT&T UNIX.";

/// The `rm` manual page.
const RM_PAGE: &str = "\
NAME
     rm — remove directory entries

SYNOPSIS
     rm [-dfiPRrvW] file ...

DESCRIPTION
     The rm utility attempts to remove the non-directory type files
     specified on the command line.  If the permissions of the file do not
     permit writing, and the standard input device is a terminal, the user
     is prompted (see the -f option below) for confirmation.

     The options are as follows:
     -d      Attempt to remove directories as well as other types of files.
     -f      Attempt to remove the files without prompting for confirmation,
             regardless of the file's permissions.
     -i      Request confirmation before attempting to remove each file.
     -R      Attempt to remove the file hierarchy rooted in each file
             argument.
     -r      Equivalent to -R.
     -v      Be verbose when deleting files, showing them as they are
             removed.

SEE ALSO
     rmdir(1), unlink(2)

STANDARDS
     The rm utility is expected to be a superset of the IEEE Std 1003.2
     (\"POSIX.2\") specification.

HISTORY
     A rm command appeared in Version 1 AT&T UNIX.";

/// The `mkdir` manual page.
const MKDIR_PAGE: &str = "\
NAME
     mkdir — make directories

SYNOPSIS
     mkdir [-pv] [-m mode] directory_name ...

DESCRIPTION
     The mkdir utility creates the directories named as operands, in the
     order specified.

     The options are as follows:
     -m      Set the file permission bits of the final created directory to
             the specified mode.
     -p      Create intermediate directories as required.  If this option is
             not specified, the full path prefix of each operand must
             already exist.
     -v      Be verbose for each directory created.

SEE ALSO
     rmdir(1)

STANDARDS
     The mkdir utility is expected to be a superset of the IEEE Std 1003.2
     (\"POSIX.2\") specification.

HISTORY
     A mkdir command appeared in Version 1 AT&T UNIX.";

/// The `touch` manual page.
const TOUCH_PAGE: &str = "\
NAME
     touch — change file access and modification times

SYNOPSIS
     touch [-A [-][[hh]mm]cc[.ss]] [-acfhm] [-r file] [-t [[CC]YY]MMDDhhmm[.SS]]
           file ...

DESCRIPTION
     The touch utility sets the modification and access times of files.  If
     any file does not exist, it is created with default permissions.

     The options are as follows:
     -a      Change the access time of the file.
     -c      Do not create the file if it does not exist.
     -f      Attempt to force the update, even if the file permissions do
             not permit it.
     -m      Change the modification time of the file.
     -t      Change the access and modification times to the specified time
             instead of the current time.

SEE ALSO
     stat(2), utimes(2)

STANDARDS
     The touch utility is expected to be a superset of the IEEE Std 1003.2
     (\"POSIX.2\") specification.

HISTORY
     A touch command appeared in Version 1 AT&T UNIX.";

/// The `chmod` manual page.
const CHMOD_PAGE: &str = "\
NAME
     chmod — change file modes

SYNOPSIS
     chmod [-fhv] [-R [-H | -L | -P]] mode file ...

DESCRIPTION
     The chmod utility modifies the file mode bits of the listed files as
     specified by the mode operand.

     The mode operand can be either a symbolic mode or an octal number
     representing the bit pattern for the new mode bits.  The bits are set
     for the owner, group, and other classes.

     The options are as follows:
     -f      Do not display a diagnostic message if chmod could not modify
             the mode for file.
     -R      Recursively change the mode bits of the file hierarchy rooted
             in the file operands.
     -v      Cause chmod to be verbose, showing filenames as the mode is
             modified.

SEE ALSO
     chown(8), install(1), chflags(1)

STANDARDS
     The chmod utility is expected to be a superset of the IEEE Std 1003.2
     (\"POSIX.2\") specification.

HISTORY
     A chmod command appeared in Version 1 AT&T UNIX.";

/// The `chown` manual page.
const CHOWN_PAGE: &str = "\
NAME
     chown — change file ownership

SYNOPSIS
     chown [-fhv] [-R [-H | -L | -P]] owner[:group] file ...

DESCRIPTION
     The chown utility changes the user ID and group ID of the specified
     files.  Unprivileged users may change the group of a file they own to
     any group to which they belong; only the super-user may change the
     owner of a file.

     The options are as follows:
     -f      Do not report any failure to change the owner or group.
     -R      Recursively change the ownership of the file hierarchy rooted
             in the file operands.
     -v      Cause chown to be verbose, showing filenames as the owner is
             modified.

SEE ALSO
     chgrp(1), chmod(1)

STANDARDS
     The chown utility is expected to be a superset of the IEEE Std 1003.2
     (\"POSIX.2\") specification.

HISTORY
     A chown command appeared in Version 1 AT&T UNIX.";

/// The `grep` manual page.
const GREP_PAGE: &str = "\
NAME
     grep, egrep, fgrep — file pattern searcher

SYNOPSIS
     grep [-abcdDEFGHhIiJLlmnOopqRSsUVvwxZ] [-A num] [-B num] [-C[num]]
          [-e pattern] [-f file] [--binary-files=value] [--color[=when]]
          [--context[=num]] [--label] [--line-buffered] [--null]
          [pattern] [file ...]

DESCRIPTION
     The grep utility searches any given input files, selecting lines that
     match one or more patterns.  By default, a pattern matches an input
     line if the regular expression (RE) in the pattern matches the input
     line without its trailing newline.  An empty expression matches every
     line.

     The options are as follows:
     -A num      Print num lines of trailing context after each matching
                 line.
     -B num      Print num lines of leading context before each matching
                 line.
     -c          Only a count of selected lines is written to standard
                 output.
     -i          Perform case insensitive matching.
     -n          Each output line is preceded by its relative line number in
                 the file.
     -r          Recursively search subdirectories listed.
     -v          Selected lines are those not matching any of the specified
                 patterns.

SEE ALSO
     rgrep(1), sed(1), zgrep(1)

STANDARDS
     The grep utility is compliant with the IEEE Std 1003.1-2008
     (\"POSIX.1\") specification.

HISTORY
     The grep command first appeared in 4.2BSD.";

/// The `man` manual page.
const MAN_PAGE: &str = "\
NAME
     man — format and display the on-line manual pages

SYNOPSIS
     man [-acdfFhkKtwW] [--path] [-M path] [-P pager] [-S list]
         [-m system] [--pager=pager] [-e extension] [section] name ...

DESCRIPTION
     man formats and displays the on-line manual pages.  This version knows
     about the MANPATH and PAGER environment variables.

     The options are as follows:
     -a      Display all matching manual pages.
     -k      Show all manual pages containing the specified string.
     -M      Manually specify the search path for manual pages.
     -S      Colon separated list of sections to search.
     -w      Print the locations of the manual pages that would be
             displayed.

     If no section is specified, all sections are searched.

SEE ALSO
     apropos(1), whatis(1)

HISTORY
     A man command appeared in Version 1 AT&T UNIX.";
