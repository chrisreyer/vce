//! The `dscl` command (macOS): the Directory Service command line utility.
//!
//! Reads the OS user and group databases as directory records.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Directory Service command line utility.
pub struct Dscl;

impl Command for Dscl {
    fn name(&self) -> &'static str {
        "dscl"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let args: Vec<String> = context.argv.iter().skip(1).cloned().collect();
        if args.first().is_some_and(|argument| argument == ".") {
            match args.get(1).map(String::as_str) {
                Some("-list") => match args.get(2).map(String::as_str) {
                    Some("/Users") => {
                        for user in context.os.users().users() {
                            let _ = context
                                .stdout
                                .write(format!("{}\n", user.name()).as_bytes());
                        }
                        return Ok(ExitStatus::SUCCESS);
                    }
                    Some("/Groups") => {
                        for group in context.os.groups().groups() {
                            let _ = context
                                .stdout
                                .write(format!("{}\n", group.name()).as_bytes());
                        }
                        return Ok(ExitStatus::SUCCESS);
                    }
                    _ => {
                        let _ = context.stderr.write(
                            b"dscl: error processing request: -e DS error: eDSUnknownNodeName\n",
                        );
                        return Ok(ExitStatus::FAILURE);
                    }
                },
                Some("-read") => {
                    let Some(record) = args.get(2) else {
                        let _ = context.stderr.write(
                            b"dscl: error processing request: -e DS error: eDSUnknownNodeName\n",
                        );
                        return Ok(ExitStatus::FAILURE);
                    };
                    let Some(name) = record
                        .strip_prefix("/Users/")
                        .or_else(|| record.strip_prefix("/Groups/"))
                    else {
                        let _ = context.stderr.write(
                            b"dscl: error processing request: -e DS error: eDSRecordNotFound\n",
                        );
                        return Ok(ExitStatus::FAILURE);
                    };
                    if record.starts_with("/Users/") {
                        let Some(user) = context.os.users().by_name(name) else {
                            let _ = context.stderr.write(
                                b"dscl: error processing request: -e DS error: eDSRecordNotFound\n",
                            );
                            return Ok(ExitStatus::FAILURE);
                        };
                        let _ = context.stdout.write(
                            format!(
                                "RecordName: {}\nRealName: {}\nUniqueID: {}\nPrimaryGroupID: {}\nNFSHomeDirectory: {}\nUserShell: {}\n",
                                user.name(),
                                user.gecos(),
                                user.uid().get(),
                                user.primary_group().get(),
                                user.home(),
                                user.shell()
                            )
                            .as_bytes(),
                        );
                        return Ok(ExitStatus::SUCCESS);
                    }
                    let Some(group) = context.os.groups().by_name(name) else {
                        let _ = context.stderr.write(
                            b"dscl: error processing request: -e DS error: eDSRecordNotFound\n",
                        );
                        return Ok(ExitStatus::FAILURE);
                    };
                    let _ = context.stdout.write(
                        format!(
                            "RecordName: {}\nPrimaryGroupID: {}\n",
                            group.name(),
                            group.gid().get()
                        )
                        .as_bytes(),
                    );
                    return Ok(ExitStatus::SUCCESS);
                }
                _ => {
                    let _ = context.stderr.write(
                        b"dscl: error processing request: -e DS error: eDSUnknownNodeName\n",
                    );
                    return Ok(ExitStatus::FAILURE);
                }
            }
        }
        let _ = context
            .stderr
            .write(b"dscl: usage: dscl . -list /Users\n       dscl . -read /Users/<name>\n");
        Ok(ExitStatus::FAILURE)
    }
}
