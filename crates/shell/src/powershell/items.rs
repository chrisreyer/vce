//! Item cmdlets: files and directories (`Get-ChildItem`, `Set-Content`,
//! `Copy-Item`, `Select-String`, ...).

#[allow(clippy::wildcard_imports)]
use super::*;

/// PowerShell's error for a path that does not exist.
fn not_found(cmdlet: &str, display: &str) -> String {
    let category = cmdlet.replace('-', "");
    format!(
        "{cmdlet} : Cannot find path '{display}' because it does not exist.\n    + CategoryInfo          : ObjectNotFound: ({display}:String) [{cmdlet}], ItemNotFoundException\n    + FullyQualifiedErrorId : PathNotFound,Microsoft.PowerShell.Commands.{category}Command\n"
    )
}

impl PowerShell<'_> {
    /// An existing item, or the not-found error on stderr.
    pub(super) fn existing(
        &self,
        cmdlet: &str,
        target: &str,
        stderr: &mut dyn Output,
    ) -> Option<(VirtualPath, engine::ObjectId)> {
        let found = self.resolve_path(target).ok().and_then(|path| {
            let object = self.os.engine().lookup(Some(self.actor), &path).ok()?;
            Some((path, object))
        });
        if found.is_none() {
            let _ = stderr.write(not_found(cmdlet, &self.display_path_of(target)).as_bytes());
        }
        found
    }

    /// Where a copy or move lands: into `target` when it is a directory,
    /// otherwise as `target` itself (its parent must exist).
    pub(super) fn destination(
        &self,
        cmdlet: &str,
        source: &VirtualPath,
        target: &str,
        stderr: &mut dyn Output,
    ) -> Option<(engine::ObjectId, engine::Name)> {
        let engine = self.os.engine();
        let actor = Some(self.actor);
        let Ok(path) = self.resolve_path(target) else {
            let _ = stderr.write(not_found(cmdlet, &self.display_path_of(target)).as_bytes());
            return None;
        };
        let (directory, name) = match engine.lookup(actor, &path) {
            Ok(object) if engine.list(actor, object).is_ok() => {
                (object, source.name().unwrap_or_default().to_owned())
            }
            _ => {
                let parent = path.parent().unwrap_or_else(VirtualPath::root);
                let Ok(directory) = engine.lookup(actor, &parent) else {
                    let _ = stderr.write(not_found(cmdlet, &self.display_path(&parent)).as_bytes());
                    return None;
                };
                (directory, path.name().unwrap_or_default().to_owned())
            }
        };
        match engine::Name::new(&name) {
            Ok(name) => Some((directory, name)),
            Err(_) => {
                let _ =
                    stderr.write(format!("{cmdlet} : Illegal characters in path.\n").as_bytes());
                None
            }
        }
    }

    /// `Set-Content` and `Add-Content`: each `-Value` becomes a line.
    pub(super) fn builtin_set_content(
        &self,
        argv: &[String],
        append: bool,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let cmdlet = if append { "Add-Content" } else { "Set-Content" };
        let Some(bound) = self.params(argv, &["Path", "Value*"], &["Force", "NoNewline"], stderr)
        else {
            return ExitStatus::FAILURE;
        };
        let Some(path) = bound.value("Path") else {
            let category = cmdlet.replace('-', "");
            let _ = stderr.write(
                format!(
                    "{cmdlet} : Cannot bind argument to parameter 'Path' because it is an empty string.\n    + CategoryInfo          : InvalidArgument: (:) [{cmdlet}], ParameterBindingValidationException\n    + FullyQualifiedErrorId : ParameterArgumentValidationErrorEmptyStringNotAllowed,Microsoft.PowerShell.Commands.{category}Command\n"
                )
                .as_bytes(),
            );
            return ExitStatus::FAILURE;
        };
        let values = bound.values("Value");
        let mut content = values.join("\n");
        if !values.is_empty() && !bound.switch("NoNewline") {
            content.push('\n');
        }
        match self.write_redirect(&path, content.as_bytes(), append) {
            Ok(()) => ExitStatus::SUCCESS,
            Err(error) => {
                let _ = stderr.write(format!("{cmdlet} : {error}\n").as_bytes());
                ExitStatus::FAILURE
            }
        }
    }

    /// `Copy-Item` (`cp`, `copy`): `-Recurse` for directories.
    pub(super) fn builtin_copy_item(&self, argv: &[String], stderr: &mut dyn Output) -> ExitStatus {
        let Some(bound) = self.params(
            argv,
            &["Path", "Destination"],
            &["Recurse", "Force"],
            stderr,
        ) else {
            return ExitStatus::FAILURE;
        };
        let (Some(source), Some(target)) = (bound.value("Path"), bound.value("Destination")) else {
            let _ = stderr.write(params::binding_error("Copy-Item", "").as_bytes());
            return ExitStatus::FAILURE;
        };
        let Some((source_path, object)) = self.existing("Copy-Item", &source, stderr) else {
            return ExitStatus::FAILURE;
        };
        let engine = self.os.engine();
        let actor = Some(self.actor);
        if engine.list(actor, object).is_ok() && !bound.switch("Recurse") {
            // Without -Recurse, PowerShell copies only the directory itself.
            if let Some((directory, name)) =
                self.destination("Copy-Item", &source_path, &target, stderr)
            {
                return match engine.create_directory(actor, directory, name) {
                    Ok(_) => ExitStatus::SUCCESS,
                    Err(error) => {
                        let _ = stderr.write(format!("Copy-Item : {error}\n").as_bytes());
                        ExitStatus::FAILURE
                    }
                };
            }
            return ExitStatus::FAILURE;
        }
        let Some((directory, name)) = self.destination("Copy-Item", &source_path, &target, stderr)
        else {
            return ExitStatus::FAILURE;
        };
        match engine.copy_object(actor, object, directory, name) {
            Ok(_) => ExitStatus::SUCCESS,
            Err(error) => {
                let _ = stderr.write(format!("Copy-Item : {error}\n").as_bytes());
                ExitStatus::FAILURE
            }
        }
    }

    /// `Move-Item` (`mv`, `move`, `mi`): moves or renames.
    pub(super) fn builtin_move_item(&self, argv: &[String], stderr: &mut dyn Output) -> ExitStatus {
        let Some(bound) = self.params(argv, &["Path", "Destination"], &["Force"], stderr) else {
            return ExitStatus::FAILURE;
        };
        let (Some(source), Some(target)) = (bound.value("Path"), bound.value("Destination")) else {
            let _ = stderr.write(params::binding_error("Move-Item", "").as_bytes());
            return ExitStatus::FAILURE;
        };
        let Some((source_path, object)) = self.existing("Move-Item", &source, stderr) else {
            return ExitStatus::FAILURE;
        };
        let Some((directory, name)) = self.destination("Move-Item", &source_path, &target, stderr)
        else {
            return ExitStatus::FAILURE;
        };
        match self
            .os
            .engine()
            .move_object(Some(self.actor), object, directory, Some(name))
        {
            Ok(_) => ExitStatus::SUCCESS,
            Err(error) => {
                let _ = stderr.write(format!("Move-Item : {error}\n").as_bytes());
                ExitStatus::FAILURE
            }
        }
    }

    /// `New-Item` (`ni`): creates a file or directory, then shows it. A
    /// directory is created with any missing parents; `-Force` accepts an
    /// existing directory and overwrites an existing file.
    pub(super) fn builtin_new_item(
        &self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(
            argv,
            &["Path", "Name", "ItemType", "Type", "Value"],
            &["Force"],
            stderr,
        ) else {
            return ExitStatus::FAILURE;
        };
        let mut target = bound.value("Path").unwrap_or_default();
        if let Some(name) = bound.value("Name") {
            target = if target.is_empty() {
                name
            } else {
                format!("{target}\\{name}")
            };
        }
        if target.is_empty() {
            let _ = stderr.write(b"New-Item : Cannot bind argument to parameter 'Path' because it is an empty string.\n");
            return ExitStatus::FAILURE;
        }
        if let Some(key) = Self::registry_path(&target) {
            return self.new_registry_key(&key, stdout, stderr);
        }
        let directory = bound
            .value("ItemType")
            .or_else(|| bound.value("Type"))
            .is_some_and(|kind| kind.eq_ignore_ascii_case("Directory"));
        let Ok(path) = self.resolve_path(&target) else {
            let _ = stderr.write(b"New-Item : Illegal characters in path.\n");
            return ExitStatus::FAILURE;
        };
        let engine = self.os.engine();
        let actor = Some(self.actor);
        let content = bound.value("Value").unwrap_or_default().into_bytes();
        let failed = |stderr: &mut dyn Output, message: String| {
            let _ = stderr.write(format!("New-Item : {message}\n").as_bytes());
            ExitStatus::FAILURE
        };
        let object = match engine.lookup(actor, &path) {
            Ok(existing) if bound.switch("Force") => {
                if !directory && let Err(error) = engine.write(actor, existing, content) {
                    return failed(stderr, error.to_string());
                }
                existing
            }
            Ok(_) => {
                return failed(
                    stderr,
                    format!(
                        "An item with the specified name {} already exists.",
                        self.display_path(&path)
                    ),
                );
            }
            Err(_) => {
                let mut current = VirtualPath::root();
                let Ok(mut parent) = engine.lookup(actor, &current) else {
                    return failed(stderr, "Could not find the root.".to_owned());
                };
                let segments = path.segments();
                for (index, segment) in segments.iter().enumerate() {
                    let Ok(name) = engine::Name::new(segment) else {
                        return failed(stderr, "Illegal characters in path.".to_owned());
                    };
                    current = current.join(&name);
                    if let Ok(existing) = engine.lookup(actor, &current) {
                        parent = existing;
                        continue;
                    }
                    let last = index + 1 == segments.len();
                    let created = if last && !directory {
                        engine.create_file(actor, parent, name, Some(content.clone()))
                    } else if last || directory {
                        engine.create_directory(actor, parent, name)
                    } else {
                        return failed(
                            stderr,
                            format!(
                                "Could not find a part of the path '{}'.",
                                self.display_path(&path)
                            ),
                        );
                    };
                    match created {
                        Ok(object) => parent = object,
                        Err(error) => return failed(stderr, error.to_string()),
                    }
                }
                parent
            }
        };
        let _ = stdout.write(self.single_item_table(&path, object).as_bytes());
        ExitStatus::SUCCESS
    }

    /// The table PowerShell prints for items of one directory.
    pub(super) fn item_table(&self, directory: &VirtualPath, rows: &[String]) -> String {
        let mut table = format!(
            "\n\n    Directory: {}\n\n\nMode                 LastWriteTime         Length Name\n----                 -------------         ------ ----\n",
            self.display_path(directory)
        );
        for row in rows {
            table.push_str(row);
            table.push('\n');
        }
        table.push_str("\n\n");
        table
    }

    /// One item's row: mode, last write time, length (files only), name.
    pub(super) fn item_row(&self, name: &str, object: engine::ObjectId) -> String {
        let engine = self.os.engine();
        let actor = Some(self.actor);
        let (mode, length) = if engine.list(actor, object).is_ok() {
            ("d-----", String::new())
        } else {
            let size = engine
                .read(actor, object)
                .ok()
                .flatten()
                .map_or(0, |bytes| bytes.len());
            ("-a----", size.to_string())
        };
        let modified = engine
            .metadata(actor, object)
            .map_or(engine.time(), |metadata| metadata.modified());
        let date = os::datetime::format_timestamp(modified, "%-m/%-d/%Y");
        let time = os::datetime::format_timestamp(modified, "%-I:%M %p");
        format!(
            "{mode}{:>28}{length:>15} {name}",
            format!("{date:>10} {time:>8}")
        )
    }

    /// The single-item table of `Get-Item` and `New-Item`.
    pub(super) fn single_item_table(&self, path: &VirtualPath, object: engine::ObjectId) -> String {
        let parent = path.parent().unwrap_or_else(|| path.clone());
        self.item_table(
            &parent,
            &[self.item_row(path.name().unwrap_or_default(), object)],
        )
    }

    /// `Test-Path`: `True` or `False` (`-PathType Leaf|Container`).
    pub(super) fn builtin_test_path(
        &self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(argv, &["Path", "PathType"], &[], stderr) else {
            return ExitStatus::FAILURE;
        };
        if let Some(key) = bound
            .value("Path")
            .and_then(|target| Self::registry_path(&target))
        {
            let exists = self.registry_key_exists(&key);
            let _ = stdout.write(if exists {
                b"True\n" as &[u8]
            } else {
                b"False\n"
            });
            return ExitStatus::SUCCESS;
        }
        let engine = self.os.engine();
        let actor = Some(self.actor);
        let found = bound
            .value("Path")
            .and_then(|target| self.resolve_path(&target).ok())
            .and_then(|path| engine.lookup(actor, &path).ok())
            .is_some_and(|object| {
                let directory = engine.list(actor, object).is_ok();
                match bound
                    .value("PathType")
                    .map(|kind| kind.to_ascii_lowercase())
                    .as_deref()
                {
                    Some("leaf") => !directory,
                    Some("container") => directory,
                    _ => true,
                }
            });
        let _ = stdout.write(if found {
            b"True\n" as &[u8]
        } else {
            b"False\n"
        });
        ExitStatus::SUCCESS
    }

    /// `Get-Item` (`gi`).
    pub(super) fn builtin_get_item(
        &self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(argv, &["Path"], &["Force"], stderr) else {
            return ExitStatus::FAILURE;
        };
        let target = bound.value("Path").unwrap_or_else(|| ".".to_owned());
        let Some((path, object)) = self.existing("Get-Item", &target, stderr) else {
            return ExitStatus::FAILURE;
        };
        let _ = stdout.write(self.single_item_table(&path, object).as_bytes());
        ExitStatus::SUCCESS
    }

    /// `Remove-Item` (`rm`, `del`, `rd`): `-Recurse` for directories with
    /// children.
    pub(super) fn builtin_remove_item(
        &self,
        argv: &[String],
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(argv, &["Path*"], &["Recurse", "Force"], stderr) else {
            return ExitStatus::FAILURE;
        };
        let engine = self.os.engine();
        let actor = Some(self.actor);
        let mut status = ExitStatus::SUCCESS;
        for target in bound.values("Path") {
            if let Some(key) = Self::registry_path(&target) {
                if !self.remove_registry_key(&key, stderr).is_success() {
                    status = ExitStatus::FAILURE;
                }
                continue;
            }
            let Some((path, object)) = self.existing("Remove-Item", &target, stderr) else {
                status = ExitStatus::FAILURE;
                continue;
            };
            let has_children = engine
                .list(actor, object)
                .is_ok_and(|children| !children.is_empty());
            if has_children && !bound.switch("Recurse") {
                let _ = stderr.write(
                    format!(
                        "Remove-Item : The item at {} has children and the Recurse parameter was not specified.\n",
                        self.display_path(&path)
                    )
                    .as_bytes(),
                );
                status = ExitStatus::FAILURE;
                continue;
            }
            if let Err(error) = engine.delete(actor, object) {
                let _ = stderr.write(format!("Remove-Item : {error}\n").as_bytes());
                status = ExitStatus::FAILURE;
            }
        }
        status
    }

    /// `Set-Location` (`cd`, `sl`, `chdir`).
    pub(super) fn builtin_cd(&mut self, argv: &[String], stderr: &mut dyn Output) -> ExitStatus {
        let Some(bound) = self.params(argv, &["Path"], &[], stderr) else {
            return ExitStatus::FAILURE;
        };
        let Some(target) = bound.value("Path") else {
            return ExitStatus::SUCCESS;
        };
        let Some((path, object)) = self.existing("Set-Location", &target, stderr) else {
            return ExitStatus::FAILURE;
        };
        if self.os.engine().list(Some(self.actor), object).is_err() {
            let _ = stderr.write(not_found("Set-Location", &self.display_path(&path)).as_bytes());
            return ExitStatus::FAILURE;
        }
        self.cwd = path;
        ExitStatus::SUCCESS
    }

    /// `Get-Location` (`pwd`, `gl`): PowerShell's `Path` table.
    pub(super) fn builtin_pwd(&self, stdout: &mut dyn Output) -> ExitStatus {
        let _ =
            stdout.write(format!("\nPath\n----\n{}\n\n", self.display_path(&self.cwd)).as_bytes());
        ExitStatus::SUCCESS
    }

    /// The lines of a file, or the not-found error.
    pub(super) fn lines_of(
        &self,
        cmdlet: &str,
        target: &str,
        stderr: &mut dyn Output,
    ) -> Option<(VirtualPath, Vec<String>)> {
        let (path, object) = self.existing(cmdlet, target, stderr)?;
        let engine = self.os.engine();
        if engine.list(Some(self.actor), object).is_ok() {
            let _ = stderr.write(
                format!(
                    "{cmdlet} : Unable to get content because it is a directory: '{}'.\n",
                    self.display_path(&path)
                )
                .as_bytes(),
            );
            return None;
        }
        let bytes = engine
            .read(Some(self.actor), object)
            .ok()
            .flatten()
            .unwrap_or_default();
        let lines = String::from_utf8_lossy(&bytes)
            .lines()
            .map(|line| line.trim_end_matches('\r').to_owned())
            .collect();
        Some((path, lines))
    }

    /// `Get-Content` (`cat`, `type`, `gc`): `-TotalCount`/`-Head`, `-Tail`.
    pub(super) fn builtin_cat(
        &self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(
            argv,
            &["Path*", "TotalCount", "Head", "First", "Tail", "Last"],
            &["Raw"],
            stderr,
        ) else {
            return ExitStatus::FAILURE;
        };
        let number = |names: &[&str]| {
            names
                .iter()
                .find_map(|name| bound.value(name)?.parse::<usize>().ok())
        };
        let head = number(&["TotalCount", "Head", "First"]);
        let tail = number(&["Tail", "Last"]);
        let mut status = ExitStatus::SUCCESS;
        for target in bound.values("Path") {
            let Some((_, lines)) = self.lines_of("Get-Content", &target, stderr) else {
                status = ExitStatus::FAILURE;
                continue;
            };
            let start = tail.map_or(0, |tail| lines.len().saturating_sub(tail));
            let end = head.map_or(lines.len(), |head| head.min(lines.len()));
            for line in lines.iter().take(end).skip(start) {
                let _ = stdout.write(format!("{line}\n").as_bytes());
            }
        }
        status
    }

    /// `Select-String` (`sls`): `path:line:text` for each match, case-
    /// insensitive unless `-CaseSensitive`; `-SimpleMatch` is literal.
    pub(super) fn builtin_select_string(
        &self,
        argv: &[String],
        stdin: &mut dyn Input,
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(
            argv,
            &["Pattern", "Path*"],
            &["CaseSensitive", "SimpleMatch", "NotMatch", "Quiet"],
            stderr,
        ) else {
            return ExitStatus::FAILURE;
        };
        let Some(pattern) = bound.value("Pattern") else {
            let _ = stderr.write(b"Select-String : Cannot bind argument to parameter 'Pattern' because it is null.\n");
            return ExitStatus::FAILURE;
        };
        let dialect = if bound.switch("SimpleMatch") {
            os::unix::pattern::Dialect::Fixed
        } else {
            os::unix::pattern::Dialect::Extended
        };
        let Ok(regex) =
            os::unix::pattern::compile(&pattern, dialect, !bound.switch("CaseSensitive"))
        else {
            let _ = stderr.write(
                format!(
                    "Select-String : The string {pattern} is not a valid regular expression.\n"
                )
                .as_bytes(),
            );
            return ExitStatus::FAILURE;
        };
        let mut sources: Vec<(Option<String>, Vec<String>)> = Vec::new();
        let paths = bound.values("Path");
        if paths.is_empty() {
            let mut input = Vec::new();
            let _ = stdin.read_to_end(&mut input);
            sources.push((
                None,
                String::from_utf8_lossy(&input)
                    .lines()
                    .map(str::to_owned)
                    .collect(),
            ));
        }
        for target in paths {
            if let Some((path, lines)) = self.lines_of("Select-String", &target, stderr) {
                sources.push((Some(self.display_path(&path)), lines));
            }
        }
        let mut found = false;
        let mut text = String::new();
        for (path, lines) in &sources {
            for (number, line) in lines.iter().enumerate() {
                if regex.is_match(line) == bound.switch("NotMatch") {
                    continue;
                }
                found = true;
                match path {
                    Some(path) => text.push_str(&format!("{path}:{}:{line}\n", number + 1)),
                    None => text.push_str(&format!("{line}\n")),
                }
            }
        }
        if bound.switch("Quiet") {
            text = format!("{}\n", if found { "True" } else { "False" });
        } else if !text.is_empty() {
            text = format!("\n{text}\n");
        }
        let _ = stdout.write(text.as_bytes());
        ExitStatus::SUCCESS
    }

    /// `Get-ChildItem` (`dir`, `ls`, `gci`): directories first, then
    /// files, each by name; `-Name` prints bare names, `-Recurse` descends.
    pub(super) fn builtin_ls(
        &self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(
            argv,
            &["Path", "Filter"],
            &["Name", "Force", "Recurse", "File", "Directory"],
            stderr,
        ) else {
            return ExitStatus::FAILURE;
        };
        let target = bound.value("Path").unwrap_or_else(|| ".".to_owned());
        let Some((path, object)) = self.existing("Get-ChildItem", &target, stderr) else {
            return ExitStatus::FAILURE;
        };
        let engine = self.os.engine();
        let actor = Some(self.actor);
        if engine.list(actor, object).is_err() {
            let _ = stdout.write(self.single_item_table(&path, object).as_bytes());
            return ExitStatus::SUCCESS;
        }
        let filter = bound.value("Filter");
        let mut text = String::new();
        let mut pending = vec![(path, object)];
        while let Some((directory, object)) = pending.pop() {
            let mut entries: Vec<(String, engine::ObjectId, bool)> = engine
                .list(actor, object)
                .unwrap_or_default()
                .into_iter()
                .map(|(name, child)| {
                    (
                        name.as_str().to_owned(),
                        child,
                        engine.list(actor, child).is_err(),
                    )
                })
                .collect();
            entries.sort_by_key(|(name, _, file)| (*file, name.to_ascii_lowercase()));
            if bound.switch("Recurse") {
                for (name, child, file) in entries.iter().rev() {
                    if !file && let Ok(name) = engine::Name::new(name) {
                        pending.insert(0, (directory.join(&name), *child));
                    }
                }
            }
            let shown: Vec<&(String, engine::ObjectId, bool)> = entries
                .iter()
                .filter(|(_, _, file)| {
                    !(bound.switch("File") && !file || bound.switch("Directory") && *file)
                })
                .filter(|(name, _, _)| {
                    filter.as_deref().is_none_or(|filter| {
                        crate::expansion::glob_match(
                            &name.to_ascii_lowercase(),
                            &filter.to_ascii_lowercase(),
                        )
                    })
                })
                .collect();
            if bound.switch("Name") {
                for (name, _, _) in shown {
                    text.push_str(name);
                    text.push('\n');
                }
            } else if !shown.is_empty() {
                let rows: Vec<String> = shown
                    .iter()
                    .map(|(name, child, _)| self.item_row(name, *child))
                    .collect();
                text.push_str(&self.item_table(&directory, &rows));
            }
        }
        let _ = stdout.write(text.as_bytes());
        ExitStatus::SUCCESS
    }
}
