//! End-to-end integration test: real command resolution over the virtual
//! filesystem, the terminal's alternate screen (`man`) and key-driven
//! editors (`nano`), write-event generation, and script execution.

use engine::{BytesInput, BytesOutput, Timestamp};
use os::HostIdentity;
use os::linux::Linux;
use shell::Shell;
use shell::bash::Bash;
use terminal::{Size, Terminal, TerminalModel};

#[test]
fn end_to_end_shell_operations() {
    let linux = Linux::with_identity(
        &HostIdentity::new("demo", "demo-host"),
        Timestamp::from_nanos(1_772_323_200 * 1_000_000_000),
    )
    .unwrap();
    let demo = linux
        .unix()
        .users()
        .authenticate("demo", "demo", linux.unix().groups())
        .unwrap();
    let root = demo
        .elevate(os::unix::user::UserId::ROOT, os::unix::group::GroupId::ROOT)
        .unwrap();

    // Shell as demo
    let mut shell = Bash::new(linux.unix(), demo.clone()).unwrap();
    let mut shell_root = Bash::new(linux.unix(), root.clone()).unwrap();
    let mut stdin = BytesInput::new(b"");
    let mut stdout = BytesOutput::new();
    let mut stderr = BytesOutput::new();

    // which ls -> /bin/ls via real resolution
    shell.execute("which ls", &mut stdin, &mut stdout, &mut stderr);
    assert_eq!(stdout.bytes(), b"/bin/ls\n");
    stdout = BytesOutput::new();

    // ls executes real implementation
    shell.execute("ls /", &mut stdin, &mut stdout, &mut stderr);
    let output = String::from_utf8(stdout.into_bytes()).unwrap();
    assert!(output.contains("bin"));
    assert!(output.contains("etc"));
    let mut stdout = BytesOutput::new();

    // rm /bin/ls then lookup fails (as root)
    shell_root.execute("rm /bin/ls", &mut stdin, &mut stdout, &mut stderr);
    let mut which_out = BytesOutput::new();
    let status = shell.execute("which ls", &mut stdin, &mut which_out, &mut stderr);
    assert_eq!(status.code(), 1, "which should fail after rm");
    assert!(
        which_out.bytes().is_empty()
            || String::from_utf8_lossy(which_out.bytes()).contains("no ls")
    );

    // mv preserves behavior: move cat to home and execute via new path
    // First ensure cat exists
    let mut which_cat = BytesOutput::new();
    shell.execute("which cat", &mut stdin, &mut which_cat, &mut stderr);
    assert_eq!(which_cat.bytes(), b"/bin/cat\n");
    // Move cat
    shell_root.execute(
        "mv /bin/cat /home/demo/mycat",
        &mut stdin,
        &mut stdout,
        &mut stderr,
    );
    let mut which_after = BytesOutput::new();
    let status = shell.execute("which cat", &mut stdin, &mut which_after, &mut stderr);
    assert_eq!(
        status.code(),
        1,
        "cat should not be found via PATH after mv"
    );
    // But new path should be executable
    let mut cat_out = BytesOutput::new();
    shell.execute(
        "/home/demo/mycat /etc/passwd",
        &mut stdin,
        &mut cat_out,
        &mut stderr,
    );
    let cat_output = String::from_utf8(cat_out.into_bytes()).unwrap();
    assert!(
        cat_output.contains("root:"),
        "mycat should read /etc/passwd"
    );

    // Restore cat for further tests via cp
    shell_root.execute(
        "cp /home/demo/mycat /bin/cat",
        &mut stdin,
        &mut stdout,
        &mut stderr,
    );

    // Restore ls via apt (package manager)
    // ls was deleted, now install curl to test package manager, and also reinstall ls via cp from cat (simulate)
    shell_root.execute("apt install curl", &mut stdin, &mut stdout, &mut stderr);
    let mut which_curl = BytesOutput::new();
    shell.execute("which curl", &mut stdin, &mut which_curl, &mut stderr);
    assert_eq!(which_curl.bytes(), b"/usr/bin/curl\n");
    let mut curl_out = BytesOutput::new();
    shell.execute("curl", &mut stdin, &mut curl_out, &mut stderr);
    assert!(
        String::from_utf8(curl_out.into_bytes())
            .unwrap()
            .contains("curl")
    );

    // Reinstall ls via cp for later tests
    shell_root.execute("cp /bin/cat /bin/ls", &mut stdin, &mut stdout, &mut stderr);
    let mut which_ls2 = BytesOutput::new();
    shell.execute("which ls", &mut stdin, &mut which_ls2, &mut stderr);
    assert_eq!(which_ls2.bytes(), b"/bin/ls\n");

    // man ls should use alternate screen without destroying scrollback
    let mut terminal = TerminalModel::new(Size::new(24, 80));
    terminal.write(b"previous shell line\n");
    let scrollback_before = terminal.scrollback().count();
    // Push q to exit man
    terminal.push_keys(&[terminal::KeyEvent::character('q')]);
    let mut man_stdin = BytesInput::new(b"");
    let mut man_stdout = BytesOutput::new();
    let mut man_stderr = BytesOutput::new();
    // Execute man with terminal
    shell.execute_with_terminal(
        "man ls",
        &mut man_stdin,
        &mut man_stdout,
        &mut man_stderr,
        Some(&mut terminal),
    );
    // After man, main screen should be restored and scrollback preserved
    assert!(
        !terminal.in_alternate_screen(),
        "man should leave alternate screen"
    );
    let visible = terminal.visible_screen().to_text();
    assert!(
        visible.contains("previous shell line")
            || terminal.scrollback().count() >= scrollback_before
    );

    // nano file.txt should allow key-by-key interaction and cause file mutations
    let mut nano_terminal = TerminalModel::new(Size::new(24, 80));
    nano_terminal.push_keys(&[
        terminal::KeyEvent::character('h'),
        terminal::KeyEvent::character('i'),
        terminal::KeyEvent::ctrl('x'),
        // A modified buffer asks before exiting: answer Y to write.
        terminal::KeyEvent::character('y'),
    ]);
    let mut nano_stdin = BytesInput::new(b"");
    let mut nano_stdout = BytesOutput::new();
    let mut nano_stderr = BytesOutput::new();
    let nano_status = shell.execute_with_terminal(
        "nano /tmp/nano_test.txt",
        &mut nano_stdin,
        &mut nano_stdout,
        &mut nano_stderr,
        Some(&mut nano_terminal),
    );
    let _ = nano_status;
    let mut cat_nano = BytesOutput::new();
    let mut cat_stderr = BytesOutput::new();
    shell.execute(
        "cat /tmp/nano_test.txt",
        &mut stdin,
        &mut cat_nano,
        &mut cat_stderr,
    );

    // nano 2.x always ends the written file with a newline.
    assert_eq!(cat_nano.bytes(), b"hi\n");

    // File mutation generates synchronous events
    let engine = linux.unix().engine();
    let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let events_clone = events.clone();
    let sub = engine.subscribe(engine::EventType::ObjectWritten, move |event| {
        events_clone.lock().unwrap().push(event.object);
    });
    let file = engine
        .lookup(Some(demo.actor()), &"/tmp/nano_test.txt".parse().unwrap())
        .unwrap();
    engine
        .write(Some(demo.actor()), file, b"new content".to_vec())
        .unwrap();
    assert!(
        !events.lock().unwrap().is_empty(),
        "write should generate event"
    );
    engine.unsubscribe(sub);

    // Scripts should execute through same shell/runtime
    // Create a script file with a redirect (quotes protect the inner `>`).
    shell.execute(
        "echo 'echo hello > /tmp/script_out.txt' > /tmp/script.sh",
        &mut stdin,
        &mut stdout,
        &mut stderr,
    );
    // Execute script via the interpreter (`sh`), same runtime as interactive
    let mut script_stdin = BytesInput::new(b"");
    let mut script_stdout = BytesOutput::new();
    let mut script_stderr = BytesOutput::new();
    let status = shell.execute(
        "sh /tmp/script.sh",
        &mut script_stdin,
        &mut script_stdout,
        &mut script_stderr,
    );
    assert_eq!(status.code(), 0, "script executes through sh");
    let mut script_out = BytesOutput::new();
    shell.execute(
        "cat /tmp/script_out.txt",
        &mut stdin,
        &mut script_out,
        &mut stderr,
    );
    assert_eq!(script_out.bytes(), b"hello\n");
}
