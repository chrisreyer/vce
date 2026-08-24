//! Background-job semantics against the virtual clock.
//!
//! A backgrounded command consumes its own virtual time, not the session's:
//! launching `sleep 100 &` moves neither `date` nor the clock, the job is
//! `Running` until the clock reaches its completion, and waiting (`wait`,
//! `fg`) is advancing the clock to that completion.

use engine::{BytesInput, BytesOutput, Timestamp};
use os::HostIdentity;
use os::linux::Linux;
use shell::Shell;
use shell::bash::Bash;

const BOOT_TIME: Timestamp = Timestamp::from_nanos(1_772_323_200 * 1_000_000_000);

#[test]
fn background_jobs_run_on_their_own_virtual_time() {
    let linux = Linux::with_identity(&HostIdentity::new("demo", "demo-host"), BOOT_TIME).unwrap();
    let credentials = linux
        .unix()
        .users()
        .authenticate("demo", "demo", linux.unix().groups())
        .unwrap();
    let mut shell = Bash::new(linux.unix(), credentials).unwrap();

    let mut stdin = BytesInput::new(b"");
    let mut stdout = BytesOutput::new();
    let mut stderr = BytesOutput::new();

    // Launching a background sleep moves nothing.
    let before = linux.unix().engine().time();
    shell.execute("sleep 100 &", &mut stdin, &mut stdout, &mut stderr);
    assert_eq!(
        linux.unix().engine().time(),
        before,
        "the session's clock must not wait for `&`"
    );

    // The job is Running, and `ps` lists it as a live process.
    stdout = BytesOutput::new();
    shell.execute("jobs", &mut stdin, &mut stdout, &mut stderr);
    let listed = String::from_utf8_lossy(stdout.bytes()).to_string();
    assert!(
        listed.contains("Running"),
        "jobs shows the pending state: {listed}"
    );
    assert!(
        listed.contains("sleep 100"),
        "jobs names the command: {listed}"
    );

    stdout = BytesOutput::new();
    shell.execute("ps", &mut stdin, &mut stdout, &mut stderr);
    let processes = String::from_utf8_lossy(stdout.bytes()).to_string();
    assert!(
        processes.contains("sleep 100"),
        "ps lists the pending background process: {processes}"
    );

    // `wait` advances the clock to the job's completion.
    stdout = BytesOutput::new();
    let status = shell.execute("wait", &mut stdin, &mut stdout, &mut stderr);
    assert_eq!(status.code(), 0);
    let waited = linux.unix().engine().time().as_nanos() - before.as_nanos();
    assert_eq!(
        waited,
        100 * 1_000_000_000,
        "waiting advances exactly the job's own duration"
    );

    // Now the job is Done, and like real `ps`, the finished invocation has
    // left the process table.
    stdout = BytesOutput::new();
    shell.execute("jobs", &mut stdin, &mut stdout, &mut stderr);
    let listed = String::from_utf8_lossy(stdout.bytes()).to_string();
    assert!(
        listed.contains("Done"),
        "jobs shows completion after wait: {listed}"
    );
    stdout = BytesOutput::new();
    shell.execute("ps", &mut stdin, &mut stdout, &mut stderr);
    let processes = String::from_utf8_lossy(stdout.bytes()).to_string();
    assert!(
        !processes.contains("sleep 100"),
        "finished invocations leave ps: {processes}"
    );
}

#[test]
fn foreground_sleep_advances_the_clock_immediately() {
    let linux = Linux::with_identity(&HostIdentity::new("demo", "demo-host"), BOOT_TIME).unwrap();
    let credentials = linux
        .unix()
        .users()
        .authenticate("demo", "demo", linux.unix().groups())
        .unwrap();
    let mut shell = Bash::new(linux.unix(), credentials).unwrap();

    let mut stdin = BytesInput::new(b"");
    let mut stdout = BytesOutput::new();
    let mut stderr = BytesOutput::new();

    let before = linux.unix().engine().time();
    shell.execute("sleep 5", &mut stdin, &mut stdout, &mut stderr);
    let advanced = linux.unix().engine().time().as_nanos() - before.as_nanos();
    assert_eq!(advanced, 5 * 1_000_000_000);

    // `fg` on a pending job waits exactly like `wait`.
    shell.execute("sleep 60 &", &mut stdin, &mut stdout, &mut stderr);
    stdout = BytesOutput::new();
    let status = shell.execute("fg %1", &mut stdin, &mut stdout, &mut stderr);
    assert_eq!(status.code(), 0);
    let advanced = linux.unix().engine().time().as_nanos() - before.as_nanos() - 5_000_000_000;
    assert_eq!(
        advanced,
        60 * 1_000_000_000,
        "fg advances the clock to the job's completion"
    );
}
