//! Listening sockets, `ss`, and Linux `netstat`.
//!
//! A socket exists because its service runs: the table is derived from the
//! active systemd units on every read, so `systemctl stop vsftpd` closes
//! port 21 and nothing else has to remember it.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// One listening socket.
struct Socket {
    tcp: bool,
    address: &'static str,
    port: u16,
    process: &'static str,
}

/// A bind: TCP (or UDP), address, port.
type Bind = (bool, &'static str, u16);

/// What each known unit listens on while active, and its process name.
const LISTENERS: &[(&str, &[Bind], &str)] = &[
    ("ssh", &[(true, "0.0.0.0", 22), (true, "[::]", 22)], "sshd"),
    (
        "systemd-resolved",
        &[
            (true, "127.0.0.53%lo", 53),
            (true, "127.0.0.54", 53),
            (false, "127.0.0.53%lo", 53),
            (false, "127.0.0.54", 53),
        ],
        "systemd-resolve",
    ),
    (
        "cups",
        &[(true, "127.0.0.1", 631), (true, "[::1]", 631)],
        "cupsd",
    ),
    (
        "avahi-daemon",
        &[(false, "0.0.0.0", 5353), (false, "[::]", 5353)],
        "avahi-daemon",
    ),
    ("apache2", &[(true, "*", 80)], "apache2"),
    (
        "nginx",
        &[(true, "0.0.0.0", 80), (true, "[::]", 80)],
        "nginx",
    ),
    ("vsftpd", &[(true, "*", 21)], "vsftpd"),
    (
        "smbd",
        &[
            (true, "0.0.0.0", 139),
            (true, "0.0.0.0", 445),
            (true, "[::]", 139),
            (true, "[::]", 445),
        ],
        "smbd",
    ),
    (
        "nmbd",
        &[(false, "0.0.0.0", 137), (false, "0.0.0.0", 138)],
        "nmbd",
    ),
    ("snmpd", &[(false, "0.0.0.0", 161)], "snmpd"),
    (
        "dovecot",
        &[
            (true, "0.0.0.0", 110),
            (true, "0.0.0.0", 143),
            (true, "0.0.0.0", 993),
            (true, "0.0.0.0", 995),
        ],
        "dovecot",
    ),
    (
        "inetutils-inetd",
        &[(true, "0.0.0.0", 23)],
        "inetutils-inetd",
    ),
    (
        "mysql",
        &[(true, "127.0.0.1", 3306), (true, "127.0.0.1", 33060)],
        "mysqld",
    ),
    (
        "postfix",
        &[(true, "0.0.0.0", 25), (true, "[::]", 25)],
        "master",
    ),
    ("xrdp", &[(true, "*", 3389)], "xrdp"),
    (
        "rpcbind",
        &[(true, "0.0.0.0", 111), (false, "0.0.0.0", 111)],
        "rpcbind",
    ),
];

/// The well-known port names `ss` and `netstat` print without `-n`.
fn service_name(port: u16, tcp: bool) -> Option<&'static str> {
    Some(match (port, tcp) {
        (21, true) => "ftp",
        (22, true) => "ssh",
        (23, true) => "telnet",
        (25, true) => "smtp",
        (53, _) => "domain",
        (80, true) => "http",
        (110, true) => "pop3",
        (111, _) => "sunrpc",
        (137, false) => "netbios-ns",
        (138, false) => "netbios-dgm",
        (139, true) => "netbios-ssn",
        (143, true) => "imap2",
        (161, false) => "snmp",
        (445, true) => "microsoft-ds",
        (631, true) => "ipp",
        (993, true) => "imaps",
        (995, true) => "pop3s",
        (3306, true) => "mysql",
        (5353, false) => "mdns",
        _ => return None,
    })
}

/// The sockets of every active unit.
fn listening(context: &CommandContext<'_, '_, '_, '_>) -> Result<Vec<Socket>, OsError> {
    let root = Some(crate::unix::user::UserId::ROOT.actor_id());
    let services = context.os.service_state()?;
    let mut sockets = Vec::new();
    for unit in services.unit_names(root)? {
        let unit = unit.strip_suffix(".service").unwrap_or(&unit).to_owned();
        if services.state(root, &unit) != "active" {
            continue;
        }
        if let Some((_, binds, process)) = LISTENERS.iter().find(|(name, _, _)| *name == unit) {
            sockets.extend(binds.iter().map(|&(tcp, address, port)| Socket {
                tcp,
                address,
                port,
                process,
            }));
        }
    }
    sockets.sort_by_key(|socket| (!socket.tcp, socket.address.starts_with('['), socket.port));
    Ok(sockets)
}

/// A stable pid for a daemon, as `ps` would show it.
fn pid(process: &str) -> u32 {
    500 + process.bytes().fold(0u32, |acc, b| {
        acc.wrapping_mul(31).wrapping_add(u32::from(b))
    }) % 900
}

/// `ss`: socket statistics (`-t -u -l -a -n -p -4 -6`, combinable).
pub struct Ss;

impl Command for Ss {
    fn name(&self) -> &'static str {
        "ss"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut flags = String::new();
        for argument in context.argv.iter().skip(1) {
            let Some(short) = argument
                .strip_prefix('-')
                .filter(|rest| !rest.starts_with('-'))
            else {
                let long = argument.trim_start_matches('-');
                let flag = match long {
                    "tcp" => 't',
                    "udp" => 'u',
                    "listening" => 'l',
                    "all" => 'a',
                    "numeric" => 'n',
                    "processes" => 'p',
                    _ => {
                        let _ = context
                            .stderr
                            .write(format!("ss: unrecognized option '{argument}'\n").as_bytes());
                        return Ok(ExitStatus::USAGE);
                    }
                };
                flags.push(flag);
                continue;
            };
            for flag in short.chars() {
                if !"tulanp46ewm".contains(flag) {
                    let _ = context
                        .stderr
                        .write(format!("ss: invalid option -- '{flag}'\n").as_bytes());
                    return Ok(ExitStatus::USAGE);
                }
                flags.push(flag);
            }
        }
        let has = |flag: char| flags.contains(flag);
        let (mut tcp, mut udp) = (has('t'), has('u'));
        if !tcp && !udp {
            (tcp, udp) = (true, true);
        }
        let only_v4 = has('4') && !has('6');
        let only_v6 = has('6') && !has('4');
        // Without -l or -a, ss shows connections, and there are none.
        let sockets: Vec<Socket> = if has('l') || has('a') {
            listening(context)?
                .into_iter()
                .filter(|socket| (socket.tcp && tcp) || (!socket.tcp && udp))
                .filter(|socket| {
                    !(only_v4 && socket.address.starts_with('[')
                        || only_v6 && !socket.address.starts_with('['))
                })
                .collect()
        } else {
            Vec::new()
        };
        // Process details need the right to inspect the daemon (root).
        let processes = has('p') && context.credentials.is_root();
        let netid = tcp && udp;
        let rows: Vec<[String; 7]> = sockets
            .iter()
            .map(|socket| {
                let port = if has('n') {
                    socket.port.to_string()
                } else {
                    service_name(socket.port, socket.tcp)
                        .map_or_else(|| socket.port.to_string(), str::to_owned)
                };
                let peer = if socket.address.starts_with('[') {
                    "[::]"
                } else {
                    "0.0.0.0"
                };
                let peer = if socket.address == "*" { "*" } else { peer };
                let process = if processes {
                    format!(
                        "users:((\"{}\",pid={},fd={}))",
                        socket.process,
                        pid(socket.process),
                        3 + socket.port % 7
                    )
                } else {
                    String::new()
                };
                [
                    if socket.tcp { "tcp" } else { "udp" }.to_owned(),
                    if socket.tcp { "LISTEN" } else { "UNCONN" }.to_owned(),
                    if socket.tcp { "4096" } else { "0" }.to_owned(),
                    format!("{}:{port}", socket.address),
                    format!("{peer}:*"),
                    process,
                    String::new(),
                ]
            })
            .collect();
        let local_width = rows
            .iter()
            .map(|row| row[3].len())
            .max()
            .unwrap_or(0)
            .max(18);
        let peer_width = rows
            .iter()
            .map(|row| row[4].len())
            .max()
            .unwrap_or(0)
            .max(17);
        let mut text = String::new();
        if netid {
            text.push_str("Netid ");
        }
        text.push_str(&format!(
            "State  Recv-Q Send-Q {:>local_width$} {:>peer_width$}Process\n",
            "Local Address:Port", "Peer Address:Port"
        ));
        for row in rows {
            if netid {
                text.push_str(&format!("{:<5} ", row[0]));
            }
            text.push_str(&format!(
                "{:<6} {:<6} {:<6} {:>local_width$} {:>peer_width$} {}",
                row[1], 0, row[2], row[3], row[4], row[5]
            ));
            text = text.trim_end().to_owned();
            text.push('\n');
        }
        let _ = context.stdout.write(text.as_bytes());
        Ok(ExitStatus::SUCCESS)
    }
}

/// net-tools `netstat` (`-t -u -l -a -n -p`), on the same socket table.
pub struct Netstat;

impl Command for Netstat {
    fn name(&self) -> &'static str {
        "netstat"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut flags = String::new();
        for argument in context.argv.iter().skip(1) {
            match argument.strip_prefix('-') {
                Some(short) if short.chars().all(|flag| "tulanpe".contains(flag)) => {
                    flags.push_str(short)
                }
                _ => {
                    let _ = context
                        .stderr
                        .write(format!("netstat: invalid option -- '{argument}'\n").as_bytes());
                    return Ok(ExitStatus::FAILURE);
                }
            }
        }
        let has = |flag: char| flags.contains(flag);
        let (mut tcp, mut udp) = (has('t'), has('u'));
        if !tcp && !udp {
            (tcp, udp) = (true, true);
        }
        let header = if has('l') {
            "Active Internet connections (only servers)"
        } else if has('a') {
            "Active Internet connections (servers and established)"
        } else {
            "Active Internet connections (w/o servers)"
        };
        let processes = has('p');
        let mut text = format!(
            "{header}\nProto Recv-Q Send-Q Local Address           Foreign Address         State      {}\n",
            if processes {
                " PID/Program name    "
            } else {
                ""
            }
        );
        if has('l') || has('a') {
            for socket in listening(context)?
                .into_iter()
                .filter(|s| (s.tcp && tcp) || (!s.tcp && udp))
            {
                // netstat writes IPv6 binds as `:::22` and drops `%lo`.
                let v6 = socket.address.starts_with('[');
                let address = match socket.address {
                    "*" => "0.0.0.0",
                    other => other
                        .trim_matches(['[', ']'])
                        .split('%')
                        .next()
                        .unwrap_or(other),
                };
                let port = if has('n') {
                    socket.port.to_string()
                } else {
                    service_name(socket.port, socket.tcp)
                        .map_or_else(|| socket.port.to_string(), str::to_owned)
                };
                let local = format!("{address}:{port}");
                let foreign = if v6 { ":::*" } else { "0.0.0.0:*" };
                let proto = format!(
                    "{}{}",
                    if socket.tcp { "tcp" } else { "udp" },
                    if v6 { "6" } else { "" }
                );
                let process = if !processes {
                    String::new()
                } else if context.credentials.is_root() {
                    format!("{}/{}", pid(socket.process), socket.process)
                } else {
                    "-".to_owned()
                };
                let state = if socket.tcp { "LISTEN" } else { "" };
                let line = format!(
                    "{proto:<5} {:>6} {:>6} {local:<23} {foreign:<23} {state:<11}{process}",
                    0, 0
                );
                text.push_str(line.trim_end());
                text.push('\n');
            }
        }
        if processes && !context.credentials.is_root() {
            text.insert_str(
                0,
                "(Not all processes could be identified, non-owned process info\n will not be shown, you would have to be root to see it all.)\n",
            );
        }
        let _ = context.stdout.write(text.as_bytes());
        Ok(ExitStatus::SUCCESS)
    }
}
