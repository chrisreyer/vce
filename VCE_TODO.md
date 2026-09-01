# VCE Compatibility Work

## High Priority

### 1. Implement `getent` command — complete
The `getent` command is used to query system databases (passwd, group, etc.).
- Example usage: `getent passwd hacker` to check if a user exists

### 2. Implement `stat` command — complete
The `stat` command displays file or filesystem status.
- Example usage: `stat -c %a /etc/shadow` to check file permissions

## Medium Priority

### 3. Implement `ufw status` output format — complete
Currently `ufw enable` works but `ufw status` output may need verification.

### 4. Add `--uid` / `-u` flag support to `useradd` — complete
The `useradd` command doesn't support specifying a UID with `-u` flag.
- Example: `useradd -m -u 2002 -g staff jdoe`

## Notes
- The `useradd -g group` command sets primary group but does NOT add to supplementary group membership
- Players must use `useradd` + `usermod -aG` to properly add users to supplementary groups
- This matches real Linux behavior where `-g` sets primary GID, not supplementary groups
