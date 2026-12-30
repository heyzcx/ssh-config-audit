# ssh-config-audit

Audit an OpenSSH client config (`~/.ssh/config`) for the mistakes ssh
itself never complains about. Zero-dependency Python 3.8+.

## What it checks

- **Duplicate `Host` aliases** — ssh merges both blocks and the first
  value wins per option, so the second block often does less than you
  think.
- **Repeated options inside one block** — same first-value-wins trap.
- **Risky settings** — `StrictHostKeyChecking no` (error),
  `ForwardAgent yes`, `PasswordAuthentication yes`,
  `PermitLocalCommand yes` (warnings).
- **Broken values** — invalid `Port`, `ProxyJump` pointing at itself,
  `IdentityFile` paths that don't exist.
- **Missing `HostName`** — flagged as info, since the alias then has to
  resolve in DNS.
- **`Include` directives** — reported, not followed; audit included
  files separately so nothing is silently skipped.

## Install

No dependencies. Clone and run, or copy the single file anywhere:

```sh
git clone https://github.com/heyzcx/ssh-config-audit
cd ssh-config-audit
```

## Usage

```sh
python3 ssh_config_audit.py                 # audits ~/.ssh/config
python3 ssh_config_audit.py path/to/config  # audit a specific file
cat config | python3 ssh_config_audit.py -  # read from stdin
python3 ssh_config_audit.py --json          # machine-readable output
python3 ssh_config_audit.py --no-file-check # skip IdentityFile existence
python3 ssh_config_audit.py --fail-on error # only errors fail the run
```

Exit codes: `0` clean at the chosen threshold, `1` findings at or above
`--fail-on` (default: warning), `2` config unreadable. That makes it
usable as a pre-commit hook or in CI for a dotfiles repo.

## Example

```console
$ python3 ssh_config_audit.py ~/.ssh/config
ERROR   line 9 [vps1]: StrictHostKeyChecking is off: host keys are not verified (MITM risk)
WARNING line 11 [vps1]: duplicate Host alias 'vps1' (first defined on line 4); ssh merges both blocks, first value wins per option
WARNING line 18 [*]: ForwardAgent yes: a compromised server can use your agent keys

4 Host block(s), 1 error(s), 2 warning(s), 0 info
```

## Tests

```sh
python3 -m unittest -v
```
