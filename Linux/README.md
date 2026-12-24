# GlassOTP agent access on Linux

Gives local agents one-time codes on a Linux machine, with the same tools and command line as the Mac app: `get_otp`,
`list_otp_accounts` and `glassotp-mcp code`. It has no window and no vault. It holds only the accounts you enroll.

## Install

Needs systemd 250 or later, a TPM 2.0 and Python 3.

```bash
sudo Linux/install.sh
sudo glassotp-mcp enroll "JumpCloud:User"   # paste the setup key at the hidden prompt
glassotp-mcp list
```

`enroll` without a name takes an `otpauth://totp/` URI. A second `enroll` of the same name replaces its key.
Then add `/usr/local/bin/glassotp-mcp` as a stdio MCP server named `glassotp`.

To stop all access, run `sudo systemctl disable --now glassotp-agent`. To forget one account, run
`sudo glassotp-mcp remove "JumpCloud User"`.

## Who can get what

| Who | Can get |
|---|---|
| A process of the user who ran the installer | One code per account and time window, never the key |
| Another user | Nothing. The service checks the caller before reading its request |
| Someone with a copy of the disk | Nothing. The key file opens only with this machine's TPM |
| Root, or a user in the `docker` or `lxd` group | Everything, the key included. Both groups can become root |

- The service runs as its own system user, without network, home folders or devices.
- It records each used window before it hands out the code, so a restart never serves one twice.
- It logs each request, without codes, to `/var/lib/glassotp-agent/access.log`. Your own processes cannot edit that log.
  If the log cannot be written, the code is withheld.
- Code files are new `0600` files in `$XDG_RUNTIME_DIR` and go away about 60 seconds after the code expires.

**Using the same account on a Mac too:** the two machines do not share which windows they used. If both log in within the same
30 seconds, the site can refuse the second code. Ask again: the next window gives a new one.

## Test

```bash
python3 -m unittest discover -s Linux
```
