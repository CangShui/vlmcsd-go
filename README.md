# vlmcsd-go

`vlmcsd-go` is a Go rewrite of the C `vlmcsd` KMS activation server in this
workspace. It embeds `data/vlmcsd.kmd` by default and can also load an external
`.kmd` file.

## Usage

```powershell
.\vlmcsd-go.exe [options]
```

Basic server:

```powershell
.\vlmcsd-go.exe -L 0.0.0.0:1688
```

Server with file logging and 30-day retention:

```powershell
.\vlmcsd-go.exe -L 0.0.0.0:1688 -F C:\logs\vlmcsd-go.log -Y 30
```

Quiet terminal, file log only:

```powershell
.\vlmcsd-go.exe -L 0.0.0.0:1688 -q -F C:\logs\vlmcsd-go.log -Y 30
```

## Options

| Option | Argument | Description |
| --- | --- | --- |
| `-L` | `<address>` | Listen address, for example `0.0.0.0:1688`. May be used multiple times. |
| `-P` | `<port>` | Default TCP port when `-L` has no port. Default is `1688`. |
| `-j` | `<file>` | Load an external KMS data file (`.kmd`) instead of the embedded one. |
| `-r` | `<0\|1\|2>` | ePID randomization level: `0` fixed, `1` randomized at startup, `2` randomized per request. |
| `-C` | `<lcid>` | LCID used for randomized ePIDs. |
| `-H` | `<build>` | Host build number used for randomized ePIDs. |
| `-N` | `<0\|1>` | Disable or enable NDR64 transfer syntax. |
| `-B` | `<0\|1>` | Disable or enable RPC bind-time feature negotiation. |
| `-t` | `<seconds>` | Connection timeout. Default is `30`. |
| `-K` | `<0..3>` | Whitelisting level. |
| `-c` | `<0\|1>` | Disable or enable client time checking. |
| `-A` | `<minutes>` | VL activation retry interval. Default is `120`. |
| `-R` | `<minutes>` | VL renewal interval. Default is `10080`. |
| `-d` | none | Disconnect immediately after sending a response. |
| `-k` | none | Keep the connection open after sending a response. |
| `-e` | none | Force terminal logging even when `-q` is used. |
| `-F` | `<file>` | Append human-readable logs to the specified file. |
| `--log-file` | `<file>` | Same as `-F`. Also supports `--log-file=<file>`. |
| `-Y` | `<days>` | Delete timestamped log lines older than the specified number of days. |
| `--log-retention-days` | `<days>` | Same as `-Y`. Also supports `--log-retention-days=<days>`. |
| `-D` | none | No-op on Windows, accepted for compatibility. |
| `-v` | none | Verbose connection logging. Adds accepted/closed connection lines. |
| `-q` | none | Quiet terminal logging. File logging still works when `-F` is set. |
| `-V` | none | Print version and exit. |
| `-h` | none | Print help and exit. |

## Logging

Client requests are logged to the terminal by default. Each KMS request is shown
as one readable line:

```text
[2026-07-18 09:44:47] 来自 192.168.4.250 KMSv6.0 计算机名 DESKTOP-61TP039 系统版本 Windows 10 Professional ePID 03612-00206-570-892964-03-2115-14393.0000-3312022 (randomized at program start)
```

Use `-v` when connection lifecycle details are needed. It adds extra
`connection accepted` and `connection closed` lines.

When `-F` or `--log-file` is set, the same log lines are appended to the file.
When `-Y` or `--log-retention-days` is greater than zero, old timestamped log
lines are removed on startup and then checked once per day while the server is
running.

File logging is fail-open. If the log path cannot be created, opened, trimmed,
or written, the server prints a warning to stderr, disables file logging, and
continues serving activation requests.

## Build

The project is pure Go and does not require CGO. Use the bundled build scripts
to create release binaries for mainstream systems.

PowerShell:

```powershell
.\build.ps1
```

PowerShell clean build:

```powershell
.\build.ps1 -Clean
```

Bash:

```bash
chmod +x ./build.sh
./build.sh
```

Bash clean build:

```bash
./build.sh --clean
```

Artifacts are written to `dist\` or `dist/`.

Built targets:

| Output | Target |
| --- | --- |
| `vlmcsd-go-windows-amd64.exe` | Windows x86_64 |
| `vlmcsd-go-windows-386.exe` | Windows x86 |
| `vlmcsd-go-windows-arm64.exe` | Windows ARM64 |
| `vlmcsd-go-linux-amd64` | Linux x86_64 |
| `vlmcsd-go-linux-386` | Linux x86 |
| `vlmcsd-go-linux-arm64` | Linux ARM64 |
| `vlmcsd-go-linux-armv7` | Linux ARMv7 |
| `vlmcsd-go-darwin-amd64` | macOS Intel |
| `vlmcsd-go-darwin-arm64` | macOS Apple Silicon |
| `vlmcsd-go-freebsd-amd64` | FreeBSD x86_64 |
| `vlmcsd-go-freebsd-arm64` | FreeBSD ARM64 |
| `vlmcsd-go-openbsd-amd64` | OpenBSD x86_64 |
| `vlmcsd-go-netbsd-amd64` | NetBSD x86_64 |

Show every platform supported by the installed Go toolchain:

```powershell
go tool dist list
```

Quick compatibility check with the original `vlmcs.exe` client:

```powershell
.\vlmcsd-go.exe -L 0.0.0.0:1688 -r 0
.\..\vlmcsd\bin\vlmcs.exe 127.0.0.1:1688 -6
.\..\vlmcsd\bin\vlmcs.exe 127.0.0.1:1688 -5
.\..\vlmcsd\bin\vlmcs.exe 127.0.0.1:1688 -4
```

## Maintenance Rule

Every new user-visible feature, option, behavior change, or operational
requirement must be documented in this README in the same change that introduces
it. Keep the option table and examples current.
