# Live2Motion Desktop Receiver

A small program for macOS and Windows that receives files sent by the
Live2Motion app over your local Wi-Fi network and saves them in a folder on
your computer.

It is one executable file with no installer and no dependencies. It does not
connect to the internet, has no account, and collects nothing.

> **This is an open-source sample, provided as is.** It is released under the
> MIT License, is not maintained or supported, and comes with no warranty of any
> kind. You use it at your own risk. See [LICENSE](LICENSE). It is not part of
> the Live2Motion app.

## Download and first run

Ready-made executables are attached to each
[release](https://github.com/joexusun/live2motion-receiver/releases), with a
`SHA256SUMS.txt` file to check the download against. You can also build them
yourself; see [Build](#build).

**The executables are not code-signed or notarized.** macOS and Windows warn
about, or block, an unsigned program downloaded from the internet. Whether to
run it is your decision: the source is here to read and to build.

- **macOS**: unzip the download, then in Terminal:

  ```bash
  cd ~/Downloads
  xattr -d com.apple.quarantine live2motion-receiver-mac
  ./live2motion-receiver-mac
  ```

  Without the `xattr` step, macOS refuses to open the program. You can instead
  try to open it once, then allow it under System Settings > Privacy &
  Security > Open Anyway.
- **Windows**: double-click the `.exe`. If Microsoft Defender SmartScreen
  appears, choose More info > Run anyway. Use the `x64` file on most PCs and
  the `arm64` file on ARM devices.

## Use

1. Start the program. A window shows the computer's address, the port, and a
   six-digit access code.
2. In the Live2Motion app, pick this computer from the list of receivers, or
   type in the address and port. Enter the access code.
3. Send. Files appear in `Pictures/Live2Motion` in your home folder.

Keep the window open while sending. Close it or press Ctrl+C to stop.

The phone and the computer must be on the same network. The first time it
runs, the operating system may ask whether to allow incoming network
connections (Windows Firewall) or access to devices on the local network
(macOS). The receiver cannot work without that.

A status page is available on the computer itself at `http://127.0.0.1:8787/`.

### Options

Settings are remembered between starts.

| Option | Meaning |
| --- | --- |
| `-dir <folder>` | Folder to save files in. Default: `Pictures/Live2Motion`. |
| `-port <number>` | TCP port. Default: 8787. If it is taken, a free port is used. |
| `-name <text>` | Name shown in the app. Default: the computer's name. |
| `-new-token` | Generate a new access code. |
| `-token <text>` | Use your own access code. |
| `-no-token` | Do not require an access code. Not recommended. |
| `-min-free-gb <number>` | Refuse files that would leave less free disk space than this. Default: 2. |
| `-no-discovery` | Do not announce the receiver on the network. |

## What it does with files

- Saves each file under the name the app sends, in the one destination folder.
  Any folder part of the name is dropped, and characters that are not allowed
  in file names are replaced.
- Checks the SHA-256 checksum sent with the file and rejects a file that does
  not match.
- Never overwrites. A file that is already there with the same content is
  reported as a duplicate. A different file with the same name is saved with a
  number added, such as `IMG_0001 (1).MP.jpg`.
- Sets the file's modification time to the capture time sent by the app.
- Refuses a file when the disk would be left with less than the minimum free
  space.

## Security

- **Transfers are not encrypted.** Files travel as plain HTTP. Anyone on the
  same network who can capture traffic can read them. Use it only on a network
  you trust.
- The access code keeps other devices on the network from sending files to your
  computer. It is six digits, and an address is locked out for a minute after
  five wrong tries. It is sent unencrypted, so it does not protect against
  someone who can capture traffic.
- Connections from addresses outside the local network are refused.
- The receiver only writes into the destination folder. It never reads files
  back out and never deletes or replaces existing files.

## Protocol

The receiver listens for HTTP on a TCP port and announces itself with DNS-SD
(Bonjour) as service type `_live2motion._tcp`.

### `GET /health`

Returns `200` and JSON:

```json
{
  "status": "ok",
  "device": "Study Mac",
  "dest_dir": "/Users/me/Pictures/Live2Motion",
  "free_bytes": 75376107520,
  "free_gb": 70.2,
  "min_free_gb": 2,
  "low_space": false,
  "media_scan_available": false,
  "received_count": 12
}
```

### `POST /upload`

The request body is the raw file. `Content-Length` is required.

| Header | Meaning |
| --- | --- |
| `X-Filename` | File name, percent-encoded UTF-8. Required. |
| `X-SHA256` | Lower-case hexadecimal SHA-256 of the body. |
| `X-Capture-Timestamp` | Capture time in seconds since 1970, with optional fraction. |
| `X-Is-Favorite` | `1` if the item is a favorite. |
| `X-Auth-Token` | The access code, when one is set. Also sent with `/health`. |

Returns `200` and JSON:

```json
{
  "status": "ok",
  "filename": "IMG_0001.MP.jpg",
  "size_bytes": 5000000,
  "sha256": "e593...9a9a",
  "free_gb": 70.19,
  "deduplicated": false,
  "media_scanned": false,
  "is_favorite": false
}
```

Errors are JSON with `status` and `error`:

| Code | Meaning |
| --- | --- |
| 400 | Bad file name or checksum header, or the upload was cut short. |
| 401 | Access code missing or wrong. |
| 403 | The sender is not on the local network. |
| 411 | No `Content-Length`. |
| 422 | The data does not match `X-SHA256`. |
| 429 | Too many wrong access codes. |
| 503 | Too many uploads at once. |
| 507 | Not enough free space. The body also has `free_gb` and `min_free_gb`. |

## Build

Requires Go 1.22 or later. There are no third-party dependencies.

```bash
go test ./...
```

```bash
./build.sh
```

`build.sh` writes a universal macOS executable and Windows executables for x64
and ARM64 into `dist/`, plus a zip of the macOS executable and `SHA256SUMS.txt`.

Set the environment variable `L2M_DEBUG=1` to log discovery traffic.

## Limits

- IPv4 only.
- Discovery does not check whether another device already uses the same name.
- No graphical interface. The program runs in a terminal window.
