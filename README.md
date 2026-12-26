[![Readme Card](https://github-readme-stats-fast.vercel.app/api/pin/?username=cyclone-github&repo=jotti&theme=gruvbox)](https://github.com/cyclone-github/jotti/)

[![GitHub issues](https://img.shields.io/github/issues/cyclone-github/jotti.svg)](https://github.com/cyclone-github/jotti/issues)
[![License](https://img.shields.io/github/license/cyclone-github/jotti.svg)](LICENSE)
[![GitHub release](https://img.shields.io/github/release/cyclone-github/jotti.svg)](https://github.com/cyclone-github/jotti/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/cyclone-github/jotti.svg)](https://pkg.go.dev/github.com/cyclone-github/jotti)
[![CI](https://github.com/cyclone-github/jotti/actions/workflows/deps-ci.yml/badge.svg?branch=main)](https://github.com/cyclone-github/jotti/actions/workflows/deps-ci.yml)

# jotti - Cyclone's Jotti Uploader

A lightweight CLI file uploader written in pure Go for Jotti's malware scanning service.

Jotti is a lesser-known alternative to VirusTotal that allows users to scan suspicious files using multiple antivirus engines.

The tool calculates the SHA1 checksum of each file and checks whether it already exists on Jotti before uploading, eliminating unnecessary duplicate uploads.

```
$ ./jotti_amd64.bin jotti_amd64.exe
SHA1 Checksum: 7bbaea591789073aaf96ce2669e6238196cb9093
Progress: [====================] 100.00% (sent) - waiting response...OK
https://virusscan.jotti.org/en-US/search/hash/7bbaea591789073aaf96ce2669e6238196cb9093
```

## Installation

Jotti Uploader can be downloaded as a ready-to-use executable or compiled from source code using Go.

### Option 1: Download the latest release (recommended for most users)

Download: https://github.com/cyclone-github/jotti/releases/latest

### Option 2: Install the latest stable release using Go

If you have Go installed, the following command will automatically download, compile and install the latest stable release of Jotti Uploader.

```bash
go install -trimpath -ldflags="-s -w" github.com/cyclone-github/jotti@latest
```

### Option 3: Install the latest development version using Go

If you want the newest features and improvements before they are officially released, use the following command to download, compile and install Jotti Uploader directly from the repository's main branch.

```bash
go install -trimpath -ldflags="-s -w" github.com/cyclone-github/jotti@main
```

### Features:

- Uploads files to Jotti's malware scanning service
- SHA1 checksum calculation
- Checks for previously submitted files before uploading
- Supports multiple files in a single command
- Real-time upload progress bar
- Automatically generates scan result URLs
- Enforces Jotti's 250 MB file size limit
- Rate limit detection
- HTTP client timeout
- No API key required
- Linux AMD64, Linux ARM64 and Windows AMD64 executables
- Pure Go implementation with no third-party Go module dependencies

### Usage Examples:

| Usage | Command Line |
|---|---|
| Scan a single file | `./jotti file.exe` |
| Scan multiple files | `./jotti file1.exe file2.exe file3.exe` |
| Scan all executable files in a directory (Linux shell) | `./jotti *.exe` |
| Scan a file containing spaces in its filename | `./jotti "my file.exe"` |
| Display version information | `./jotti -version` |
| Display help menu | `./jotti -help` |

### Supported Options:

| Option | Description |
|---|---|
| {file_to_scan} | File or files to submit to Jotti |
| -version | Displays version information |
| -help | Displays help menu |

### Rate Limits:

Jotti enforces a rate limit which this tool honors once it has been reached.

When the tool detects Jotti's rate limit message, it exits with status code 2.

If you need to scan more files, consider supporting the Jotti project by purchasing an API key.

### Notes:

- Files exceeding 250 MB (250 MiB as enforced by the tool) are skipped.
- Directories are skipped.
- Previously submitted files are not uploaded again.
- The tool provides a URL to view scan results rather than displaying individual antivirus results in the terminal.
- Jotti shares submitted files with antivirus companies. Do not upload confidential or sensitive files.

### Compile from source:

If you want the latest features and improvements, you can compile Jotti Uploader directly from source code.

Requirements:

- Git
- Go (see [go.mod](go.mod) for the minimum required Go version)

Clone the repository:

```bash
git clone https://github.com/cyclone-github/jotti.git
cd jotti
```

Compile the binary:

```bash
go build -trimpath -ldflags="-s -w" .
```

To compile and install the binary to your Go binary directory:

```bash
go install -trimpath -ldflags="-s -w" .
```

Compile from source code how-to:

- https://github.com/cyclone-github/scripts/blob/main/intro_to_go.txt

### Changelog:

- https://github.com/cyclone-github/jotti/blob/main/CHANGELOG.md

### References:

- Jotti's malware scanning service: https://virusscan.jotti.org/

### License:

GNU General Public License v2.0.

See [LICENSE](LICENSE) for licensing information.

If you found Jotti Uploader to be helpful, please consider giving this repository a star!
