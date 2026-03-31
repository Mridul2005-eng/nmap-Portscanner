# nmap-portscanner

A lightweight TCP port scanner with a graphical user interface built with Python and Tkinter.

## Features

- **Preset-based interface** - choose common scan ranges quickly or switch to a custom range
- **Pooled concurrency** - uses a fixed-size worker pool for more stable scanning
- **Service identification** - automatically labels well-known ports (FTP, SSH, HTTP, HTTPS, MySQL, RDP, etc.)
- **Real-time progress** - progress bar and elapsed-time counter update live during a scan
- **Structured results view** - open ports are shown in a table with a separate activity log
- **Stop at any time** - cancel a running scan gracefully
- **Flexible export** - save discovered open ports as `.csv`, `.json`, or `.txt`
- **Cross-platform** - runs on Windows, macOS, and Linux

## Requirements

- Python 3.7 or newer
- Tkinter (included in the standard Python distribution; on Debian/Ubuntu install `python3-tk`)

No third-party packages are required.

## Installation

```bash
git clone https://github.com/Mridul2005-eng/nmap-portscanner.git
cd nmap-portscanner
```

## Usage

```bash
python portscanergui.py
```

1. Enter the **Target** - an IP address (for example `192.168.1.1`) or hostname (for example `scanme.nmap.org`).
2. Choose a preset such as **Top 1K**, **Web Ports**, **Remote Access**, **Full Range**, or switch to **Custom**.
3. If you choose **Custom**, set the **Start Port** and **End Port** manually.
4. Click **Start Scan**. Open ports appear in real time in the results table and activity log.
5. Click **Stop** to cancel a scan early.
6. After a scan completes, click **Export Results** to write the open-port list to a file.

## Detected Services

The following ports are automatically labelled:

| Port | Service   |
|------|-----------|
| 21   | FTP       |
| 22   | SSH       |
| 23   | Telnet    |
| 25   | SMTP      |
| 53   | DNS       |
| 80   | HTTP      |
| 110  | POP3      |
| 143  | IMAP      |
| 443  | HTTPS     |
| 3306 | MySQL     |
| 3389 | RDP       |
| 5900 | VNC       |
| 8080 | HTTP-Alt  |

Ports not in the list are reported as `Unknown`.

## Project Structure

```text
nmap-portscanner/
|-- portscanergui.py   # Main application
`-- README.md
```

## Credits

This repository is based on the original project by [techtrainer20](https://github.com/techtrainer20):

- Original repository: <https://github.com/techtrainer20/nmap_portscan_gui>
- Original project notice: released under the MIT License

This version includes modifications and updates made by Mridul Howlader while preserving credit to the original author.

## License

This project is distributed under the MIT License. See the [LICENSE](LICENSE) file for details.

## Disclaimer

Use this tool only on hosts and networks you own or have explicit permission to scan. Unauthorized port scanning may be illegal in your jurisdiction.

