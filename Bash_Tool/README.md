# Nginx Log Analyzer

A Bash tool that analyzes Nginx access logs, summarizes traffic and highlights suspicious activity such as scanners, brute-force-like behaviour and common web attack patterns.

## Objective

Web server logs are large and hard to read by hand. This tool turns an Nginx access log into a short, readable report so an analyst can quickly see who is visiting, what they request, and which clients look malicious. It was built as part of Scripting & Automation Phase 1 to practise Bash scripting with `awk`, `grep`, `sed`, `sort`, `uniq` and `head`.

## Features

- Traffic summary: valid requests, skipped (corrupted) lines, unique IPs, data sent in MB, and first/last request time
- Top N IP addresses, requested paths, HTTP methods and user agents
- Status code breakdown by class (2xx, 3xx, 4xx, 5xx) and top codes with their meanings
- Requests per hour shown as a text bar chart
- Security findings:
  - IPs that cause many client errors (4xx), a sign of scanning or brute forcing
  - Requests containing attack patterns (path traversal, `/etc/passwd`, `wp-login`, `.env`, SQL injection, `<script>`)
  - Known scanner tools in the User-Agent (sqlmap, nikto, nmap, masscan, gobuster and others)
- Command-line options: log file, number of entries, error threshold, and an optional report file
- Input validation and clear error messages
- Corrupted log lines are skipped and counted instead of crashing the tool
- Built-in help (`-h`)

## Requirements

- Linux or macOS with Bash 4+
- Standard tools: `awk`, `grep`, `sed`, `sort`, `uniq`, `head`, `tail`, `wc`, `mktemp`, `tee`
- An Nginx access log in the default **combined** format:
  ```
  203.0.113.5 - - [01/Dec/2026:10:01:01 +0000] "GET /index.html HTTP/1.1" 200 1234 "-" "Mozilla/5.0"
  ```
- Read permission on the log file (reading `/var/log/nginx/` usually needs `sudo`)

## How to Run

```bash
# 1. Go to the tool folder
cd Phase-1/Bash-Tool

# 2. Make the script executable (first time only)
chmod +x tool.sh

# 3. Run it
./tool.sh -f sample_access.log
```

### Options

| Option | Description | Default |
|---|---|---|
| `-f FILE` | Nginx access log to analyze | `/var/log/nginx/access.log` |
| `-n NUMBER` | Number of entries in each top list | `5` |
| `-t NUMBER` | 4xx errors from one IP before it is flagged | `5` |
| `-o FILE` | Also save the report to this file | not saved |
| `-h` | Show the help message | |

## Example Usage

```bash
# Analyze the included sample log
./tool.sh -f sample_access.log

# Show the top 10 entries and flag IPs with 3 or more errors
./tool.sh -f sample_access.log -n 10 -t 3

# Save the report to a file
./tool.sh -f sample_access.log -o report.txt

# Analyze a real Nginx log (you must be authorized to read it)
sudo ./tool.sh -f /var/log/nginx/access.log

# Show help
./tool.sh -h
```

`sample_access.log` is a fake log made for testing. It contains normal traffic, a scanner probing for sensitive files, a sqlmap attack and one corrupted line.

## Example Output

```
NGINX LOG ANALYSIS REPORT
File:      sample_access.log

=== SUMMARY ===
  Valid requests:        134
  Skipped lines:         1
  Unique IPs:            8
  Data sent:             2.98 MB
  First request:         01/Dec/2026:03:04:16 +0000
  Last request:          01/Dec/2026:22:54:49 +0000

=== TOP 5 IP ADDRESSES ===
      26  192.168.1.10
      24  192.168.1.22
      21  41.58.12.7
      21  172.16.4.9
      17  10.0.0.5

=== STATUS CODE CLASSES ===
  2xx        86  (64.2%)
  3xx        19  (14.2%)
  4xx        22  (16.4%)
  5xx         7  (5.2%)

=== TOP 5 STATUS CODES ===
      86  200  OK
      21  404  Not Found
      15  304  Not Modified
       7  500  Internal Server Error
       4  301  Moved Permanently

=== SECURITY FINDINGS ===
[1] IPs with >= 5 client errors (4xx):
  [!] 203.0.113.50     10 errors

[2] Requests matching attack patterns (traversal, SQLi, XSS, admin probes):
  9 suspicious request(s). Top sources:
       7  203.0.113.50
       2  198.51.100.23

[3] Known scanner tools in User-Agent:
       4  198.51.100.23 sqlmap/1.7.11#stable (https://sqlmap.org)
```

(The full report also includes top paths, HTTP methods, user agents and requests per hour.)

### Error handling examples

```
$ ./tool.sh -f nope.log
[ERROR] File not found: nope.log
Use -h for help.

$ ./tool.sh -f sample_access.log -n 0
[ERROR] -n must be a positive whole number.
Use -h for help.

$ ./tool.sh -f /etc/hostname
[ERROR] No valid Nginx log entries found in /etc/hostname.
Use -h for help.
```

### Screenshots

Screenshots of the tool running are in the [`screenshots/`](screenshots/) folder.

## How It Works

1. Reads the options with `getopts` and validates the file and numbers.
2. Copies only valid log lines to a temporary file (a quoted request followed by a 3-digit status code) and counts the skipped ones. The temp file is deleted automatically when the script exits.
3. Extracts each field with `awk`, using the double quote as the separator for the request, status and user agent.
4. Ranks values with `sort | uniq -c | sort -rn | head`.
5. Runs the security checks with `grep -E` patterns and `awk`.
6. Prints the report, and also saves it with `tee` if `-o` is given.

## Challenges Faced

> Edit this section so it describes the problems you personally ran into. These are the main technical challenges in building the tool.

- **Parsing the log format.** Each line mixes spaces and quoted text, so splitting on spaces breaks the request and user agent. Using `"` as the `awk` field separator fixed this.
- **Corrupted lines.** A badly formatted line produced wrong counts. I filter the log first and report how many lines were skipped.
- **User agents with spaces.** `uniq -c` puts the count first, so values containing spaces were cut off. I rebuild the value after the count in the `rank()` function.
- **Avoiding false alarms.** A simple "many errors" check flags ordinary users, so IPs are only flagged after a configurable threshold.
- **Testing without real attacks.** I had no real server logs, so I generated a realistic sample log with scanner and attack traffic.
- **Cleaning up.** The temporary file must always be removed, even if the script stops early, so I used `trap ... EXIT`.

## Future Improvements

- Support custom or JSON log formats, and compressed logs (`.gz`)
- Filter by date range or time window
- Detect more attacks (brute-force on login paths, rate-based flooding) and allow a custom pattern file
- Look up IPs against a blocklist or geolocation
- Export the report as CSV, JSON or HTML
- Colour output and a follow mode that watches the log live
- Send an alert (email or webhook) when a suspicious IP is found
- Add automated tests

## Safety

Only analyze logs from systems you own or have permission to access.

