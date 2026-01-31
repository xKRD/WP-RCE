# 🔍 WordPress RCE Mass Scanner

![Python Version](https://img.shields.io/badge/python-3.7+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)
![CVEs](https://img.shields.io/badge/CVEs-30+-red.svg)

Advanced WordPress vulnerability scanner targeting **30+ critical RCE vulnerabilities** (2019-2025). Supports both single-target and mass scanning with multi-threading.

---

## Features

- **30+ CVE Database** - Critical RCE vulnerabilities from 2019-2025
- **Mass Scanning** - Multi-threaded scanning of hundreds of targets
- **Smart Detection** - Automatic version fingerprinting
- **Multiple Export Formats** - JSON, CSV, and detailed TXT reports
- **Real-time Progress** - Live vulnerability discovery during scans
- **Zero Authentication** - Detects unauthenticated RCE vulnerabilities

---

## Quick Start

### Installation

```bash
git clone https://github.com/yourusername/wp-rce-scanner.git
cd wp-rce-scanner
pip install -r requirements.txt
```

### Single Target Scan

```bash
python WP-RCE.py https://target.com
```

### Mass Scan

```bash
python WP-RCE.py --mass targets.txt --threads 30
```

### Export Results

```bash
python WP-RCE.py --mass targets.txt --export
```

---

## 📖 Usage

### Basic Commands

| Command | Description |
|---------|-------------|
| `python WP-RCE.py <URL>` | Scan single WordPress site |
| `--mass <file>` | Mass scan from target list |
| `--threads <N>` | Set concurrent threads (default: 20) |
| `--export` | Export results to JSON/CSV/TXT |
| `--show-requests` | Show all HTTP requests (debug) |

### Examples

**Fast Mass Scan (50 threads):**
```bash
python WP-RCE.py --mass targets.txt --threads 50 --export
```

**Ultra Aggressive Mode (100 threads):**
```bash
python WP-RCE.py --mass targets.txt --threads 100
```

**Debug Mode:**
```bash
python WP-RCE.py --mass targets.txt --show-requests
```

### Target File Format

Create `targets.txt` with one URL per line:
```
https://site1.com
http://site2.com
site3.com
```

---

## 🎯 CVE Coverage

### 2025 CVEs
- CVE-2025-5394 - Alone Theme (Critical 9.8)
- CVE-2025-7384 - Contact Form 7 Database (Critical 9.8)
- CVE-2025-34085 - Simple File List (Critical 10.0)
- CVE-2025-26936 - Fresh Framework (Critical 10.0)

### 2024 CVEs
- CVE-2024-25600 - Bricks Builder (Critical 9.8)

### 2020-2023 CVEs
- CVE-2023-5360 - Royal Elementor Addons
- CVE-2022-24663 - PHP Everywhere
- CVE-2020-25213 - File Manager (Critical 10.0)
- **+20 more critical vulnerabilities**

[Full CVE list in source code]

---

## 📊 Output Examples

### Terminal Output
```
[5/100] [VULNERABLE] https://target.com - C:3 H:1 M:0
    └─ CVE-2025-34085: Simple File List Plugin
    └─ CVE-2024-25600: Bricks Builder Theme
```

### Exported Files
- `mass_scan_results.json` - Detailed JSON report
- `mass_scan_results.csv` - Spreadsheet-friendly format
- `vulnerable_sites.txt` - Detailed vulnerability breakdown

---

## ⚙️ Performance Tuning

| Threads | Speed | Stability | Use Case |
|---------|-------|-----------|----------|
| 20 | Normal | Stable | Default (recommended) |
| 50 | Fast | Moderate | Quick scans |
| 100+ | Ultra | Unstable | Large datasets, risk detection loss |

---

## 🛠️ Requirements

```
requests
packaging
colorama
urllib3
```

Install: `pip install -r requirements.txt`

---

## 📧 Contact

- **Author:** Shada007 [Shada Kurdistani]
- **Website:** WwW.Hackers.Krd
- **GitHub:** [@xKRD](https://github.com/xKRD)

---

**Happy hunting!**
