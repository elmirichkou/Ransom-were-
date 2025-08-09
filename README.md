# Real-Time Ransomware Detection & Mitigation

## Overview
This project implements a real-time ransomware detection and mitigation system built in Python.  
It monitors filesystems, scans with YARA rules, computes hashes and queries VirusTotal, quarantines suspicious files, can disable network interfaces, and generates human-friendly reports using the Gemini API, more than 30 ransomware samples were tried (from MalwareBazaar and AnyRun) such as WannaCry,Jigsaw,Rex,Cerber,Satana,BlackCat,Erebus,Avoslocker,Crypren,TeslaCrypt,Petya and more.

>  **Warning:** This project contains tooling intended to handle malware samples. Run only in an isolated lab (VM) with full controls and backups. Do NOT run on a production or personal machine.

## Features
- Real-time file monitoring using `watchdog`
- YARA-based signature detection (YARA rules directory)
- File hashing (SHA-256) and VirusTotal lookups
- Quarantine and basic folder protection : you cannot execute files in this folder + README.
- Temporary network disabling (Windows `netsh`) to contain threats
- Desktop notifications (Plyer) for Windows
- Gemini AI integration to generate incident reports from logs

## Repo structure
```
ransomware-detection/
├─ yara_rules/
├─ screenshots/
├─ main.py
├─ config_example.py
├─ requirements.txt
├─ README.md
├─ .gitignore
└─ LICENSE
```

## Installation
1. Clone the repository:
```bash
git clone https://github.com/elmirichkou/ransomware-detection.git
cd ransomware-detection
```

2. Create a Python virtual environment and install dependencies:
```bash
python -m venv venv
# Windows
venv\Scripts\activate
# Linux / macOS
source venv/bin/activate

pip install -r requirements.txt
```

3. Create a `config.py` from the provided example and fill in your API keys and paths:
```bash
cp config_example.py config.py
# then edit config.py and add keys/adjust paths
```

## Usage
```bash
python main.py
```

## License
MIT — see `LICENSE` file.
