# Honeypot Attack Detector

A simple Python script to detect brute force and dictionary attacks from honeypot logs.

## Features

- Parses honeypot logs in JSON-per-line CSV format
- Detects brute force attacks (multiple attempts from same IP in time window)
- Detects dictionary attacks (use of common passwords)
- Configurable detection parameters

## Usage

```bash
python honeypot_detector.py path/to/honeypot_logs.csv
```

### Options

- `--max_attempts`: Maximum login attempts per IP within time window (default: 3)
- `--time_window`: Time window in minutes for brute force detection (default: 5)

Example:
```bash
python honeypot_detector.py honeypot_logs.csv --max_attempts 5 --time_window 10
```

## Requirements

- Python 3.6+
- pandas
- No additional dependencies needed

## Input Format

The script expects a CSV file where each line is a JSON object like:
```json
{"timestamp":"2026-01-05 10:12:21","src_ip":"192.168.1.10","username":"root","password":"admin","session_duration":2.3}
```

## Detection Logic

### Brute Force
- Groups attempts by source IP
- Counts attempts within a sliding time window
- Flags IPs with attempts >= max_attempts

### Dictionary Attack
- Checks passwords against a list of common passwords
- Flags any matching attempts

## Troubleshooting

- **JSON parsing errors**: Ensure each line in the CSV is valid JSON
- **No attacks detected**: Adjust `--max_attempts` or `--time_window` parameters
- **Memory issues**: For very large log files, process in chunks

## Integration

This script can be integrated into the existing IDS backend by:
1. Adding a new API endpoint in `backend/app.py`
2. Calling this detection logic for honeypot files
3. Combining results with network flow detections