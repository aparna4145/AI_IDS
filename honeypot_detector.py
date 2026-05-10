import pandas as pd
import json
from datetime import datetime, timedelta
import argparse

def parse_honeypot_logs(file_path):
    """
    Parse the honeypot logs CSV file where each line is a JSON string.
    """
    logs = []
    with open(file_path, 'r') as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    log_entry = json.loads(line)
                    logs.append(log_entry)
                except json.JSONDecodeError as e:
                    print(f"Error parsing line: {line} - {e}")
    return pd.DataFrame(logs)

def detect_brute_force_attacks(df, max_attempts=3, time_window_minutes=5):
    """
    Detect brute force attacks based on repeated login attempts from the same IP
    within a time window.
    """
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    df = df.sort_values('timestamp')

    attacks = []

    for ip in df['src_ip'].unique():
        ip_logs = df[df['src_ip'] == ip].copy()
        ip_logs = ip_logs.sort_values('timestamp')

        for i, row in ip_logs.iterrows():
            # Check attempts within time window
            start_time = row['timestamp']
            end_time = start_time + timedelta(minutes=time_window_minutes)

            window_attempts = ip_logs[
                (ip_logs['timestamp'] >= start_time) &
                (ip_logs['timestamp'] <= end_time)
            ]

            if len(window_attempts) >= max_attempts:
                attacks.append({
                    'src_ip': ip,
                    'start_time': start_time,
                    'end_time': end_time,
                    'attempts': len(window_attempts),
                    'usernames': window_attempts['username'].tolist(),
                    'passwords': window_attempts['password'].tolist(),
                    'attack_type': 'Brute Force'
                })
                break  # Only flag once per IP per window

    return attacks

def detect_dictionary_attacks(df, common_passwords=None):
    """
    Detect dictionary attacks using common passwords.
    """
    if common_passwords is None:
        common_passwords = ['admin', 'password', '123456', 'root', 'welcome', 'oracle', 'test']

    attacks = []
    for idx, row in df.iterrows():
        if row['password'] in common_passwords:
            attacks.append({
                'src_ip': row['src_ip'],
                'timestamp': row['timestamp'],
                'username': row['username'],
                'password': row['password'],
                'attack_type': 'Dictionary Attack'
            })

    return attacks

def main():
    parser = argparse.ArgumentParser(description='Detect attacks in honeypot logs')
    parser.add_argument('file_path', help='Path to the honeypot logs CSV file')
    parser.add_argument('--max_attempts', type=int, default=3, help='Max attempts per IP in time window')
    parser.add_argument('--time_window', type=int, default=5, help='Time window in minutes')
    args = parser.parse_args()

    # Parse logs
    df = parse_honeypot_logs(args.file_path)
    print(f"Loaded {len(df)} log entries")

    # Detect attacks
    brute_force_attacks = detect_brute_force_attacks(df, args.max_attempts, args.time_window)
    dictionary_attacks = detect_dictionary_attacks(df)

    # Combine and deduplicate
    all_attacks = brute_force_attacks + dictionary_attacks
    # Remove duplicates based on IP and timestamp
    seen = set()
    unique_attacks = []
    for attack in all_attacks:
        key = (attack['src_ip'], str(attack.get('timestamp', attack.get('start_time'))))
        if key not in seen:
            seen.add(key)
            unique_attacks.append(attack)

    # Output results
    if unique_attacks:
        print(f"\nDetected {len(unique_attacks)} potential attacks:")
        for attack in unique_attacks:
            timestamp = attack.get('timestamp') or attack.get('start_time')
            print(f"- {attack['attack_type']} from {attack['src_ip']} at {timestamp}")
            if 'attempts' in attack:
                print(f"  Attempts: {attack['attempts']}")
            if 'usernames' in attack:
                print(f"  Usernames: {attack['usernames'][:3]}...")  # Show first 3
    else:
        print("\nNo attacks detected based on current rules.")

if __name__ == '__main__':
    main()