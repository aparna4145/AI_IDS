from flask import Flask, request, jsonify
from flask_cors import CORS
import pandas as pd
import numpy as np
import tensorflow as tf
import pickle
import yagmail
import traceback
import hashlib
import io
import time
from datetime import datetime

app = Flask(__name__)
CORS(app)

MODEL_PATH = "d:/IDS/ml/model.h5"
SCALER_PATH = "d:/IDS/ml/scaler.pkl"
ENCODER_PATH = "d:/IDS/ml/label_encoder.pkl"

model = None
scaler = None
encoder = None
last_alert_signature = {
    'hash': None,
    'timestamp': 0
}

# =============================
# LOAD MODEL + PREPROCESSORS
# =============================
def load_resources():
    global model, scaler, encoder
    try:

        print("Loading Model...")
        model = tf.keras.models.load_model(MODEL_PATH)

        print("Loading Scaler...")
        with open(SCALER_PATH, "rb") as f:
            scaler = pickle.load(f)

        print("Loading Encoder...")
        with open(ENCODER_PATH, "rb") as f:
            encoder = pickle.load(f)

        print("Resources loaded successfully.")

    except Exception as e:
        print(f"Error loading resources: {e}")


# =============================
# GENERAL LOG PARSING FUNCTIONS
# =============================
def detect_log_format(file_content):
    """
    Detect the format of log file content.
    Returns: ('honeypot', df) or ('network', df) or ('unknown', None)
    """
    content = file_content.decode('utf-8', errors='ignore').strip()
    
    # Check for honeypot JSON format
    if content.startswith('{'):
        df = parse_honeypot_logs(file_content)
        return 'honeypot', df
    
    # Check for CSV format (contains commas and multiple lines)
    lines = content.split('\n')[:5]  # Check first few lines
    if len(lines) > 1 and any(',' in line for line in lines):
        try:
            from io import StringIO
            df = pd.read_csv(StringIO(content))
            # Clean column names
            df.columns = df.columns.str.strip()
            # Check if it has network flow features
            if df.shape[1] >= 70:  # Network flows have ~78 features
                return 'network', df
            else:
                return 'unknown', df
        except:
            pass
    
    # Check for other log formats (space/tab separated)
    if len(lines) > 1:
        # Try to parse as space/tab separated logs with flexible parsing
        try:
            # Use a more flexible approach for log files
            df = pd.read_csv(StringIO(content), sep=r'\s{2,}', header=None, engine='python')
            if not df.empty and df.shape[0] > 0:
                return 'generic_log', df
        except:
            # If regex fails, try simple split approach
            try:
                data = []
                for line in content.split('\n'):
                    if line.strip():
                        parts = line.split()
                        if len(parts) >= 3:  # At least timestamp, level, message
                            data.append(parts)
                if data:
                    df = pd.DataFrame(data)
                    return 'generic_log', df
            except:
                pass
    
    return 'unknown', None

def parse_generic_logs(df):
    """
    Parse generic log files and extract basic security insights.
    """
    if df.empty:
        return 0, len(df), {}
    
    attacks = []
    attack_summary = {}
    
    # Look for common patterns in generic logs
    for idx, row in df.iterrows():
        row_text = ' '.join(str(val) for val in row.values if pd.notna(val))
        
        # Check for authentication failures
        if any(keyword in row_text.lower() for keyword in ['failed', 'invalid', 'denied', 'unauthorized']):
            attacks.append({
                'type': 'Authentication Failure',
                'content': row_text[:200],  # First 200 chars
                'line': idx + 1
            })
            attack_summary['Authentication Failure'] = attack_summary.get('Authentication Failure', 0) + 1
        
        # Check for suspicious patterns
        elif any(keyword in row_text.lower() for keyword in ['attack', 'exploit', 'malware', 'virus']):
            attacks.append({
                'type': 'Suspicious Activity',
                'content': row_text[:200],
                'line': idx + 1
            })
            attack_summary['Suspicious Activity'] = attack_summary.get('Suspicious Activity', 0) + 1
    
    return len(attacks), len(df), attack_summary

# =============================
# HONEYPOT DETECTION FUNCTIONS
# =============================
def parse_honeypot_logs(file_content):
    """
    Parse honeypot logs from file content (JSON per line format).
    """
    import json
    logs = []
    for line in file_content.decode('utf-8').strip().split('\n'):
        line = line.strip()
        if line:
            try:
                log_entry = json.loads(line)
                logs.append(log_entry)
            except json.JSONDecodeError:
                continue  # Skip invalid lines
    return pd.DataFrame(logs)

def detect_honeypot_attacks(df):
    """
    Detect attacks in honeypot logs.
    Returns (threat_count, total_entries, attack_details)
    """
    from datetime import timedelta

    if df.empty:
        return 0, 0, {}

    df['timestamp'] = pd.to_datetime(df['timestamp'])
    df = df.sort_values('timestamp')

    attacks = []
    attack_summary = {}

    # Brute force detection
    for ip in df['src_ip'].unique():
        ip_logs = df[df['src_ip'] == ip].copy()
        ip_logs = ip_logs.sort_values('timestamp')

        for i, row in ip_logs.iterrows():
            start_time = row['timestamp']
            end_time = start_time + timedelta(minutes=5)

            window_attempts = ip_logs[
                (ip_logs['timestamp'] >= start_time) &
                (ip_logs['timestamp'] <= end_time)
            ]

            if len(window_attempts) >= 3:
                attacks.append({
                    'type': 'Brute Force',
                    'ip': ip,
                    'attempts': len(window_attempts),
                    'time': start_time
                })
                attack_summary['Brute Force'] = attack_summary.get('Brute Force', 0) + 1
                break

    # Dictionary attack detection
    common_passwords = ['admin', 'password', '123456', 'root', 'welcome', 'oracle', 'test']
    for idx, row in df.iterrows():
        if str(row['password']) in common_passwords:
            attacks.append({
                'type': 'Dictionary Attack',
                'ip': row['src_ip'],
                'password': row['password'],
                'time': row['timestamp']
            })
            attack_summary['Dictionary Attack'] = attack_summary.get('Dictionary Attack', 0) + 1

    # Remove duplicates
    unique_attacks = []
    seen = set()
    for attack in attacks:
        key = (attack['ip'], str(attack['time']))
        if key not in seen:
            seen.add(key)
            unique_attacks.append(attack)

    return len(unique_attacks), len(df), attack_summary

# =============================
# EMAIL ALERT FUNCTION
# =============================
def send_email_alert(threat_count, total, threat_summary=None, analysis_hash=None):

    signature = f"{threat_count}:{total}"
    now = time.time()

    if last_alert_signature['hash'] == signature:
        if now - last_alert_signature['timestamp'] < 60:
            return

    try:

        yag = yagmail.SMTP(
            "aparna182003@gmail.com",
            "flrrinuqnesjybqo"
        )

        subject = f"🚨 DeepGuard IDS Alert: {threat_count} Threat(s) Detected"

        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        benign_count = 0
        breakdown_lines = []

        if isinstance(threat_summary, dict):
            benign_count = threat_summary.get("BENIGN", 0)
            for label, count in sorted(threat_summary.items(), key=lambda item: item[1], reverse=True):
                if label == "BENIGN":
                    continue
                breakdown_lines.append(f"- {label}: {count} flow{'s' if count != 1 else ''}")

        breakdown_text = "\n".join(breakdown_lines) if breakdown_lines else "- No distinct attack categories were identified."

        body = f"""
DeepGuard Intrusion Detection System Alert

Alert summary:
- Total flows analyzed: {total}
- Threats detected: {threat_count}
- Benign flows: {benign_count}
- Report generated: {timestamp}

Threat breakdown:
{breakdown_text}

Recommended next steps:
- Review the affected network flows as soon as possible.
- Investigate source hosts, source IPs, and destination services associated with the detected threats.
- Escalate to your security team if the event appears malicious.

This alert was generated automatically by DeepGuard IDS.
"""

        yag.send(
            to="aparna182003@gmail.com",
            subject=subject,
            contents=body
        )

        last_alert_signature['hash'] = signature
        last_alert_signature['timestamp'] = now

        print("Email alert sent successfully")

    except Exception as e:
        print("Email alert failed:", e)


# =============================
# HONEYPOT EMAIL ALERT FUNCTION
# =============================
def send_honeypot_alert(threat_count, total, threat_summary=None, analysis_hash=None):

    signature = f"honeypot:{threat_count}:{total}"
    now = time.time()

    if last_alert_signature['hash'] == signature:
        if now - last_alert_signature['timestamp'] < 60:
            return

    try:

        yag = yagmail.SMTP(
            "aparna182003@gmail.com",
            "flrrinuqnesjybqo"
        )

        subject = f"🚨 DeepGuard IDS Alert: {threat_count} Honeypot Attack(s) Detected"

        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        breakdown_lines = []

        if isinstance(threat_summary, dict):
            for label, count in sorted(threat_summary.items(), key=lambda item: item[1], reverse=True):
                breakdown_lines.append(f"- {label}: {count} attempt{'s' if count != 1 else ''}")

        breakdown_text = "\n".join(breakdown_lines) if breakdown_lines else "- No distinct attack categories were identified."

        body = f"""
DeepGuard Intrusion Detection System Alert

Honeypot Attack Alert:
- Total login attempts analyzed: {total}
- Threats detected: {threat_count}
- Report generated: {timestamp}

Attack breakdown:
{breakdown_text}

These attacks were detected on honeypot systems attempting unauthorized access.

Recommended next steps:
- Review the source IPs and attempted credentials
- Block suspicious IPs at the network perimeter
- Investigate if these IPs have accessed other systems
- Escalate to your security team if the pattern appears malicious

This alert was generated automatically by DeepGuard IDS honeypot analysis.
"""

        yag.send(
            to="aparna182003@gmail.com",
            subject=subject,
            contents=body
        )

        last_alert_signature['hash'] = signature
        last_alert_signature['timestamp'] = now

        print("Honeypot email alert sent successfully")

    except Exception as e:
        print("Honeypot email alert failed:", e)


# =============================
# GENERIC LOG EMAIL ALERT FUNCTION
# =============================
def send_generic_alert(threat_count, total, threat_summary=None, analysis_hash=None):

    signature = f"generic:{threat_count}:{total}"
    now = time.time()

    if last_alert_signature['hash'] == signature:
        if now - last_alert_signature['timestamp'] < 60:
            return

    try:

        yag = yagmail.SMTP(
            "aparna182003@gmail.com",
            "flrrinuqnesjybqo"
        )

        subject = f"🚨 DeepGuard IDS Alert: {threat_count} Log Anomalies Detected"

        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        breakdown_lines = []

        if isinstance(threat_summary, dict):
            for label, count in sorted(threat_summary.items(), key=lambda item: item[1], reverse=True):
                breakdown_lines.append(f"- {label}: {count} entries")

        breakdown_text = "\n".join(breakdown_lines) if breakdown_lines else "- No specific anomaly categories were identified."

        body = f"""
DeepGuard Intrusion Detection System Alert

Log Analysis Alert:
- Total log entries analyzed: {total}
- Anomalies detected: {threat_count}
- Report generated: {timestamp}

Anomaly breakdown:
{breakdown_text}

These anomalies were detected in uploaded log files.

Recommended next steps:
- Review the flagged log entries for suspicious patterns
- Check system logs for related events
- Investigate the source of anomalous entries
- Consider enhancing monitoring for these patterns

This alert was generated automatically by DeepGuard IDS log analysis.
"""

        yag.send(
            to="aparna182003@gmail.com",
            subject=subject,
            contents=body
        )

        last_alert_signature['hash'] = signature
        last_alert_signature['timestamp'] = now

        print("Generic log email alert sent successfully")

    except Exception as e:
        print("Generic log email alert failed:", e)


# =============================
# MAIN PREDICTION API
# =============================
@app.route('/api/predict', methods=['POST'])
def predict():

    if model is None or scaler is None or encoder is None:
        return jsonify({"error": "Server models not loaded"}), 500

    if 'file' not in request.files:
        return jsonify({"error": "No file part in request"}), 400

    file = request.files['file']

    if file.filename == "":
        return jsonify({"error": "No selected file"}), 400

    try:

        file_bytes = file.read()
        analysis_hash = hashlib.md5(file_bytes).hexdigest()
        
        # Check if this is honeypot data (starts with JSON)
        file_content = file_bytes.decode('utf-8', errors='ignore').strip()
        is_honeypot = file_content.startswith('{')
        
        if is_honeypot:
            # Handle honeypot logs
            honeypot_df = parse_honeypot_logs(file_bytes)
            threat_count, total_entries, attack_summary = detect_honeypot_attacks(honeypot_df)

            # SEND EMAIL ALERT IF THREATS DETECTED
            if threat_count > 0:
                send_honeypot_alert(threat_count, total_entries, attack_summary, analysis_hash)

            return jsonify({
                "message": "Honeypot analysis successful",
                "total_analyzed": total_entries,
                "summary": attack_summary,
                "threats_detected": threat_count,
                "attack_types": list(attack_summary.keys())
            })

        # Try to detect other log formats
        log_format, df = detect_log_format(file_bytes)
        
        if log_format == 'network':
            # Handle network flow data
            # Remove label column if present
            if "Label" in df.columns:
                df = df.drop(columns=["Label"])

            # Handle missing values
            df.replace([np.inf, -np.inf], np.nan, inplace=True)
            df.fillna(0, inplace=True)

            # Check feature count
            if df.shape[1] != scaler.n_features_in_:
                return jsonify({
                    "error": f"Expected {scaler.n_features_in_} features but got {df.shape[1]}"
                }), 400

            # Scale features
            X_scaled = scaler.transform(df)

            # Reshape for CNN-LSTM
            X_reshaped = X_scaled.reshape(
                X_scaled.shape[0],
                X_scaled.shape[1],
                1
            )

            # Predict
            predictions = model.predict(X_reshaped)

            predicted_classes = np.argmax(predictions, axis=1)

            decoded_predictions = encoder.inverse_transform(predicted_classes)

            # Count results
            result_counts = pd.Series(decoded_predictions).value_counts().to_dict()

            total_rows = len(decoded_predictions)

            # Count threats
            threat_count = sum(
                count for label, count in result_counts.items()
                if label != "BENIGN"
            )

            # SEND EMAIL ALERT IF THREATS DETECTED
            if threat_count > 0:
                send_email_alert(threat_count, total_rows, result_counts, analysis_hash)

            return jsonify({
                "message": "Network flow analysis successful",
                "total_analyzed": total_rows,
                "summary": result_counts,
                "details": decoded_predictions[:100].tolist()
            })
            
        elif log_format == 'generic_log':
            # Handle generic log files
            threat_count, total_entries, attack_summary = parse_generic_logs(df)
            
            # SEND EMAIL ALERT IF THREATS DETECTED
            if threat_count > 0:
                send_generic_alert(threat_count, total_entries, attack_summary, analysis_hash)

            return jsonify({
                "message": "Generic log analysis successful",
                "total_analyzed": total_entries,
                "summary": attack_summary,
                "threats_detected": threat_count,
                "attack_types": list(attack_summary.keys())
            })
            
        else:
            return jsonify({
                "error": "Unsupported file format. Please upload CSV (network flows), JSON-lines (honeypot), or space/tab-separated log files."
            }), 400

    except Exception as e:

        traceback.print_exc()

        return jsonify({"error": str(e)}), 500


# =============================
# OPTIONAL EMAIL ALERT API
# =============================
@app.route('/api/alert', methods=['POST'])
def manual_alert():

    data = request.get_json()

    threats = data.get("threats", 0)
    total = data.get("total", 0)
    summary = data.get("summary")

    print(f"Manual alert endpoint called: threats={threats}, total={total}")
    send_email_alert(threats, total, summary)

    return jsonify({"status": "alert sent"})


# =============================
# HEALTH CHECK
# =============================
@app.route('/api/health', methods=['GET'])
def health():
    return jsonify({"status": "healthy"})


# =============================
# START SERVER
# =============================
if __name__ == '__main__':

    load_resources()

    app.run(
        host='0.0.0.0',
        port=5000,
        debug=True
    )