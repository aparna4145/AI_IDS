AI_IDS - Intrusion Detection System (IDS)
Overview

AI_IDS is an AI-powered Intrusion Detection System (IDS) developed to detect malicious network activities and cyberattacks using Machine Learning and Deep Learning techniques. The system analyzes network traffic logs and classifies them as normal or malicious based on trained AI models.

This project focuses only on the IDS module and does not include honeypot functionalities.

Features
AI-based attack detection
Detection of malicious and suspicious network traffic
Deep Learning model using CNN-LSTM architecture
Real-time log analysis
CSV log file upload and analysis
Attack summary generation
Threat detection alerts
Web-based frontend dashboard
REST API backend using Flask

Technologies Used
Frontend
HTML
CSS
JavaScript
Backend
Python
Flask
Machine Learning / Deep Learning
TensorFlow
Keras
Scikit-learn
Pandas
NumPy

Project Structure
AI_IDS/
│
├── backend/
│   ├── app.py
│   └── requirements.txt
│
├── frontend/
│   ├── index.html
│   ├── style.css
│   └── script.js
│
├── ml/
│   ├── train_model.py
│   ├── evaluate_model.py
│   ├── model.h5
│   ├── scaler.pkl
│   └── label_encoder.pkl
│
├── sample_logs.txt
├── honeypot_logs.csv
├── README.md
└── .gitignore

Dataset

The model is trained using the CICIDS2017 dataset for detecting different types of cyberattacks such as:

DDoS
Port Scan
Brute Force
Botnet
Web Attacks
Infiltration Attacks

How It Works
Network traffic logs are uploaded to the system.
The backend preprocesses the data.
The trained AI model analyzes the traffic.
The IDS predicts whether traffic is normal or malicious.
Detected threats and attack summaries are displayed on the dashboard.

## Installation

### Clone Repository

```bash
git clone https://github.com/aparna4145/AI_IDS.git
cd AI_IDS
```

### Install Dependencies

```bash
pip install -r backend/requirements.txt
```

---

## Run the Backend

```bash
python backend/app.py
```

---

## Open Frontend

Open `frontend/index.html` in your browser.

Future Enhancements
Real-time packet capture
Advanced threat visualization
Email alert system
Integration with SIEM tools
Improved attack classification accuracy
Author

Aparna S

License

This project is developed for educational and research purposes.
