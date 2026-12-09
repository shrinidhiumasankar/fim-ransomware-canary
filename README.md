# 🛡️ File Integrity Monitor (FIM) & Ransomware Canary

A Python-based endpoint integrity watchdog that detects unauthorized file modifications, deletions, and creations using **SHA-256 cryptographic hashing**, paired with a **decoy canary trap** for early ransomware detection.

## 🚀 Features
* **Persistent Cryptographic Baseline (`baseline.json`):** Captures SHA-256 hashes and last-modified timestamps for all files in a monitored directory.
* **Ransomware Canary Tripwire (`~000_important_passwords.docx`):** Uses an alphabetically prioritized decoy credential file to trigger an immediate `[CRITICAL]` ransomware alarm before bulk file encryption occurs.
* **Real-Time Anomaly Detection:** Continuously monitors directory state to flag modified, deleted, or unauthorized newly created files without alert fatigue.

## 📊 Live Detection Demo
![FIM Demo Alerts](demo_alerts.png)

## 🛠️ How to Run
1. Run the script and select **Option 1** to generate `baseline.json`:
   ```bash
   python fim_monitor.py
   ```
2. Run the script again and select **Option 2** to start real-time integrity monitoring.
