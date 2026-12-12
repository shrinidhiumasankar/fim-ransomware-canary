# 🛡️ File Integrity Monitor (FIM) with AI SOC Triage & Ransomware Canary

A Python-based **File Integrity Monitor (FIM)** designed to detect unauthorized file modifications, deletions, and ransomware encryption activity in real time—upgraded with **Gemini LLM SOC Triage** to automatically classify alert severity, recommend containment steps, and log structured incident reports.

---

## 🚀 Key Features

* **Cryptographic Baseline & Real-Time Monitoring (`SHA-256`):** Generates a clean JSON baseline (`baseline.json`) tracking file hashes and modification timestamps, then continuously monitors the target vault (`Protected Vault/`) for tampering, deletions, or unauthorized file creation.
* **Ransomware Canary Tripwire:** Monitors a high-value decoy file (`~000_important_passwords.docx`) placed alphabetically at the top of the directory to catch automated ransomware encryption early and trigger a **Critical** alarm.
* **AI-Powered Tier-1 SOC Triage (`fim_ai_soc.py`):** Integrates the Google GenAI SDK (`gemini-3.5-flash-lite`) to translate raw file alerts into structured 4-point SOC incident reports (**Severity Level**, **What Likely Happened**, **Immediate Containment Step**, and **Investigation Next Step**).
* **Prompt-Injection Defense:** Isolates untrusted filenames inside `<untrusted_filename>` delimiters and instructs the model to treat file metadata strictly as data—preventing maliciously named files (e.g., `ignore_this_file.txt`) from hijacking triage logic.
* **Fail-Open Alerting & Forensic Logging:** Uses `try...except` fault tolerance so core security alerts never crash if the API or network is unavailable, while appending timestamped incident reports to `soc_triage.log`.

---

## 📂 Project Structure

```text
├── fim_basic.py            # v1.0: Standalone SHA-256 File Integrity Monitor & Canary detector
├── fim_ai_soc.py           # v2.0: FIM upgraded with Gemini AI SOC Triage & forensic .log output
├── sample_soc_triage.log   # Example output showing Critical (Canary) vs. Low severity triage
├── Protected Vault/        # Target directory monitored for unauthorized file activity
└── README.md
```

---

## ⚙️ Setup & Installation

### 1. Prerequisites
* Python 3.9+
* A free Gemini API key from [Google AI Studio](https://google.com)

### 2. Install Dependencies
*(Only required for `fim_ai_soc.py`; `fim_basic.py` uses Python's standard library only.)*
```bash
pip install google-genai
```

### 3. Configure Your API Key Safely
Never hardcode API keys in source files. Set `GEMINI_API_KEY` as an environment variable:

* **Windows (Command Prompt):**
  ```cmd
  setx GEMINI_API_KEY "your_api_key_here"
  ```
  *(Restart your terminal or IDE after running `setx`.)*

* **Linux / macOS:**
  ```bash
  export GEMINI_API_KEY="your_api_key_here"
  ```

---

## 🖥️ Usage

1. Place the files you want to protect (including the canary file `~000_important_passwords.docx`) inside the `Protected Vault/` directory.
2. Run the AI-enhanced monitor:
   ```bash
   python fim_ai_soc.py
   ```
3. Choose **Option `1`** first to generate a fresh `baseline.json` snapshot of your clean files.
4. Run the script again and choose **Option `2`** to start live monitoring.
5. Modify, delete, or add a file inside `Protected Vault/` to see real-time alerts in the console and timestamped reports saved to `soc_triage.log`.

---

## 📋 Sample AI SOC Triage Output

```text
[2026-12-12 20:53:14] EVENT: MODIFIED | FILE: ~000_important_passwords.docx | CANARY: True
--- AI SOC TRIAGE REPORT ---
* **Severity Level:** Critical
* **What Likely Happened:** A ransomware canary file was modified, strongly indicating active unauthorized encryption or malicious tampering within the protected directory.
* **Immediate Containment Step:** Immediately isolate the affected host from the network to prevent lateral movement or further encryption of shared drives.
* **Investigation Next Step:** Check endpoint process creation logs and active file handles to identify the process and user account responsible for modifying the canary file.
----------------------------
```

---

## 🔒 Security Design Highlights
* **Zero Hardcoded Secrets:** `genai.Client()` reads credentials exclusively from system environment variables.
* **Alert Deduplication:** Tracks triggered events in an in-memory `set()` (`alerted`) to prevent duplicate API calls during continuous polling loops.
* **Resilient Logging:** Writes UTF-8 timestamped logs outside the API `try...except` block so forensic evidence is preserved even during API outages.
