# src/basic_watchdog.py
import time
import yara
import os
import hashlib
import socket
import requests
import logging
from collections import deque
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from plyer import notification
import shutil
import uuid
import subprocess
import psutil
import os
import google.generativeai as genai

genai.configure(api_key="ENTER_YOUR_API_KEY_HERE")
client = genai.GenerativeModel(model_name="gemini-1.5-flash")
def generate_gemini_report(log_file, output_path):
    try:
        with open(log_file, "r", encoding="utf-8") as f:
            logs = f.read()

        prompt = f"""
    You are an AI cybersecurity assistant.
    Given the following ransomware detection logs, generate a clear and professional report that includes:
    -Overview of suspicious activity
    - Key findings
    - Potential impact
    - Suggested mitigation steps
    Logs:{logs}"""
        response = client.generate_content(contents=prompt)
        report_text = response.text

        with open(output_path, "w", encoding="utf-8") as out:
            out.write(report_text)

        print(f"[REPORT] Gemini-generated report saved to {output_path}")
        logging.info(f"[REPORT] Generated via Gemini and saved to {output_path}")
    except Exception as e:
        logging.error(f"[GEMINI REPORT] Failed: {e}")
def get_active_interfaces():
    try:
        interfaces = []
        stats = psutil.net_if_stats()
        for iface, data in stats.items():
            if data.isup:
                interfaces.append(iface)
        return interfaces
    except Exception as e:
        logging.error(f"[NETIF ERROR] psutil failed: {e}")
        return []
import threading

disabled_interfaces = []

def disable_internet_dynamic():
    interfaces = get_active_interfaces()
    print("[DEBUG] Active interfaces:", interfaces)
    if not interfaces:
        logging.warning("[NET] No active interfaces to disable.")
        return

    for iface in interfaces:
        try:
            subprocess.run(
                ["netsh", "interface", "set", "interface", iface, "admin=disable"],
                check=True,
                shell=True
            )
            disabled_interfaces.append(iface)
            logging.warning(f"[NET] Disabled interface: {iface}")
        except subprocess.CalledProcessError as e:
            logging.error(f"[NET] Failed to disable {iface}: {e}")


    threading.Thread(target=reenable_after_delay, daemon=True).start()
def reenable_after_delay(delay=60):
    logging.info(f"[NET] Will re-enable interfaces after {delay} seconds.")
    time.sleep(delay)
    for iface in disabled_interfaces:
        try:
            subprocess.run(
                ["netsh", "interface", "set", "interface", iface, "admin=enable"],
                check=True,
                shell=True
            )
            logging.info(f"[NET] Re-enabled interface: {iface}")
            print(f"[INFO] Re-enabled interface: {iface}")
        except subprocess.CalledProcessError as e:
            logging.error(f"[NET] Failed to re-enable {iface}: {e}")

WATCHED_FOLDER = r"C:\Users\esco\Desktop\malwaresamples"
YARA_RULES = {}
YARA_RULES_DIR=r'C:\Users\esco\Desktop\Projet SFM\YARA_Rules'
for filename in os.listdir(YARA_RULES_DIR):
    if filename.endswith('.yar'):
        rule_name=os.path.splitext(filename)[0]
        YARA_RULES[rule_name] = os.path.join(YARA_RULES_DIR,filename)
rules=yara.compile(filepaths=YARA_RULES)
LOG_FILE = r"C:\Users\esco\Desktop\monitor_log.txt"
VT_API_KEY = "ENTER_YOUR_Virus_Total_API_KEY"
def is_connected():
    try:
        socket.gethostbyname('www.google.com')
        return True
    except:
        return False

RANSOM_NOTE_KEYWORDS = ["readme", "decrypt", "recover", "ransom", "restore", "pay", "encrypted"]
SUSPICIOUS_EXTENSIONS = [".locked", ".enc", ".pay", ".crypted", ".encrypted", ".fuck", ".pay2decrypt", ".crypt123", ".cooked"]


EVENT_THRESHOLD = 10
TIME_WINDOW = 10
event_log = deque()


logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s - %(message)s"
)

rules = yara.compile(filepaths=YARA_RULES)
def show_notification(title,message):
    try:
        notification.notify(
            title=title,
            message=message,
            app_name='Ransomware detector',
            timeout=10
        )
    except Exception as e:
        logging.warning(f"[NOTIFY ERROR] {e}")
    
QUARANTINE_DIR = r'C:\Users\esco\Desktop\Quarantine'
if not os.path.exists(QUARANTINE_DIR):
    os.makedirs(QUARANTINE_DIR)
def quarantine_folder(file_path):
    try:
        base_name=os.path.basename(file_path)
        unique_name=f"{uuid.uuid4().hex}_{base_name}"
        dest_path= os.path.join(QUARANTINE_DIR , unique_name)
        shutil.move(file_path , dest_path)
        logging.warning(f"[QUARANTINE] moved {file_path} > {dest_path}")
        show_notification("Quarantined", f"File moved : {base_name}")
    except Exception as e :
        logging.error(f"[Quarantine Error] {file_path} >> {e}")
def lock_quarantine_folder():
    subprocess.run(["icacls", QUARANTINE_DIR , "/deny" , "*S-1-1-0:(X)"], shell=True)
def write_readme_quarantine():
    readme_path=os.path.join(QUARANTINE_DIR, "README_DO_NOT_RUN")
    if not os.path.exists(readme_path):
        with open(readme_path,"w") as f:
            f.write("WARNING : THIS FOLDER CONTAINS QUARANTINED RANSOMWARES. \n"
                    "DO NOT EXECUTE ANY FILE IN THIS FOLDER")

def detect_ransom_note(file_path):
    lower_name = file_path.lower()
    if any(keyword in lower_name for keyword in RANSOM_NOTE_KEYWORDS):
        print("!!!  [ALERT] Ransom note-like file detected!")
        logging.warning("!!!  Ransom note-like file detected: " + file_path)

def detect_suspicious_extension(file_path):
    lower = file_path.lower()
    for ext in SUSPICIOUS_EXTENSIONS:
        if lower.endswith(ext):
            print(" [ALERT] Suspicious file extension detected!")
            logging.warning(" Suspicious file extension: " + file_path)

def check_for_burst_activity():
    now = time.time()
    event_log.append(now)
    while event_log and now - event_log[0] > TIME_WINDOW:
        event_log.popleft()
    return len(event_log) >= EVENT_THRESHOLD

def sha256sum(filepath):
    try:
        with open(filepath, "rb") as f:
            h = hashlib.sha256()
            while chunk := f.read(8192):
                h.update(chunk)
        return h.hexdigest()
    except Exception as e:
        logging.warning(f"[ERROR] Could not hash {filepath}: {e}")
        return None

def vt_lookup(hash_val):
    url = f"https://www.virustotal.com/api/v3/files/{hash_val}"
    headers = {"x-apikey": VT_API_KEY}

    try:
        response = requests.get(url, headers=headers)
        if response.status_code == 200:
            data = response.json()
            stats = data["data"]["attributes"]["last_analysis_stats"]
            print(f"[VT] Detection: {stats['malicious']}/{sum(stats.values())} engines flagged this file.")
            logging.info(f"[VT] {hash_val} - Detection: {stats['malicious']}/{sum(stats.values())}")
        elif response.status_code == 404:
            print("[VT] File hash not found on VirusTotal.")
            logging.info(f"[VT] {hash_val} - Not found")
        else:
            print(f"[VT] Error {response.status_code}: {response.text}")
            logging.error(f"[VT] API error {response.status_code}: {response.text}")
    except Exception as e:
        print(f"[VT] Error: {e}")
        logging.error(f"[VT] Exception: {e}")

def yara_scan(file_path):
    try:
        time.sleep(0.2)
        matches = rules.match(filepath=file_path)
        if matches:
            print(f" [YARA ALERT] Match in: {file_path}")
            for match in matches:
                print(f"    - Rule: {match.rule}")
                show_notification("YARA MATCH", f"Detected : {match.rule} in {os.path.basename(file_path)}")
            logging.info(f"[YARA] {file_path} matched: {[match.rule for match in matches]}")
            file_hash = sha256sum(file_path)
            quarantine_folder(file_path)
            if file_hash:
                if is_connected():
                    vt_lookup(file_hash)        
                else:
                    logging.warning("VirusTotal lookup skipped - no internet connection")
            disable_internet_dynamic()

    except Exception as e:
        logging.error(f"[!] Error scanning {file_path} with YARA: {e}")

class SimpleHandler(FileSystemEventHandler):
    def handle_event(self, file_path):
        detect_ransom_note(file_path)
        detect_suspicious_extension(file_path)
        if check_for_burst_activity():
            print("  [ALERT] Burst of file activity — possible ransomware.")
            logging.warning("  Burst of file activity — possible ransomware.")
        yara_scan(file_path)

    def on_created(self, event):
        if not event.is_directory:
            print(f"[Created] {event.src_path}")
            logging.info(f"Created: {event.src_path}")
            self.handle_event(event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            print(f"[Deleted] {event.src_path}")
            logging.info(f"Deleted: {event.src_path}")
            self.handle_event(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            print(f"[Modified] {event.src_path}")
            logging.info(f"Modified: {event.src_path}")
            self.handle_event(event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            print(f"[Moved] {event.src_path} -->>> {event.dest_path}")
            logging.info(f"Moved: {event.src_path} to {event.dest_path}")
            self.handle_event(event.dest_path)

if __name__ == "__main__":
    write_readme_quarantine()
    lock_quarantine_folder()
    print(f" Monitoring: {WATCHED_FOLDER}")
    event_handler = SimpleHandler()
    observer = Observer()
    observer.schedule(event_handler, path=WATCHED_FOLDER, recursive=True)
    observer.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("Exiting... Generating report with Gemini.")
        generate_gemini_report(LOG_FILE, r"C:\Users\esco\Desktop\gemini_report.txt")
        observer.stop()
        observer.join()