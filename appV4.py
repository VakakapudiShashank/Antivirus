import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog, scrolledtext
import os
import threading
import hashlib
import mimetypes
import stat
import time
import psutil
import schedule
from fpdf import FPDF
import csv
from datetime import datetime
from malwarehashes import MALWARE_SIGNATURES

SUSPICIOUS_IPS = {"192.168.1.100"}
QUARANTINE_DIR = "quarantine/"
SCAN_INTERVAL = 10
SCAN_HISTORY_FILE = "scan_history.csv"
PDF_REPORT_FILE = "Scan_Report.pdf"
os.makedirs(QUARANTINE_DIR, exist_ok=True)

scan_results_text = None

# --- Utility Functions ---
def compute_file_hash(file_path):
    sha256 = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256.update(byte_block)
        return sha256.hexdigest()
    except:
        return None

def log_scan(file, status):
    with open(SCAN_HISTORY_FILE, 'a', newline='') as file_obj:
        writer = csv.writer(file_obj)
        writer.writerow([datetime.now().isoformat(), file, status])

def append_result(text):
    scan_results_text.insert(tk.END, text + "\n")
    scan_results_text.see(tk.END)

# --- Rule Checks ---
def check_rules(file_path):
    try:
        # Rule 1: File Extension Check
        if not file_path.endswith(('.exe', '.dll', '.js', '.vbs', '.bat')):
            return False, "Clean: Safe extension"

        # Rule 2: File Size Abnormality
        size = os.path.getsize(file_path)
        if size > 50 * 1024 * 1024:  # > 50MB
            return True, "Suspicious: Abnormal size"

        # Rule 3: Permissions Check
        permissions = os.stat(file_path).st_mode
        if permissions & stat.S_IWOTH:
            return True, "Suspicious: World-writable"

        # Rule 4: Heuristic Pattern Detection
        with open(file_path, 'r', errors='ignore') as f:
            content = f.read()
            if any(keyword in content for keyword in ['eval(', 'exec(', 'subprocess', 'os.system']):
                return True, "Heuristic Match Found"

    except:
        return False, "Scan Error"
    return False, "No rules matched"

# --- Malware Detection ---
def check_signature(file_path):
    file_hash = compute_file_hash(file_path)
    if file_hash and file_hash in MALWARE_SIGNATURES:
        return True, "Malware signature matched"
    return False, "No signature match"

# --- Quarantine ---
def quarantine_file(file_path):
    quarantine_path = os.path.join(QUARANTINE_DIR, os.path.basename(file_path))
    os.rename(file_path, quarantine_path)
    return quarantine_path

# --- Scanning ---
def scan_target(file_path):
    if not file_path:
        return
    
    infected, message = check_signature(file_path)
    if infected:
        quarantine_path = quarantine_file(file_path)
        append_result(f"⚠️ Infected File Quarantined: {file_path} -> {quarantine_path}")
        log_scan(file_path, message)
        messagebox.showwarning("Alert", f"Malware detected in {file_path}")
        return

    suspicious, reason = check_rules(file_path)
    if suspicious:
        append_result(f"⚠️ Suspicious File: {file_path} ({reason})")
        log_scan(file_path, reason)
        messagebox.showwarning("Alert", f"Suspicious file detected: {file_path}")
        return

    append_result(f"✅ Clean File: {file_path} ({reason})")
    log_scan(file_path, reason)

# --- File/Folder Scan ---
def scan_file():
    file_path = filedialog.askopenfilename()
    scan_target(file_path)

def scan_folder():
    folder_path = filedialog.askdirectory()
    if not folder_path:
        return
    for root, _, files in os.walk(folder_path):
        for file in files:
            scan_target(os.path.join(root, file))

# --- Botnet Detection ---
def detect_botnet_activity():
    connections = psutil.net_connections()
    for conn in connections:
        if conn.raddr and conn.raddr.ip in SUSPICIOUS_IPS:
            messagebox.showwarning("Botnet Alert", f"Suspicious IP Detected: {conn.raddr.ip}")
            append_result(f"🚨 Botnet Alert: {conn.raddr.ip}")
            return
    append_result("✅ No suspicious IPs detected")

# --- PDF Report ---
def generate_pdf_report():
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", size=12)
    pdf.cell(200, 10, txt="Scan Report", ln=1, align='C')

    try:
        with open(SCAN_HISTORY_FILE, newline='') as csvfile:
            reader = csv.reader(csvfile)
            for row in reader:
                pdf.cell(200, 10, txt=" | ".join(row), ln=1)
    except FileNotFoundError:
        pdf.cell(200, 10, txt="No scan history found.", ln=1)

    pdf.output(PDF_REPORT_FILE)
    messagebox.showinfo("Report", "PDF report generated successfully")

# --- Settings ---
def open_settings():
    global QUARANTINE_DIR, SCAN_INTERVAL
    new_dir = filedialog.askdirectory(title="Select Quarantine Folder")
    if new_dir:
        QUARANTINE_DIR = new_dir
    new_interval = simpledialog.askinteger("Scan Interval", "Enter scan interval (minutes):", minvalue=1)
    if new_interval:
        SCAN_INTERVAL = new_interval
    messagebox.showinfo("Settings", "Settings updated successfully")

# --- Scheduled Scan ---
def schedule_scan():
    schedule.every(SCAN_INTERVAL).minutes.do(scan_folder)
    threading.Thread(target=run_scheduled_tasks, daemon=True).start()
    messagebox.showinfo("Scheduled Scan", f"Scan scheduled every {SCAN_INTERVAL} minutes")

def run_scheduled_tasks():
    while True:
        schedule.run_pending()
        time.sleep(60)

# --- GUI ---
import tkinter as tk
from tkinter import ttk, scrolledtext

root = tk.Tk()
root.title("Advanced Antivirus Security Suite")
root.geometry("1000x600")
root.configure(bg="lightgreen")  # Set background color

# Style
style = ttk.Style()
style.theme_use("clam")

# Set colors for TTK widgets
style.configure("TNotebook", background="lightgreen")
style.configure("TFrame", background="lightgreen")
style.configure("TButton", foreground="black", background="#a6c1ee", padding=6)
style.map("TButton", background=[("active", "#7da6de")])

tabs = ttk.Notebook(root)
tabs.pack(expand=1, fill='both')

file_tab = ttk.Frame(tabs)
network_tab = ttk.Frame(tabs)
report_tab = ttk.Frame(tabs)
settings_tab = ttk.Frame(tabs)

# Add Tabs
tabs.add(file_tab, text="File Security")
tabs.add(network_tab, text="Network")
tabs.add(report_tab, text="Reports")
tabs.add(settings_tab, text="Settings")

# File Tab
scan_file_btn = ttk.Button(file_tab, text="Scan File", command=scan_file)
scan_file_btn.pack(pady=5)

scan_folder_btn = ttk.Button(file_tab, text="Scan Folder", command=scan_folder)
scan_folder_btn.pack(pady=5)

scan_results_text = scrolledtext.ScrolledText(file_tab, wrap=tk.WORD, height=25, bg="white", fg="black")
scan_results_text.pack(expand=True, fill='both', padx=10, pady=10)

# Network Tab
botnet_btn = ttk.Button(network_tab, text="Check Botnet Activity", command=detect_botnet_activity)
botnet_btn.pack(pady=10)

# Reports Tab
generate_report_btn = ttk.Button(report_tab, text="Generate PDF Report", command=generate_pdf_report)
generate_report_btn.pack(pady=10)

# Settings Tab
settings_btn = ttk.Button(settings_tab, text="Open Settings", command=open_settings)
settings_btn.pack(pady=10)

schedule_btn = ttk.Button(settings_tab, text="Schedule Scan", command=schedule_scan)
schedule_btn.pack(pady=10)

root.mainloop()
