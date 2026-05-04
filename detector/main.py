import requests
import time
import json
import subprocess
import threading
import math
from collections import deque, defaultdict
from flask import Flask, jsonify
import psutil
import re
import os

# -------------------------
# CONFIG
# -------------------------
LOG_FILE = "/var/log/nginx/hng-access.log"
SLACK_WEBHOOK = "YOUR_WEBHOOK_HERE"

AUDIT_LOG = "/app/audit.log"   # 🔥 FIXED ABSOLUTE PATH

start_time = time.time()

# -------------------------
# SLACK ALERT
# -------------------------
def send_slack(message):
    try:
        requests.post(SLACK_WEBHOOK, json={"text": message})
    except Exception as e:
        print("Slack error:", e)

# -------------------------
# AUDIT LOG
# -------------------------
def audit(action, ip, condition, rate, baseline, duration=""):
    line = f"[{time.ctime()}] {action} {ip} | {condition} | rate={rate} | base={baseline} | {duration}\n"

    os.makedirs(os.path.dirname(AUDIT_LOG), exist_ok=True)

    with open(AUDIT_LOG, "a") as f:
        f.write(line)

    print("AUDIT:", line.strip())

# -------------------------
# DATA STRUCTURES
# -------------------------
ip_windows = defaultdict(deque)
global_window = deque()
banned_ips = {}
ban_times = {}
request_counts = deque(maxlen=1800)

# -------------------------
# FLASK DASHBOARD
# -------------------------
app = Flask(__name__)

@app.route("/")
def dashboard():
    return jsonify({
        "banned_ips": list(banned_ips.keys()),
        "global_rate": len(global_window),
        "cpu": psutil.cpu_percent(),
        "memory": psutil.virtual_memory().percent,
        "uptime": time.time() - start_time
    })

def run_api():
    app.run(host="0.0.0.0", port=5000)

# -------------------------
# LOG PARSER (FIXED)
# -------------------------
def extract_ip(line):
    # nginx common log IP regex
    match = re.match(r"(\d+\.\d+\.\d+\.\d+)", line)
    return match.group(1) if match else None

def tail_log():
    with open(LOG_FILE, "r") as f:
        f.seek(0, 2)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.1)
                continue
            yield line

# -------------------------
# BLOCK IP
# -------------------------
def block_ip(ip, ip_rate, mean):
    if ip in banned_ips:
        return

    subprocess.run(["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"])

    banned_ips[ip] = time.time()
    ban_times[ip] = time.time()

    print(f"[BLOCKED] {ip}")

    send_slack(f"🚨 IP BANNED: {ip}")
    audit("BAN", ip, "spike", ip_rate, mean)

# -------------------------
# UNBAN
# -------------------------
def unban_ip(ip):
    subprocess.run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"])
    send_slack(f"🟢 UNBANNED: {ip}")
    audit("UNBAN", ip, "timeout", 0, 0)

def unban_worker():
    while True:
        now = time.time()

        for ip in list(banned_ips.keys()):
            if now - ban_times[ip] > 600:
                unban_ip(ip)
                del banned_ips[ip]
                del ban_times[ip]

        time.sleep(10)

# -------------------------
# STD DEV
# -------------------------
def calculate_std(values, mean):
    variance = sum((x - mean) ** 2 for x in values) / len(values)
    return math.sqrt(variance)

# -------------------------
# CORE ENGINE (FIXED)
# -------------------------
def process():
    for line in tail_log():
        try:
            ip = extract_ip(line)
            if not ip:
                continue

            now = time.time()

            ip_windows[ip].append(now)
            global_window.append(now)

            while ip_windows[ip] and now - ip_windows[ip][0] > 60:
                ip_windows[ip].popleft()

            while global_window and now - global_window[0] > 60:
                global_window.popleft()

            ip_rate = len(ip_windows[ip])
            global_rate = len(global_window)

            request_counts.append(global_rate)

            if len(request_counts) > 10:
                mean = sum(request_counts) / len(request_counts)
                std = calculate_std(request_counts, mean)

                z_score = (ip_rate - mean) / (std + 1)

                if z_score > 3 or ip_rate > mean * 5:
                    block_ip(ip, ip_rate, mean)

        except Exception as e:
            print("process error:", e)

# -------------------------
# MAIN
# -------------------------
if __name__ == "__main__":
    print("🔥 Detector running...")

    threading.Thread(target=process, daemon=True).start()
    threading.Thread(target=unban_worker, daemon=True).start()

    run_api()
