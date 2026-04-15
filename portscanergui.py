import socket
import threading
import time
import queue
import sys
import csv
import json
from concurrent.futures import ThreadPoolExecutor, wait
import tkinter as tk
from tkinter import ttk, messagebox, filedialog


SCAN_PRESETS = {
    "Top 1K": list(range(1, 1025)),
    "Web Ports": [80, 81, 88, 443, 591, 593, 8000, 8008, 8080, 8081, 8088, 8443, 8888],
    "Remote Access": [20, 21, 22, 23, 3389, 5900, 5901],
    "Full Range": list(range(1, 65536)),
    "Custom": None,
}

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    3389: "RDP",
    5900: "VNC",
    8080: "HTTP-Alt",
}


class PortScanner:
    def __init__(self, target, ports, timeout=0.5, max_workers=500):
        self.target = target
        self.ports = sorted(set(ports))
        if not self.ports:
            raise ValueError("At least one port must be provided.")
        self.start_port = self.ports[0]
        self.end_port = self.ports[-1]
        self.timeout = timeout
        self.max_workers = max_workers
        self._stop_event = threading.Event()

        self.total_ports = len(self.ports)
        self.scanned_count = 0
        self.open_ports = []
        self._lock = threading.Lock()
        self.result_queue = queue.Queue()

    def stop(self):
        self._stop_event.set()

    def _scan_port(self, port):
        if self._stop_event.is_set():
            return

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                result = sock.connect_ex((self.target, port))

            if result == 0:
                service = COMMON_PORTS.get(port, "Unknown")
                with self._lock:
                    self.open_ports.append((port, service))
                self.result_queue.put(("open", port, service))
        except Exception as exc:
            self.result_queue.put(("error", port, str(exc)))
        finally:
            with self._lock:
                self.scanned_count += 1
            self.result_queue.put(("progress", self.scanned_count, self.total_ports))

    def resolve_target(self):
        return socket.gethostbyname(self.target)

    def run(self):
        futures = []
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            for port in self.ports:
                if self._stop_event.is_set():
                    break
                futures.append(executor.submit(self._scan_port, port))
            wait(futures)

        state = "stopped" if self._stop_event.is_set() else "done"
        self.result_queue.put((state, None, None))

# ---------------------------
# Tkinter GUI (minimal inputs)
# ---------------------------
class ScannerGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Network Port Scanner")
        self.geometry("720x520")
        self.minsize(680, 480)

        self.scanner_thread = None
        self.scanner = None
        self.start_time = None
        self.poll_after_ms = 40
        self.error_count = 0
        self.resolved_ip = ""

        self._build_ui()
        self.protocol("WM_DELETE_WINDOW", self.on_close)

    def _build_ui(self):
        style = ttk.Style(self)
        if "clam" in style.theme_names():
            style.theme_use("clam")

        # --- Top Frame: Inputs ---
        frm_top = ttk.LabelFrame(self, text="Scan Settings")
        frm_top.pack(fill="x", padx=10, pady=10)

        ttk.Label(frm_top, text="Target (IP / Hostname):").grid(row=0, column=0, padx=8, pady=8, sticky="e")
        self.ent_target = ttk.Entry(frm_top, width=36)
        self.ent_target.grid(row=0, column=1, padx=8, pady=8, sticky="w")

        ttk.Label(frm_top, text="Preset:").grid(row=0, column=2, padx=8, pady=8, sticky="e")
        self.var_preset = tk.StringVar(value="Top 1K")
        self.cmb_preset = ttk.Combobox(
            frm_top,
            textvariable=self.var_preset,
            values=list(SCAN_PRESETS.keys()),
            state="readonly",
            width=14,
        )
        self.cmb_preset.grid(row=0, column=3, padx=8, pady=8, sticky="w")
        self.cmb_preset.bind("<<ComboboxSelected>>", self.on_preset_change)

        ttk.Label(frm_top, text="Start Port:").grid(row=1, column=0, padx=8, pady=8, sticky="e")
        self.ent_start = ttk.Entry(frm_top, width=10)
        self.ent_start.insert(0, "1")
        self.ent_start.grid(row=1, column=1, padx=8, pady=8, sticky="w")

        ttk.Label(frm_top, text="End Port:").grid(row=1, column=2, padx=8, pady=8, sticky="e")
        self.ent_end = ttk.Entry(frm_top, width=10)
        self.ent_end.insert(0, "1024")
        self.ent_end.grid(row=1, column=3, padx=8, pady=8, sticky="w")

        self.btn_start = ttk.Button(frm_top, text="Start Scan", command=self.start_scan)
        self.btn_start.grid(row=1, column=4, padx=8, pady=8, sticky="e")

        self.btn_stop = ttk.Button(frm_top, text="Stop", command=self.stop_scan, state="disabled")
        self.btn_stop.grid(row=1, column=5, padx=8, pady=8, sticky="w")

        self.btn_clear = ttk.Button(frm_top, text="Clear", command=self.clear_results)
        self.btn_clear.grid(row=2, column=4, padx=8, pady=(0, 8), sticky="e")

        self.btn_save = ttk.Button(frm_top, text="Export Results", command=self.save_results, state="disabled")
        self.btn_save.grid(row=2, column=5, padx=8, pady=(0, 8), sticky="w")

        for i in range(6):
            frm_top.grid_columnconfigure(i, weight=1)

        # --- Progress / Status ---
        frm_status = ttk.LabelFrame(self, text="Status")
        frm_status.pack(fill="x", padx=10, pady=(0,10))

        self.var_status = tk.StringVar(value="Idle")
        self.lbl_status = ttk.Label(frm_status, textvariable=self.var_status)
        self.lbl_status.pack(side="left", padx=10, pady=8)

        self.var_elapsed = tk.StringVar(value="Elapsed: 0.00s")
        self.lbl_elapsed = ttk.Label(frm_status, textvariable=self.var_elapsed)
        self.lbl_elapsed.pack(side="right", padx=10, pady=8)

        self.progress = ttk.Progressbar(frm_status, orient="horizontal", mode="determinate")
        self.progress.pack(fill="x", padx=10, pady=(0,10))

        self.var_summary = tk.StringVar(value="Open ports: 0 | Errors: 0")
        ttk.Label(frm_status, textvariable=self.var_summary).pack(side="right", padx=10, pady=8)

        # --- Results ---
        frm_results = ttk.LabelFrame(self, text="Results")
        frm_results.pack(fill="both", expand=True, padx=10, pady=(0,10))

        panes = ttk.PanedWindow(frm_results, orient="vertical")
        panes.pack(fill="both", expand=True, padx=10, pady=10)

        frame_table = ttk.Frame(panes)
        panes.add(frame_table, weight=3)

        self.tree_results = ttk.Treeview(
            frame_table,
            columns=("port", "service", "state"),
            show="headings",
            height=10,
        )
        self.tree_results.heading("port", text="Port", anchor="center")
        self.tree_results.heading("service", text="Service", anchor="center")
        self.tree_results.heading("state", text="Status", anchor="center")
        self.tree_results.column("port", width=90, anchor="center")
        self.tree_results.column("service", width=180, anchor="center", stretch=True)
        self.tree_results.column("state", width=120, anchor="center")
        self.tree_results.pack(fill="both", expand=True, side="left")

        tree_scroll = ttk.Scrollbar(frame_table, orient="vertical", command=self.tree_results.yview)
        tree_scroll.pack(side="right", fill="y")
        self.tree_results.configure(yscrollcommand=tree_scroll.set)

        frame_log = ttk.Frame(panes)
        panes.add(frame_log, weight=2)

        ttk.Label(frame_log, text="Activity Log").pack(anchor="w", pady=(0, 6))
        self.txt_results = tk.Text(frame_log, height=8, wrap="none")
        self.txt_results.pack(fill="both", expand=True, side="left")

        yscroll = ttk.Scrollbar(frame_log, orient="vertical", command=self.txt_results.yview)
        yscroll.pack(side="right", fill="y")
        self.txt_results.configure(yscrollcommand=yscroll.set)

        self.on_preset_change()

    # -----------------------
    # Control Handlers
    # -----------------------
    def on_preset_change(self, _event=None):
        preset = SCAN_PRESETS.get(self.var_preset.get())
        is_custom = preset is None
        if not is_custom:
            # Temporarily unlock preset-controlled fields so the displayed
            # values can be refreshed when switching between readonly presets.
            self.ent_start.configure(state="normal")
            self.ent_end.configure(state="normal")
            start_port, end_port = min(preset), max(preset)
            self.ent_start.delete(0, tk.END)
            self.ent_start.insert(0, str(start_port))
            self.ent_end.delete(0, tk.END)
            self.ent_end.insert(0, str(end_port))
        state = "normal" if is_custom else "readonly"
        self.ent_start.configure(state=state)
        self.ent_end.configure(state=state)

    def get_ports_to_scan(self):
        preset_name = self.var_preset.get()
        preset_ports = SCAN_PRESETS.get(preset_name)
        if preset_ports is not None:
            return list(preset_ports), preset_name

        start_port = int(self.ent_start.get().strip())
        end_port = int(self.ent_end.get().strip())
        return list(range(start_port, end_port + 1)), f"Custom ({start_port}-{end_port})"

    def start_scan(self):
        if self.scanner_thread and self.scanner_thread.is_alive():
            messagebox.showinfo("Scanner", "A scan is already running.")
            return

        target = self.ent_target.get().strip()
        if not target:
            messagebox.showerror("Input Error", "Please enter a target IP or hostname.")
            return

        try:
            start_port = int(self.ent_start.get().strip())
            end_port = int(self.ent_end.get().strip())
        except ValueError:
            messagebox.showerror("Input Error", "Ports must be integers.")
            return

        if not (1 <= start_port <= 65535 and 1 <= end_port <= 65535 and start_port <= end_port):
            messagebox.showerror("Input Error", "Port range must be within 1-65535 and start <= end.")
            return

        # Internal defaults (not shown in UI)
        timeout = 0.5
        max_threads = 500

        selected_ports, selection_label = self.get_ports_to_scan()
        self.scanner = PortScanner(target, selected_ports, timeout=timeout, max_workers=max_threads)
        self.error_count = 0
        self.resolved_ip = ""

        # Pre-resolve target to catch DNS issues early
        try:
            self.resolved_ip = self.scanner.resolve_target()
            self.clear_results()
            self.append_text(f"Target: {target} ({self.resolved_ip})\n")
            self.append_text(f"Preset: {selection_label}\n")
            self.append_text(f"Range: {self.scanner.start_port}-{self.scanner.end_port}\n")
            self.append_text(f"Total ports queued: {self.scanner.total_ports}\n\n")
        except Exception as e:
            messagebox.showerror("Resolution Error", f"Failed to resolve target '{target}'.\n{e}")
            self.scanner = None
            return

        self.btn_start.configure(state="disabled")
        self.btn_stop.configure(state="normal")
        self.btn_save.configure(state="disabled")
        self.clear_progress()

        self.start_time = time.time()
        self.var_status.set("Scanning...")
        self.update_elapsed()

        self.scanner_thread = threading.Thread(target=self.scanner.run, daemon=True)
        self.scanner_thread.start()

        self.after(self.poll_after_ms, self.poll_results)

    def stop_scan(self):
        if self.scanner:
            self.scanner.stop()
            self.var_status.set("Stopping...")

    def clear_results(self):
        self.txt_results.delete("1.0", tk.END)
        for item in self.tree_results.get_children():
            self.tree_results.delete(item)
        self.clear_progress()
        self.var_status.set("Idle")
        self.var_elapsed.set("Elapsed: 0.00s")
        self.var_summary.set("Open ports: 0 | Errors: 0")
        self.btn_save.configure(state="disabled")
        self.error_count = 0

    def save_results(self):
        if not self.scanner or not self.scanner.open_ports:
            messagebox.showinfo("Export Results", "No open ports to save.")
            return

        default_name = f"open_ports_{int(time.time())}"
        file_path = filedialog.asksaveasfilename(
            title="Export results",
            defaultextension=".csv",
            initialfile=default_name,
            filetypes=[
                ("CSV Files", "*.csv"),
                ("JSON Files", "*.json"),
                ("Text Files", "*.txt"),
                ("All Files", "*.*"),
            ],
        )
        if not file_path:
            return

        rows = [
            {"port": port, "service": service, "status": "open"}
            for port, service in sorted(self.scanner.open_ports, key=lambda x: x[0])
        ]

        try:
            if file_path.lower().endswith(".json"):
                payload = {
                    "target": self.scanner.target,
                    "resolved_ip": self.resolved_ip,
                    "range": [self.scanner.start_port, self.scanner.end_port],
                    "open_ports": rows,
                }
                with open(file_path, "w", encoding="utf-8") as file_obj:
                    json.dump(payload, file_obj, indent=2)
            elif file_path.lower().endswith(".txt"):
                with open(file_path, "w", encoding="utf-8") as file_obj:
                    file_obj.write(f"Target: {self.scanner.target} ({self.resolved_ip})\n")
                    file_obj.write(f"Range: {self.scanner.start_port}-{self.scanner.end_port}\n")
                    file_obj.write("Open Ports:\n")
                    for row in rows:
                        file_obj.write(f"Port {row['port']} ({row['service']}) is {row['status']}\n")
            else:
                with open(file_path, "w", encoding="utf-8", newline="") as file_obj:
                    writer = csv.DictWriter(file_obj, fieldnames=["port", "service", "status"])
                    writer.writeheader()
                    writer.writerows(rows)
            messagebox.showinfo("Saved", f"Results saved to:\n{file_path}")
        except Exception as e:
            messagebox.showerror("Export Error", f"Failed to save file.\n{e}")

    # -----------------------
    # UI Helpers
    # -----------------------
    def append_text(self, text):
        self.txt_results.insert(tk.END, text)
        self.txt_results.see(tk.END)

    def update_summary(self):
        open_count = len(self.scanner.open_ports) if self.scanner else 0
        self.var_summary.set(f"Open ports: {open_count} | Errors: {self.error_count}")

    def clear_progress(self):
        self.progress.configure(value=0, maximum=1)

    def update_elapsed(self):
        if self.start_time and self.var_status.get() in ("Scanning...", "Stopping..."):
            elapsed = time.time() - self.start_time
            self.var_elapsed.set(f"Elapsed: {elapsed:.2f}s")
            self.after(200, self.update_elapsed)

    def poll_results(self):
        if not self.scanner:
            return

        try:
            while True:
                msg_type, a, b = self.scanner.result_queue.get_nowait()
                if msg_type == 'open':
                    port, service = a, b
                    self.tree_results.insert("", tk.END, values=(port, service, "Open"))
                    self.append_text(f"[+] Port {port} ({service}) is open\n")
                    self.update_summary()
                elif msg_type == 'error':
                    port, error_message = a, b
                    self.error_count += 1
                    self.append_text(f"[!] Port {port} scan error: {error_message}\n")
                    self.update_summary()
                elif msg_type == 'progress':
                    scanned, total = a, b
                    self.progress.configure(maximum=max(total, 1), value=scanned)
                    self.var_status.set(f"Scanning... {scanned}/{total}")
                elif msg_type == 'done':
                    total_open = len(self.scanner.open_ports)
                    self.append_text("\nScan complete.\n")
                    self.append_text(f"Open ports found: {total_open}\n")
                    if self.error_count:
                        self.append_text(f"Errors: {self.error_count}\n")
                    self.var_status.set("Completed")
                    self.btn_start.configure(state="normal")
                    self.btn_stop.configure(state="disabled")
                    self.btn_save.configure(state="normal" if total_open else "disabled")
                    self.start_time = None
                elif msg_type == 'stopped':
                    total_open = len(self.scanner.open_ports)
                    self.append_text("\nScan stopped.\n")
                    self.append_text(f"Open ports found so far: {total_open}\n")
                    if self.error_count:
                        self.append_text(f"Errors: {self.error_count}\n")
                    self.var_status.set("Stopped")
                    self.btn_start.configure(state="normal")
                    self.btn_stop.configure(state="disabled")
                    self.btn_save.configure(state="normal" if total_open else "disabled")
                    self.start_time = None
        except queue.Empty:
            pass

        if self.scanner_thread and self.scanner_thread.is_alive():
            self.after(self.poll_after_ms, self.poll_results)
        else:
            if self.var_status.get() in ("Scanning...", "Stopping..."):
                self.var_status.set("Stopped")
                self.start_time = None
            self.btn_start.configure(state="normal")
            self.btn_stop.configure(state="disabled")
            if self.scanner and self.scanner.open_ports:
                self.btn_save.configure(state="normal")

    def on_close(self):
        if self.scanner_thread and self.scanner_thread.is_alive() and self.scanner:
            self.scanner.stop()
        self.destroy()

def main():
    # Windows console nicety if launched from terminal
    if sys.platform.startswith("win"):
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleMode(kernel32.GetStdHandle(-10), 7)
        except Exception:
            pass

    app = ScannerGUI()
    app.mainloop()

if __name__ == "__main__":
    main()
