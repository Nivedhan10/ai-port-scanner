import ipaddress
import os
import queue
import socket
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

# Try to import OpenAI, but handle if not available.
try:
    import openai
    OPENAI_AVAILABLE = True
except ImportError:
    OPENAI_AVAILABLE = False

# Dictionary for common port services
PORT_SERVICES = {
    20: ("FTP", "File Transfer Protocol - Data Transfer", "Medium"),
    21: ("FTP", "File Transfer Protocol - Control", "Medium"),
    22: ("SSH", "Secure Shell", "Medium"),
    23: ("Telnet", "Telnet Protocol", "High"),
    25: ("SMTP", "Simple Mail Transfer Protocol", "Low"),
    53: ("DNS", "Domain Name System", "Low"),
    80: ("HTTP", "Hypertext Transfer Protocol", "Low"),
    110: ("POP3", "Post Office Protocol v3", "Low"),
    143: ("IMAP", "Internet Message Access Protocol", "Low"),
    443: ("HTTPS", "Hypertext Transfer Protocol Secure", "Low"),
    993: ("IMAPS", "Internet Message Access Protocol Secure", "Low"),
    995: ("POP3S", "Post Office Protocol v3 Secure", "Low"),
    3000: ("React Dev Server", "Frontend Development Server", "Low"),
    5000: ("Flask Server", "Python Development Server", "Low"),
    3389: ("RDP", "Remote Desktop Protocol", "High"),
    8000: ("HTTP-Dev", "Local Development Server", "Low"),
    8080: ("HTTP-Alt", "HTTP Alternative", "Low"),
    8443: ("HTTPS-Alt", "HTTPS Alternative", "Low"),
}

# Fallback AI insights for common ports
FALLBACK_INSIGHTS = {
    20: "FTP data port: Ensure secure FTP (FTPS) is used if transferring sensitive files.",
    21: "FTP control port: Consider using SFTP or FTPS for encrypted transfers.",
    22: "SSH port: Keep SSH updated and use key-based authentication.",
    23: "Telnet port: Telnet is insecure; replace with SSH.",
    25: "SMTP port: Monitor for spam and ensure proper authentication.",
    53: "DNS port: Ensure DNS server is patched against vulnerabilities.",
    80: "HTTP port: Consider redirecting to HTTPS for security.",
    110: "POP3 port: Use POP3S (995) for secure email retrieval.",
    143: "IMAP port: Use IMAPS (993) for secure email access.",
    443: "HTTPS port: Good, but ensure certificate is valid and up-to-date.",
    993: "IMAPS port: Secure IMAP connection is recommended.",
    995: "POP3S port: Secure POP3 connection is recommended.",
    3389: "RDP port: Limit access and use strong passwords or certificates.",
    8080: "HTTP-Alt port: Similar to port 80, consider HTTPS alternative.",
    8443: "HTTPS-Alt port: Similar to port 443, ensure security measures.",
}

DEFAULT_IP = "127.0.0.1"
DEFAULT_PORT_RANGE = "1-1024"
MAX_PORT = 65535

class PortScannerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("AI-Powered Port Scanner Dashboard")
        self.root.geometry("800x600")
        self.root.resizable(True, True)

        # Variables
        self.scan_thread = None
        self.stop_scan = False
        self.openai_api_key = os.getenv("OPENAI_API_KEY")  # Get API key from environment
        self.result_queue = queue.Queue()

        # Style
        self.style = ttk.Style()
        self.style.configure("TButton", font=("Arial", 10))
        self.style.configure("TLabel", font=("Arial", 10))
        self.style.configure("TEntry", font=("Arial", 10))

        # Create GUI elements
        self.create_widgets()

        # Start queue processing
        self.process_queue()

    def create_widgets(self):
        # Frame for inputs
        input_frame = ttk.Frame(self.root, padding="10")
        input_frame.pack(fill=tk.X)

        # IP Address
        ttk.Label(input_frame, text="Target IP Address:").grid(row=0, column=0, sticky=tk.W, pady=5)
        self.ip_entry = ttk.Entry(input_frame, width=20)
        self.ip_entry.insert(0, "127.0.0.1")
        self.ip_entry.grid(row=0, column=1, padx=5, pady=5)

        # Port Range
        ttk.Label(input_frame, text="Port Range (e.g., 1-100 or single port like 80):").grid(row=1, column=0, sticky=tk.W, pady=5)
        self.port_entry = ttk.Entry(input_frame, width=20)
        self.port_entry.insert(0, "1-1024")
        self.port_entry.grid(row=1, column=1, padx=5, pady=5)

        # Buttons
        button_frame = ttk.Frame(input_frame)
        button_frame.grid(row=2, column=0, columnspan=2, pady=10)

        self.start_button = ttk.Button(button_frame, text="Start Scan", command=self.start_scan)
        self.start_button.pack(side=tk.LEFT, padx=5)

        self.stop_button = ttk.Button(button_frame, text="Stop Scan", command=self.stop_scan_func, state=tk.DISABLED)
        self.stop_button.pack(side=tk.LEFT, padx=5)

        self.save_button = ttk.Button(button_frame, text="Save Report", command=self.save_report, state=tk.DISABLED)
        self.save_button.pack(side=tk.LEFT, padx=5)

        # Status Label
        self.status_label = ttk.Label(input_frame, text="Ready", foreground="blue")
        self.status_label.grid(row=3, column=0, columnspan=2, pady=5)

        # Results Frame
        results_frame = ttk.Frame(self.root, padding="10")
        results_frame.pack(fill=tk.BOTH, expand=True)

        ttk.Label(results_frame, text="Scan Results:").pack(anchor=tk.W)

        # Scrollable Text Area
        text_frame = ttk.Frame(results_frame)
        text_frame.pack(fill=tk.BOTH, expand=True)

        self.results_text = tk.Text(text_frame, wrap=tk.WORD, font=("Courier", 10))
        scrollbar = ttk.Scrollbar(text_frame, orient=tk.VERTICAL, command=self.results_text.yview)
        self.results_text.configure(yscrollcommand=scrollbar.set)

        self.results_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Configure tags for colors
        self.results_text.tag_configure("low", foreground="green")
        self.results_text.tag_configure("medium", foreground="orange")
        self.results_text.tag_configure("high", foreground="red")
        self.results_text.tag_configure("note", foreground="blue")

    def start_scan(self):
        ip = self.ip_entry.get().strip()
        port_text = self.port_entry.get().strip()

        if not self.validate_ip(ip):
            messagebox.showerror("Invalid Input", "Please enter a valid IPv4 or IPv6 address.")
            return

        try:
            start_port, end_port = self.parse_port_range(port_text)
        except ValueError as exc:
            messagebox.showerror("Invalid Input", str(exc))
            return

        self.clear_results()
        self.status_label.config(text=f"Scanning ports {start_port}-{end_port}...", foreground="orange")
        self.start_button.config(state=tk.DISABLED)
        self.stop_button.config(state=tk.NORMAL)
        self.save_button.config(state=tk.DISABLED)
        self.stop_scan = False

        self.scan_thread = threading.Thread(
            target=self.scan_ports, args=(ip, start_port, end_port), daemon=True
        )
        self.scan_thread.start()

    def validate_ip(self, ip_text):
        try:
            ipaddress.ip_address(ip_text)
            return True
        except ValueError:
            return False

    def parse_port_range(self, port_text):
        if not port_text:
            raise ValueError("Port range cannot be empty.")

        if "-" in port_text:
            parts = port_text.split("-")
            if len(parts) != 2:
                raise ValueError("Enter a valid range like 1-100 or a single port like 80.")
            try:
                start_port = int(parts[0])
                end_port = int(parts[1])
            except ValueError:
                raise ValueError("Port values must be numbers.")
        else:
            try:
                start_port = end_port = int(port_text)
            except ValueError:
                raise ValueError("Port values must be numbers.")

        if start_port < 1 or end_port < 1 or start_port > end_port or end_port > MAX_PORT:
            raise ValueError(f"Port range must be between 1 and {MAX_PORT}.")

        return start_port, end_port

    def stop_scan_func(self):
        self.stop_scan = True
        self.status_label.config(text="Stopping...", foreground="red")

    def scan_ports(self, ip, start_port, end_port):
        open_ports = []

        for port in range(start_port, end_port + 1):
            if self.stop_scan:
                break

            if port % 10 == 0 or port == start_port or port == end_port:
                self.result_queue.put(("progress", port))

            if self.is_port_open(ip, port):
                open_ports.append(port)
                self.result_queue.put(("port", port))

        self.result_queue.put(("done", open_ports, self.stop_scan))

    def is_port_open(self, host, port):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.1)
                return sock.connect_ex((host, port)) == 0
        except OSError:
            return False

    def process_queue(self):
        try:
            while True:
                msg_type, data, *extra = self.result_queue.get_nowait()
                if msg_type == "port":
                    self.display_port_info(data)
                elif msg_type == "progress":
                    self.update_progress(data)
                elif msg_type == "done":
                    stopped = extra[0] if extra else False
                    self.scan_completed(data, stopped)
        except queue.Empty:
            pass
        self.root.after(100, self.process_queue)

    def update_progress(self, port):
        self.status_label.config(text=f"Scanning port {port}...", foreground="orange")

    def clear_results(self):
        self.results_text.delete(1.0, tk.END)

    def display_port_info(self, port):
        service, desc, risk = PORT_SERVICES.get(port, ("Unknown", "Unknown service", "Medium"))
        insight = self.get_ai_insight(port, service)
        separator = "-" * 72
        risk_tag = risk.lower()

        self.results_text.insert(tk.END, f"{separator}\n", "note")
        self.results_text.insert(
            tk.END,
            f"Port {port}: {service}\nDescription: {desc}\nRisk Level: {risk}\n",
            risk_tag,
        )
        self.results_text.insert(tk.END, f"AI Insight: {insight}\n\n")

    def get_ai_insight(self, port, service):
        fallback = FALLBACK_INSIGHTS.get(
            port,
            f"Port {port} ({service}): Monitor for unusual activity and ensure proper security measures.",
        )

        if not self.openai_api_key or not OPENAI_AVAILABLE:
            return fallback

        try:
            openai.api_key = self.openai_api_key
            response = openai.ChatCompletion.create(
                model="gpt-3.5-turbo",
                messages=[
                    {
                        "role": "system",
                        "content": "You are a cybersecurity assistant. Provide a short, friendly security insight.",
                    },
                    {
                        "role": "user",
                        "content": f"Port {port} ({service}): Provide a brief security recommendation.",
                    },
                ],
                max_tokens=60,
                temperature=0.6,
            )

            if response and getattr(response, "choices", None):
                message_text = response.choices[0].message.get("content", "").strip()
                return message_text or fallback
            return fallback
        except Exception:
            return fallback

    def scan_completed(self, open_ports, was_stopped):
        if was_stopped:
            self.status_label.config(text="Scan stopped by user.", foreground="red")
            self.results_text.insert(tk.END, "Scan was interrupted by the user.\n", "note")
        elif not open_ports:
            self.status_label.config(text="Scan completed. No open ports found.", foreground="green")
            self.results_text.insert(tk.END, "No open ports found. System appears secure.\n", "note")
        else:
            self.status_label.config(
                text=f"Scan completed. {len(open_ports)} open port(s) found.",
                foreground="green",
            )

        self.start_button.config(state=tk.NORMAL)
        self.stop_button.config(state=tk.DISABLED)
        self.save_button.config(state=tk.NORMAL)

    def save_report(self):
        content = self.results_text.get(1.0, tk.END).strip()
        if not content:
            messagebox.showwarning("Warning", "No results to save")
            return

        file_path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt")],
            title="Save report as",
        )
        if not file_path:
            return

        try:
            with open(file_path, 'w', encoding='utf-8') as f:
                f.write(content)
            messagebox.showinfo("Success", "Report saved successfully")
        except Exception:
            messagebox.showerror("Error", "Failed to save report. Please try again.")

if __name__ == "__main__":
    root = tk.Tk()
    app = PortScannerApp(root)
    root.mainloop()