import os
import re
import traceback
import customtkinter as ctk
from tkinter import filedialog
from scapy.all import rdpcap, TCP, UDP, DNS, Raw, IP
import pandas as pd
from datetime import datetime
import threading


# -----------------------
# Utility: Clean Payload
# -----------------------
def clean_text(value: str) -> str:
    if not isinstance(value, str):
        value = str(value)

    # Remove NULL bytes + illegal Excel XML characters
    value = value.replace("\x00", "")
    value = re.sub(r"[\x01-\x08\x0B-\x0C\x0E-\x1F]", "", value)

    return value.strip()


# -----------------------
# GUI + Analyzer Class
# -----------------------
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


class PCAPAnalyzerGUI:
    def __init__(self):
        self.root = ctk.CTk()
        self.root.title("PCAP Analyzer (Final Fixed Version)")
        self.root.geometry("700x500")

        # Title
        ctk.CTkLabel(self.root, text="PCAP Analyzer Tool", font=("Arial", 24, "bold")).pack(pady=20)

        # File selection button
        self.select_btn = ctk.CTkButton(self.root, text="Select PCAP File", command=self.select_file)
        self.select_btn.pack(pady=10)

        # Progress bar
        self.progress = ctk.CTkProgressBar(self.root, width=450)
        self.progress.set(0)
        self.progress.pack(pady=15)

        # Status label
        self.status_label = ctk.CTkLabel(self.root, text="", font=("Arial", 14))
        self.status_label.pack(pady=10)

        self.root.mainloop()

    # -----------------------------
    # Browse PCAP file
    # -----------------------------
    def select_file(self):
        filepath = filedialog.askopenfilename(
            title="Select PCAP File",
            filetypes=[("PCAP Files", "*.pcap")]
        )
        if filepath:
            self.run_analysis_thread(filepath)

    # -----------------------------
    # Thread Wrapper
    # -----------------------------
    def run_analysis_thread(self, filepath):
        thread = threading.Thread(target=self.analyze_pcap_thread, args=(filepath,), daemon=True)
        thread.start()

    # -----------------------------
    # Main Analysis Function
    # -----------------------------
    def analyze_pcap_thread(self, filepath):
        try:
            self.update_status("Reading PCAP...")
            packets = rdpcap(filepath)

            results = []
            total_packets = len(packets)

            if total_packets == 0:
                self.update_status("PCAP is empty.")
                return

            for i, pkt in enumerate(packets):

                proto = "OTHER"
                src = dst = sport = dport = payload = ""

                # Detect protocol layers
                if pkt.haslayer(TCP):
                    proto = "TCP"
                    sport = pkt[TCP].sport
                    dport = pkt[TCP].dport

                elif pkt.haslayer(UDP):
                    proto = "UDP"
                    sport = pkt[UDP].sport
                    dport = pkt[UDP].dport

                if pkt.haslayer(IP):
                    src = pkt[IP].src
                    dst = pkt[IP].dst

                if pkt.haslayer(DNS):
                    proto = "DNS"

                # Raw Payload
                if pkt.haslayer(Raw):
                    try:
                        payload = pkt[Raw].load.decode(errors="ignore")
                    except:
                        payload = str(pkt[Raw].load)

                payload = clean_text(payload)

                results.append({
                    "timestamp": datetime.now().isoformat(),
                    "src": clean_text(src),
                    "dst": clean_text(dst),
                    "sport": sport,
                    "dport": dport,
                    "protocol": proto,
                    "payload": payload
                })

                # Update progress
                self.update_progress((i + 1) / total_packets)

            # Convert to DataFrame
            df = pd.DataFrame(results)

            # Output folder
            output_dir = "output_" + datetime.now().strftime("%Y%m%d_%H%M%S")
            os.makedirs(output_dir, exist_ok=True)

            # Save sanitized Excel
            excel_path = f"{output_dir}/pcap_output.xlsx"
            df.to_excel(excel_path, index=False, engine='openpyxl')

            # Save HTML report
            html_path = f"{output_dir}/pcap_output.html"
            df.to_html(html_path, escape=True)

            self.update_status(f"Analysis Complete! Saved to {output_dir}")

        except Exception as ex:
            error_message = traceback.format_exc()
            self.update_status(f"Error: {str(ex)}")
            print("\n--- ERROR TRACEBACK ---\n", error_message)

    # -----------------------------
    # Safe GUI Updates
    # -----------------------------
    def update_progress(self, value):
        self.root.after(0, lambda: self.progress.set(value))

    def update_status(self, message):
        self.root.after(0, lambda: self.status_label.configure(text=message))


# -----------------------------
# Run App
# -----------------------------
if __name__ == "__main__":
    PCAPAnalyzerGUI()
