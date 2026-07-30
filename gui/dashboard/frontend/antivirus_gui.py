import tkinter as tk
from tkinter import ttk, messagebox
import threading
import json
import os

LOG_DIR = "../../logs"


############################################################
# MAIN WINDOW
############################################################

class AntivirusGUI:

    def __init__(self, root):

        self.root = root

        root.title("EDR Antivirus")

        root.geometry("900x600")

        root.configure(bg="#0f172a")


        ####################################################
        # HEADER
        ####################################################

        header = tk.Label(

            root,

            text="EDR AI ANTIVIRUS",

            font=("Arial",20,"bold"),

            bg="#0f172a",

            fg="white"

        )

        header.pack(pady=10)


        ####################################################
        # STATUS PANEL
        ####################################################

        frame = tk.Frame(root, bg="#0f172a")

        frame.pack(pady=10)


        self.status_label = tk.Label(

            frame,

            text="Protection Status: ACTIVE",

            font=("Arial",14),

            fg="#22c55e",

            bg="#0f172a"

        )

        self.status_label.grid(row=0,column=0,padx=20)


        self.threat_label = tk.Label(

            frame,

            text="Threats Detected: 0",

            font=("Arial",14),

            fg="#facc15",

            bg="#0f172a"

        )

        self.threat_label.grid(row=0,column=1,padx=20)


        ####################################################
        # BUTTON PANEL
        ####################################################

        btn_frame = tk.Frame(root, bg="#0f172a")

        btn_frame.pack(pady=20)


        scan_btn = ttk.Button(

            btn_frame,

            text="Quick Scan",

            command=self.quick_scan,

            width=20

        )

        scan_btn.grid(row=0,column=0,padx=10)


        full_btn = ttk.Button(

            btn_frame,

            text="Full Scan",

            command=self.full_scan,

            width=20

        )

        full_btn.grid(row=0,column=1,padx=10)


        quarantine_btn = ttk.Button(

            btn_frame,

            text="View Quarantine",

            command=self.view_quarantine,

            width=20

        )

        quarantine_btn.grid(row=0,column=2,padx=10)


        logs_btn = ttk.Button(

            btn_frame,

            text="View Logs",

            command=self.view_logs,

            width=20

        )

        logs_btn.grid(row=0,column=3,padx=10)


        ####################################################
        # ALERT BOX
        ####################################################

        self.alert_box = tk.Text(

            root,

            height=20,

            bg="#020617",

            fg="#38bdf8",

            font=("Consolas",10)

        )

        self.alert_box.pack(fill="both", expand=True, padx=20)


        self.refresh_alerts()


    ########################################################
    # SCAN FUNCTIONS
    ########################################################

    def quick_scan(self):

        messagebox.showinfo("Scan","Quick scan started")


        threading.Thread(

            target=self.simulate_scan,

            args=("Quick",)

        ).start()


    def full_scan(self):

        messagebox.showinfo("Scan","Full scan started")


        threading.Thread(

            target=self.simulate_scan,

            args=("Full",)

        ).start()


    def simulate_scan(self, scan_type):

        import time


        for i in range(5):

            self.alert_box.insert(

                tk.END,

                f"{scan_type} scanning file {i}\n"

            )

            time.sleep(1)


        self.alert_box.insert(

            tk.END,

            f"{scan_type} scan completed\n"

        )


    ########################################################
    # QUARANTINE VIEW
    ########################################################

    def view_quarantine(self):

        folder = "../../quarantine"


        if not os.path.exists(folder):

            return


        files = os.listdir(folder)


        messagebox.showinfo(

            "Quarantine",

            "\n".join(files)

        )


    ########################################################
    # LOG VIEWER
    ########################################################

    def view_logs(self):

        path = os.path.join(LOG_DIR,"alerts.json")


        if not os.path.exists(path):

            return


        with open(path) as f:

            lines = f.readlines()[-20:]


        self.alert_box.delete(1.0, tk.END)


        for line in lines:

            self.alert_box.insert(tk.END, line)


    ########################################################
    # REFRESH ALERTS
    ########################################################

    def refresh_alerts(self):

        path = os.path.join(LOG_DIR,"alerts.json")


        if os.path.exists(path):

            with open(path) as f:

                lines = f.readlines()


            threats = len(lines)

            self.threat_label.config(

                text=f"Threats Detected: {threats}"

            )


        self.root.after(

            5000,

            self.refresh_alerts

        )


############################################################
# RUN GUI
############################################################

if __name__ == "__main__":

    root = tk.Tk()

    app = AntivirusGUI(root)

    root.mainloop()