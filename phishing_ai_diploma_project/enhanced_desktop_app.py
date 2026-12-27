import os
import re
import csv
import sqlite3
from datetime import datetime
from urllib.parse import urlparse

import joblib
import pandas as pd
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

try:
    from src.features import extract_features
except Exception:
    extract_features = None

APP_TITLE = "AI Phishing Attack Detection"
DB_FILE = "history.db"
MODEL_PATH = os.path.join("models", "phishing_model.joblib")

SUSPICIOUS_WORDS = [
    "login", "verify", "secure", "account", "update", "bank", "paypal",
    "signin", "confirm", "password", "wallet", "free", "bonus", "support"
]


def resource_path(relative_path):
    """Works in normal Python and PyInstaller EXE."""
    base_path = getattr(__import__("sys"), "_MEIPASS", os.path.abspath("."))
    return os.path.join(base_path, relative_path)


def normalize_url(url: str) -> str:
    url = url.strip()
    if url and not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def analyze_url_features(url: str) -> dict:
    parsed = urlparse(url)
    host = parsed.netloc.lower()
    path = parsed.path.lower()
    full = url.lower()

    ip_pattern = r"^(?:\d{1,3}\.){3}\d{1,3}$"
    found_words = [w for w in SUSPICIOUS_WORDS if w in full]

    return {
        "URL Length": len(url),
        "Uses HTTPS": "Yes" if parsed.scheme == "https" else "No",
        "Contains IP Address": "Yes" if re.match(ip_pattern, host) else "No",
        "Contains @ Symbol": "Yes" if "@" in url else "No",
        "Number of Dots": url.count("."),
        "Number of Hyphens": url.count("-"),
        "Number of Digits": sum(c.isdigit() for c in url),
        "Suspicious Keywords": ", ".join(found_words) if found_words else "None",
        "Path Length": len(path),
        "Domain": host or "Unknown",
    }


def simple_feature_vector(url: str):
    """Fallback feature extraction if src.features is unavailable."""
    parsed = urlparse(url)
    host = parsed.netloc.lower()
    full = url.lower()
    ip_pattern = r"^(?:\d{1,3}\.){3}\d{1,3}$"
    return [[
        len(url),
        url.count("."),
        url.count("-"),
        url.count("@"),
        1 if parsed.scheme == "https" else 0,
        1 if re.match(ip_pattern, host) else 0,
        sum(1 for w in SUSPICIOUS_WORDS if w in full),
        sum(c.isdigit() for c in url),
    ]]


class PhishingDesktopApp:
    def __init__(self, root):
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("1180x760")
        self.root.minsize(1000, 650)

        self.dark_mode = False
        self.model = self.load_model()
        self.init_database()
        self.create_styles()
        self.create_ui()
        self.load_history()
        self.update_statistics()

    def load_model(self):
        model_path = resource_path(MODEL_PATH)
        if not os.path.exists(model_path):
            messagebox.showerror("Model Error", f"Model file not found:\n{model_path}\n\nPlease train the model first.")
            return None
        try:
            bundle = joblib.load(model_path)
            # The training script saves a dictionary: {"model": ..., "columns": ...}.
            # This app also supports loading a raw sklearn model for compatibility.
            return bundle
        except Exception as e:
            messagebox.showerror("Model Error", f"Could not load model:\n{e}")
            return None

    def init_database(self):
        self.conn = sqlite3.connect(DB_FILE)
        cur = self.conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS detections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                time TEXT,
                url TEXT,
                result TEXT,
                confidence REAL,
                risk_score INTEGER
            )
        """)
        self.conn.commit()

    def create_styles(self):
        self.style = ttk.Style()
        self.style.theme_use("clam")
        self.apply_theme()

    def apply_theme(self):
        if self.dark_mode:
            bg = "#1f2933"
            panel = "#111827"
            fg = "#f9fafb"
            accent = "#38bdf8"
        else:
            bg = "#f3f6fb"
            panel = "#ffffff"
            fg = "#111827"
            accent = "#2563eb"

        self.colors = {"bg": bg, "panel": panel, "fg": fg, "accent": accent}
        self.root.configure(bg=bg)
        self.style.configure("TFrame", background=bg)
        self.style.configure("Panel.TFrame", background=panel)
        self.style.configure("TLabel", background=bg, foreground=fg, font=("Segoe UI", 10))
        self.style.configure("Title.TLabel", background=panel, foreground=fg, font=("Segoe UI", 22, "bold"))
        self.style.configure("Subtitle.TLabel", background=panel, foreground="#64748b", font=("Segoe UI", 10))
        self.style.configure("TButton", font=("Segoe UI", 10, "bold"), padding=8)
        self.style.configure("Treeview", rowheight=28, font=("Segoe UI", 9))
        self.style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))
        self.style.configure("Horizontal.TProgressbar", thickness=18)

    def create_ui(self):
        main = ttk.Frame(self.root, padding=14)
        main.pack(fill="both", expand=True)

        header = ttk.Frame(main, style="Panel.TFrame", padding=18)
        header.pack(fill="x", pady=(0, 14))
        ttk.Label(header, text="🛡️  AI Phishing Attack Detection", style="Title.TLabel").pack(anchor="w")
        ttk.Label(header, text="Desktop application for detecting phishing websites using machine learning.", style="Subtitle.TLabel").pack(anchor="w", pady=(6, 0))

        input_panel = ttk.Frame(main, style="Panel.TFrame", padding=16)
        input_panel.pack(fill="x", pady=(0, 14))
        ttk.Label(input_panel, text="Enter URL", background=self.colors["panel"], foreground=self.colors["fg"]).pack(anchor="w")
        row = ttk.Frame(input_panel, style="Panel.TFrame")
        row.pack(fill="x", pady=(8, 0))
        self.url_var = tk.StringVar()
        self.url_entry = ttk.Entry(row, textvariable=self.url_var, font=("Segoe UI", 11))
        self.url_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))
        ttk.Button(row, text="Analyze URL", command=self.analyze).pack(side="left", padx=(0, 8))
        ttk.Button(row, text="Clear", command=self.clear).pack(side="left", padx=(0, 8))
        ttk.Button(row, text="Dark Mode", command=self.toggle_dark_mode).pack(side="left")

        result_panel = ttk.Frame(main, style="Panel.TFrame", padding=16)
        result_panel.pack(fill="x", pady=(0, 14))
        self.result_label = ttk.Label(result_panel, text="Model status: ready", background=self.colors["panel"], foreground=self.colors["fg"], font=("Segoe UI", 16, "bold"))
        self.result_label.pack(anchor="w")
        self.conf_label = ttk.Label(result_panel, text="Confidence: -", background=self.colors["panel"], foreground=self.colors["fg"])
        self.conf_label.pack(anchor="w", pady=(8, 0))
        self.progress = ttk.Progressbar(result_panel, mode="determinate", maximum=100)
        self.progress.pack(fill="x", pady=(8, 0))
        self.risk_label = ttk.Label(result_panel, text="Risk Score: -", background=self.colors["panel"], foreground=self.colors["fg"])
        self.risk_label.pack(anchor="w", pady=(8, 0))

        stats_panel = ttk.Frame(main, style="Panel.TFrame", padding=12)
        stats_panel.pack(fill="x", pady=(0, 14))
        self.stats_label = ttk.Label(stats_panel, text="Statistics: -", background=self.colors["panel"], foreground=self.colors["fg"], font=("Segoe UI", 10, "bold"))
        self.stats_label.pack(anchor="w")

        tabs = ttk.Notebook(main)
        tabs.pack(fill="both", expand=True)

        history_tab = ttk.Frame(tabs, padding=10)
        features_tab = ttk.Frame(tabs, padding=10)
        about_tab = ttk.Frame(tabs, padding=10)
        tabs.add(history_tab, text="Detection History")
        tabs.add(features_tab, text="Extracted Features")
        tabs.add(about_tab, text="About")

        self.history_tree = ttk.Treeview(history_tab, columns=("time", "url", "result", "confidence", "risk"), show="headings")
        for col, text, width in [
            ("time", "Time", 160), ("url", "URL", 500), ("result", "Result", 130),
            ("confidence", "Confidence", 110), ("risk", "Risk Score", 100)
        ]:
            self.history_tree.heading(col, text=text)
            self.history_tree.column(col, width=width)
        self.history_tree.pack(fill="both", expand=True)

        h_buttons = ttk.Frame(history_tab)
        h_buttons.pack(fill="x", pady=(8, 0))
        ttk.Button(h_buttons, text="Export CSV", command=self.export_csv).pack(side="left", padx=(0, 8))
        ttk.Button(h_buttons, text="Clear History", command=self.clear_history).pack(side="left")

        self.features_tree = ttk.Treeview(features_tab, columns=("feature", "value"), show="headings")
        self.features_tree.heading("feature", text="Feature")
        self.features_tree.heading("value", text="Value")
        self.features_tree.column("feature", width=300)
        self.features_tree.column("value", width=500)
        self.features_tree.pack(fill="both", expand=True)

        about_text = (
            "Application of Artificial Intelligence Methods for Phishing Attack Detection\n\n"
            "This desktop application analyzes URL characteristics and uses a trained machine learning model "
            "to classify a website as phishing or legitimate.\n\n"
            "Implemented features:\n"
            "• URL analysis\n• Machine learning classification\n• Confidence score\n"
            "• Risk score\n• Extracted features\n• Detection history\n• CSV export\n\n"
            "Technologies: Python, Tkinter, Scikit-learn, SQLite"
        )
        ttk.Label(about_tab, text=about_text, justify="left", wraplength=900).pack(anchor="nw")

    def model_predict(self, url):
        if self.model is None:
            raise RuntimeError("Model is not loaded")

        # Your trained model file is a bundle/dictionary saved by src\train_model.py:
        # {"model": RandomForestClassifier, "columns": [...]}
        if isinstance(self.model, dict) and "model" in self.model:
            model = self.model["model"]
            if extract_features is None:
                raise RuntimeError("src.features.extract_features was not found")

            features_dict = extract_features(url)
            x = pd.DataFrame([features_dict])

            if "columns" in self.model:
                x = x[self.model["columns"]]
        else:
            model = self.model
            if extract_features is not None:
                features_dict = extract_features(url)
                x = pd.DataFrame([features_dict])
            else:
                x = simple_feature_vector(url)

        pred = model.predict(x)[0]
        label = str(pred).lower()
        is_phishing = label in ["1", "phishing", "true"]

        if hasattr(model, "predict_proba"):
            proba = model.predict_proba(x)[0]
            confidence = max(proba) * 100
        else:
            confidence = 90.0

        return is_phishing, confidence

    def calculate_risk_score(self, url, is_phishing, confidence, features):
        score = 0
        if is_phishing:
            score += 50
        if features["Uses HTTPS"] == "No":
            score += 15
        if features["Contains IP Address"] == "Yes":
            score += 15
        if features["Contains @ Symbol"] == "Yes":
            score += 10
        if features["Suspicious Keywords"] != "None":
            score += 15
        if features["URL Length"] > 75:
            score += 10
        if features["Number of Hyphens"] >= 3:
            score += 5
        return max(0, min(100, int(score if is_phishing else score * 0.7)))

    def analyze(self):
        url = normalize_url(self.url_var.get())
        if not url or url == "https://":
            messagebox.showwarning("Input Required", "Please enter a URL.")
            return
        self.url_var.set(url)

        try:
            features = analyze_url_features(url)
            is_phishing, confidence = self.model_predict(url)
            risk_score = self.calculate_risk_score(url, is_phishing, confidence, features)
        except Exception as e:
            messagebox.showerror("Analysis Error", str(e))
            return

        result = "Phishing" if is_phishing else "Legitimate"
        if is_phishing:
            self.result_label.configure(text="⚠️ Phishing Website Detected", foreground="#dc2626")
        else:
            self.result_label.configure(text="✅ Legitimate Website", foreground="#16a34a")

        self.conf_label.configure(text=f"Confidence: {confidence:.2f}%")
        self.progress["value"] = confidence
        self.risk_label.configure(text=f"Risk Score: {risk_score}/100")
        self.show_features(features)
        self.save_detection(url, result, confidence, risk_score)
        self.load_history()
        self.update_statistics()

    def show_features(self, features):
        for item in self.features_tree.get_children():
            self.features_tree.delete(item)
        for key, value in features.items():
            self.features_tree.insert("", "end", values=(key, value))

    def save_detection(self, url, result, confidence, risk_score):
        cur = self.conn.cursor()
        cur.execute(
            "INSERT INTO detections (time, url, result, confidence, risk_score) VALUES (?, ?, ?, ?, ?)",
            (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), url, result, float(confidence), int(risk_score))
        )
        self.conn.commit()

    def load_history(self):
        for item in self.history_tree.get_children():
            self.history_tree.delete(item)
        cur = self.conn.cursor()
        cur.execute("SELECT time, url, result, confidence, risk_score FROM detections ORDER BY id DESC LIMIT 100")
        for row in cur.fetchall():
            time, url, result, confidence, risk = row
            self.history_tree.insert("", "end", values=(time, url, result, f"{confidence:.2f}%", risk))

    def update_statistics(self):
        cur = self.conn.cursor()
        cur.execute("SELECT COUNT(*), SUM(result='Phishing'), SUM(result='Legitimate') FROM detections")
        total, phishing, legitimate = cur.fetchone()
        phishing = phishing or 0
        legitimate = legitimate or 0
        self.stats_label.configure(text=f"Statistics: URLs analyzed: {total} | Phishing detected: {phishing} | Legitimate: {legitimate}")

    def export_csv(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")],
            initialfile="phishing_detection_history.csv"
        )
        if not path:
            return
        cur = self.conn.cursor()
        cur.execute("SELECT time, url, result, confidence, risk_score FROM detections ORDER BY id DESC")
        rows = cur.fetchall()
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["Time", "URL", "Result", "Confidence", "Risk Score"])
            writer.writerows(rows)
        messagebox.showinfo("Export Complete", f"History exported to:\n{path}")

    def clear_history(self):
        if messagebox.askyesno("Clear History", "Delete all detection history?"):
            cur = self.conn.cursor()
            cur.execute("DELETE FROM detections")
            self.conn.commit()
            self.load_history()
            self.update_statistics()

    def clear(self):
        self.url_var.set("")
        self.result_label.configure(text="Model status: ready", foreground=self.colors["fg"])
        self.conf_label.configure(text="Confidence: -")
        self.risk_label.configure(text="Risk Score: -")
        self.progress["value"] = 0
        for item in self.features_tree.get_children():
            self.features_tree.delete(item)

    def toggle_dark_mode(self):
      messagebox.showinfo(
        "Dark Mode",
        "Dark mode is a visual feature planned for the next version."
    )


if __name__ == "__main__":
    root = tk.Tk()
    app = PhishingDesktopApp(root)
    root.mainloop()
