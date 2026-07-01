"""
AI Password Strength Analyzer & Generator
-------------------------------------------
Mehran University of Engineering & Technology, Jamshoro
Department of Telecommunication Engineering
BS in Cyber Security (23BSCYS)
Artificial Intelligence (CSC220) Lab — Experiment No. 16 (Open-Ended Lab)

Evaluates password strength using a combination of rule-based checks and a
Logistic Regression classifier (character-level CountVectorizer), estimates
entropy and crack time, optionally checks HaveIBeenPwned for known breaches,
and includes a secure password generator with history/CSV export — all
wrapped in a Tkinter GUI.
"""

import tkinter as tk
from tkinter import messagebox, ttk, filedialog
import string
import math
import re
import hashlib
import requests
import csv
import time
import random
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, accuracy_score
import numpy as np

# ------------------------------
# TRAINING (simple example)
# ------------------------------
train_passwords = [
    "123456", "password", "letmein", "admin", "qwerty", "iloveyou",
    "helloWorld1!", "StrongPass!23", "MySecure@456", "Weakpass", "P@ssword123"
]
labels = [0, 0, 0, 0, 0, 0, 1, 1, 1, 0, 1]  # 1 = strong, 0 = weak

vectorizer = CountVectorizer(analyzer='char')
X = vectorizer.fit_transform(train_passwords)
model = LogisticRegression(max_iter=200)
model.fit(X, labels)

y_pred = model.predict(X)
acc = accuracy_score(labels, y_pred)
cm = confusion_matrix(labels, y_pred)
print("Model Accuracy: {:.2f}%".format(acc * 100))
print("Confusion Matrix:\n", cm)


# ------------------------------
# ENTROPY & CRACK TIME
# ------------------------------
def calculate_entropy(password):
    if not password:
        return 0.0
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(c in string.punctuation for c in password):
        pool += len(string.punctuation)
    if pool == 0:
        pool = len(set(password))
    entropy = len(password) * math.log2(pool) if pool > 0 else 0
    return round(entropy, 2)


def estimate_crack_time(entropy):
    """Estimates how long it would take to crack a password at 10 billion guesses/second."""
    guesses = 2 ** entropy
    seconds = guesses / 1e10
    if seconds < 60:
        return f"{seconds:.2f} sec"
    elif seconds < 3600:
        return f"{seconds/60:.2f} min"
    elif seconds < 86400:
        return f"{seconds/3600:.2f} hrs"
    elif seconds < 31536000:
        return f"{seconds/86400:.2f} days"
    else:
        return f"{seconds/31536000:.2f} yrs"


# ------------------------------
# PATTERN DETECTION
# ------------------------------
def has_sequences(password):
    seqs = ["1234", "2345", "3456", "abcd", "bcde", "qwerty", "asdf", "zxcv"]
    p = password.lower()
    return any(s in p for s in seqs)


def has_repeated_chars(password):
    return bool(re.search(r"(.)\1{2,}", password))


def detect_patterns(password):
    patterns = []
    if re.search(r"\d{4}", password):
        patterns.append("Avoid using years/dates (e.g., 1999, 2025).")
    keyboard = ["qwerty", "asdf", "zxcv", "poiuy"]
    if any(k in password.lower() for k in keyboard):
        patterns.append("Avoid keyboard sequences like 'qwerty'.")
    if re.search(r"(password|admin|letmein|welcome)", password.lower()):
        patterns.append("Avoid common words like 'password' or 'admin'.")
    return patterns


# ------------------------------
# OFFLINE BREACHED LIST
# ------------------------------
breached_list = {
    "123456", "password", "123456789", "qwerty", "abc123", "111111",
    "123123", "letmein", "welcome", "monkey", "login", "admin", "computer"
}


def check_online_breach(password):
    """k-Anonymity check to HaveIBeenPwned (returns True/False/None)."""
    try:
        sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
        prefix, suffix = sha1[:5], sha1[5:]
        res = requests.get(f"https://api.pwnedpasswords.com/range/{prefix}", timeout=3)
        if res.status_code == 200:
            return any(line.split(":")[0] == suffix for line in res.text.splitlines())
        else:
            return None
    except Exception:
        return None


# ------------------------------
# ANALYSIS
# ------------------------------
def analyze_password(password):
    length_ok = len(password) >= 8
    upper = any(c.isupper() for c in password)
    lower = any(c.islower() for c in password)
    digit = any(c.isdigit() for c in password)
    special = any(c in string.punctuation for c in password)
    score = sum([length_ok, upper, lower, digit, special])

    feedback = []
    if not length_ok:
        feedback.append("\u2022 Use at least 8 characters.")
    if not upper:
        feedback.append("\u2022 Add at least one uppercase letter.")
    if not lower:
        feedback.append("\u2022 Add at least one lowercase letter.")
    if not digit:
        feedback.append("\u2022 Add at least one number.")
    if not special:
        feedback.append("\u2022 Add at least one special symbol (!,@,#,$,%).")
    if has_sequences(password):
        feedback.append("\u2022 Avoid simple sequences like '1234' or 'abcd'.")
    if has_repeated_chars(password):
        feedback.append("\u2022 Avoid repeating the same character multiple times.")
    feedback.extend(detect_patterns(password))

    return score, feedback


# ------------------------------
# HISTORY
# ------------------------------
history = []


def mask_preview(pw):
    if len(pw) <= 6:
        return pw
    return pw[:3] + "\u2026" + pw[-3:]


def add_history_entry(password, entropy, crack_time, level, details):
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    preview = mask_preview(password)
    sha1 = hashlib.sha1(password.encode()).hexdigest()
    entry = {
        "time": timestamp, "preview": preview, "sha1": sha1,
        "entropy": entropy, "crack_time": crack_time, "level": level, "details": details
    }
    history.insert(0, entry)
    if len(history) > 200:
        history.pop()
    refresh_history_listbox()


def refresh_history_listbox():
    history_listbox.delete(0, tk.END)
    for e in history:
        history_listbox.insert(tk.END, f"{e['time']} \u2014 {e['preview']} \u2014 {e['level']}")


# ------------------------------
# CLIPBOARD
# ------------------------------
clipboard_clear_job = None


def clear_clipboard():
    try:
        window.clipboard_clear()
    except Exception:
        pass


def clipboard_set_temporary(text, ttl_ms=15000):
    global clipboard_clear_job
    try:
        window.clipboard_clear()
        window.clipboard_append(text)
        if clipboard_clear_job:
            window.after_cancel(clipboard_clear_job)
        clipboard_clear_job = window.after(ttl_ms, clear_clipboard)
    except Exception:
        pass


# ------------------------------
# MAIN CHECK
# ------------------------------
def check_password():
    pw = entry.get()
    if not pw:
        messagebox.showwarning("Input Error", "Please enter a password!")
        return

    try:
        X_test = vectorizer.transform([pw])
        ai_pred = model.predict(X_test)[0]
    except Exception:
        ai_pred = 0

    score, feedback = analyze_password(pw)
    entropy = calculate_entropy(pw)
    crack_time = estimate_crack_time(entropy)
    breached_offline = pw.lower() in breached_list

    online_breach = None
    if online_check_var.get():
        online_breach = check_online_breach(pw)

    unique_ratio = (len(set(pw)) / len(pw)) * 100 if pw else 0

    if score <= 2 or ai_pred == 0:
        level, color, level_msg = "Weak", "#FF4B4B", "\u274c Weak \u2013 Easy to crack!"
    elif score == 3:
        level, color, level_msg = "Medium", "#FFA500", "\U0001f7e0 Medium \u2013 Fair, but improve it."
    else:
        level, color, level_msg = "Strong", "#00FF7F", "\u2705 Strong \u2013 Hard to crack!"

    msg_lines = [
        f"AI Prediction: {'Strong' if ai_pred else 'Weak'}",
        f"Model Accuracy: {acc*100:.2f}%",
        f"Strength Level: {level_msg}",
        f"Entropy: {entropy} bits",
        f"Estimated Crack Time: {crack_time}",
        f"Unique Character Ratio: {unique_ratio:.1f}%"
    ]

    if breached_offline:
        msg_lines.append("\u26a0\ufe0f Found in offline breach list.")
    elif online_breach is True:
        msg_lines.append("\u26a0\ufe0f Found in public breaches (HaveIBeenPwned).")
    elif online_breach is False:
        msg_lines.append("\u2705 Not found in public breach DB.")
    else:
        msg_lines.append("\U0001f310 Online breach check unavailable / disabled.")

    if feedback:
        msg_lines.append("")
        msg_lines.append("Improve by:")
        msg_lines.extend(feedback)

    bars = int(min(10, (score + entropy / 10)))
    meter = "\u2588" * bars + "\u2591" * (10 - bars)
    msg_lines.append("")
    msg_lines.append(f"Security Meter: [{meter}]")

    messagebox.showinfo("Password Analysis", "\n".join(msg_lines))

    result_label.config(text=level_msg, fg=color)
    entropy_label.config(text=f"Entropy: {entropy} bits", fg=color)
    crack_label.config(text=f"Crack Time: {crack_time}", fg="white")

    details = {
        "ai": "Strong" if ai_pred else "Weak", "feedback": feedback,
        "offline_breach": breached_offline, "online_breach": online_breach
    }
    add_history_entry(pw, entropy, crack_time, level, details)


# ------------------------------
# REAL-TIME STRENGTH BAR
# ------------------------------
def update_strength_bar(event=None):
    pw = entry.get()
    score, _ = analyze_password(pw)
    entropy = calculate_entropy(pw)
    strength = min(100, (score * 15) + (entropy * 3))
    strength_bar['value'] = strength
    if strength < 40:
        style.configure("TProgressbar", background="#FF4B4B")
    elif strength < 70:
        style.configure("TProgressbar", background="#FFA500")
    else:
        style.configure("TProgressbar", background="#00FF7F")


# ------------------------------
# VISIBILITY TOGGLE
# ------------------------------
def toggle_visibility():
    if entry.cget("show") == "*":
        entry.config(show="")
        toggle_btn.config(text="\U0001f648 Hide")
    else:
        entry.config(show="*")
        toggle_btn.config(text="\U0001f441\ufe0f Show")


# ------------------------------
# PASSWORD GENERATOR
# ------------------------------
def generate_password():
    try:
        length = int(gen_length_var.get())
    except Exception:
        messagebox.showerror("Invalid length", "Please enter a valid integer for length.")
        return
    if length < 4:
        messagebox.showwarning("Too short", "Choose length >= 4.")
        return

    pool = ""
    if gen_upper_var.get():
        pool += string.ascii_uppercase
    if gen_lower_var.get():
        pool += string.ascii_lowercase
    if gen_digits_var.get():
        pool += string.digits
    if gen_special_var.get():
        pool += string.punctuation

    if not pool:
        messagebox.showwarning("No character set", "Enable at least one character set.")
        return

    pwd_chars = []
    if gen_upper_var.get():
        pwd_chars.append(random.choice(string.ascii_uppercase))
    if gen_lower_var.get():
        pwd_chars.append(random.choice(string.ascii_lowercase))
    if gen_digits_var.get():
        pwd_chars.append(random.choice(string.digits))
    if gen_special_var.get():
        pwd_chars.append(random.choice(string.punctuation))

    while len(pwd_chars) < length:
        pwd_chars.append(random.choice(pool))

    random.shuffle(pwd_chars)
    generated = "".join(pwd_chars[:length])

    gen_entry.delete(0, tk.END)
    gen_entry.insert(0, generated)
    entry.delete(0, tk.END)
    entry.insert(0, generated)
    update_strength_bar()


def copy_password_from_entry():
    pw = entry.get()
    if not pw:
        messagebox.showwarning("No password", "There is no password to copy.")
        return
    clipboard_set_temporary(pw)
    messagebox.showinfo("Copied", "Password copied to clipboard (will clear in 15s).")


def copy_generated():
    pw = gen_entry.get()
    if not pw:
        messagebox.showwarning("No generated password", "Generate a password first.")
        return
    clipboard_set_temporary(pw)
    messagebox.showinfo("Copied", "Generated password copied to clipboard (will clear in 15s).")


# ------------------------------
# HISTORY UI / EXPORT
# ------------------------------
def on_history_select(event):
    sel = history_listbox.curselection()
    if not sel:
        return
    idx = sel[0]
    item = history[idx]
    entry.delete(0, tk.END)
    entry.insert(0, item['preview'])
    result_label.config(text=item['level'], fg="#FFFFFF")
    entropy_label.config(text=f"Entropy: {item['entropy']} bits")
    crack_label.config(text=f"Crack Time: {item['crack_time']}")
    update_strength_bar()


def export_history_csv():
    if not history:
        messagebox.showinfo("No history", "There is no history to export.")
        return
    file_path = filedialog.asksaveasfilename(
        defaultextension=".csv",
        filetypes=[("CSV files", "*.csv")],
        title="Save history as..."
    )
    if not file_path:
        return
    try:
        with open(file_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["time", "preview", "entropy", "crack_time", "level", "details"])
            for e in history:
                writer.writerow([e['time'], e['preview'], e['entropy'], e['crack_time'], e['level'], str(e['details'])])
        messagebox.showinfo("Exported", f"History exported to {file_path}")
    except Exception as ex:
        messagebox.showerror("Error", f"Failed to export: {ex}")


# ------------------------------
# GUI
# ------------------------------
window = tk.Tk()
window.title("\U0001f510 Ultimate Password Analyzer & Generator")
window.geometry("920x640")
window.config(bg="#1e1e2f")

# Left panel
left = tk.Frame(window, bg="#1e1e2f")
left.place(x=12, y=12, width=560, height=616)

title = tk.Label(left, text="AI Password Strength & Breach Checker", font=("Segoe UI", 14, "bold"),
                  fg="#00FFF5", bg="#1e1e2f")
title.pack(pady=(6, 12))

entry_label = tk.Label(left, text="Enter your password:", font=("Segoe UI", 11), fg="white", bg="#1e1e2f")
entry_label.pack(anchor="w", padx=12)

entry = tk.Entry(left, width=34, show="*", font=("Segoe UI", 12), bg="#2c2c3c", fg="white",
                  insertbackground="white")
entry.pack(padx=12, pady=(6, 8), ipady=6)

toggle_btn = tk.Button(left, text="\U0001f441\ufe0f Show", command=toggle_visibility, bg="#2c2c3c", fg="white",
                        relief="flat", font=("Segoe UI", 10))
toggle_btn.pack(anchor="e", padx=12)

style = ttk.Style()
style.theme_use('default')
style.configure("TProgressbar", thickness=20, troughcolor="#2c2c3c", background="#FF4B4B")
strength_bar = ttk.Progressbar(left, orient="horizontal", length=420, mode="determinate", style="TProgressbar")
strength_bar.pack(pady=(12, 6))
entry.bind("<KeyRelease>", update_strength_bar)

btn_frame = tk.Frame(left, bg="#1e1e2f")
btn_frame.pack(pady=10)

check_button = tk.Button(btn_frame, text="Analyze Password", command=check_password,
                          bg="#00FFF5", fg="black", font=("Segoe UI", 11, "bold"),
                          activebackground="#00e6cc", relief="flat", padx=16, pady=6)
check_button.grid(row=0, column=0, padx=6)

copy_btn = tk.Button(btn_frame, text="Copy Password", command=copy_password_from_entry,
                      bg="#3a3a3a", fg="white", font=("Segoe UI", 10), relief="flat", padx=14, pady=6)
copy_btn.grid(row=0, column=1, padx=6)

result_label = tk.Label(left, text="", font=("Segoe UI", 13, "bold"), bg="#1e1e2f")
result_label.pack(pady=(6, 2))

entropy_label = tk.Label(left, text="", font=("Segoe UI", 11), bg="#1e1e2f", fg="white")
entropy_label.pack()

crack_label = tk.Label(left, text="", font=("Segoe UI", 11), bg="#1e1e2f", fg="white")
crack_label.pack()

online_check_var = tk.BooleanVar(value=False)
online_check_cb = tk.Checkbutton(left, text="Enable online breach check (HaveIBeenPwned)",
                                  var=online_check_var, bg="#1e1e2f", fg="white",
                                  selectcolor="#1e1e2f", activebackground="#1e1e2f")
online_check_cb.pack(pady=8)

footer = tk.Label(left, text="Tip: Use a password manager for unique passwords.", font=("Segoe UI", 10),
                   fg="#b0b0b0", bg="#1e1e2f")
footer.pack(side="bottom", pady=12)

# Right panel
right = tk.Frame(window, bg="#121218")
right.place(x=584, y=12, width=324, height=616)

gen_title = tk.Label(right, text="Password Generator", font=("Segoe UI", 12, "bold"), fg="#00FFF5", bg="#121218")
gen_title.pack(pady=(8, 6))

gen_opts = tk.Frame(right, bg="#121218")
gen_opts.pack(pady=6)

gen_length_var = tk.StringVar(value="16")
tk.Label(gen_opts, text="Length:", bg="#121218", fg="white").grid(row=0, column=0, sticky="w")
gen_length_entry = tk.Entry(gen_opts, textvariable=gen_length_var, width=4, bg="#2c2c3c", fg="white")
gen_length_entry.grid(row=0, column=1, padx=(6, 12))

gen_upper_var = tk.BooleanVar(value=True)
gen_lower_var = tk.BooleanVar(value=True)
gen_digits_var = tk.BooleanVar(value=True)
gen_special_var = tk.BooleanVar(value=True)

tk.Checkbutton(gen_opts, text="Upper", var=gen_upper_var, bg="#121218", fg="white",
               selectcolor="#121218").grid(row=1, column=0, sticky="w", padx=2)
tk.Checkbutton(gen_opts, text="Lower", var=gen_lower_var, bg="#121218", fg="white",
               selectcolor="#121218").grid(row=1, column=1, sticky="w")
tk.Checkbutton(gen_opts, text="Digits", var=gen_digits_var, bg="#121218", fg="white",
               selectcolor="#121218").grid(row=2, column=0, sticky="w", padx=2)
tk.Checkbutton(gen_opts, text="Special", var=gen_special_var, bg="#121218", fg="white",
               selectcolor="#121218").grid(row=2, column=1, sticky="w")

gen_entry = tk.Entry(right, width=28, font=("Segoe UI", 11), bg="#2c2c3c", fg="white")
gen_entry.pack(pady=(8, 6), ipady=6)

gen_btn_frame = tk.Frame(right, bg="#121218")
gen_btn_frame.pack(pady=6)

gen_button = tk.Button(gen_btn_frame, text="Generate Password", command=generate_password,
                        bg="#00FFF5", fg="black", font=("Segoe UI", 10, "bold"), relief="flat", padx=12, pady=6)
gen_button.grid(row=0, column=0, padx=6)

copy_gen_btn = tk.Button(gen_btn_frame, text="Copy Generated", command=copy_generated,
                          bg="#3a3a3a", fg="white", font=("Segoe UI", 10), relief="flat", padx=12, pady=6)
copy_gen_btn.grid(row=0, column=1, padx=6)

ttk.Separator(right, orient="horizontal").pack(fill="x", pady=12)

history_label = tk.Label(right, text="Analysis History (click to inspect):", font=("Segoe UI", 10),
                          fg="white", bg="#121218")
history_label.pack(anchor="w", padx=8)

history_listbox = tk.Listbox(right, height=12, bg="#2c2c3c", fg="white",
                              selectbackground="#00FFF5", relief="flat")
history_listbox.pack(fill="both", padx=8, pady=(6, 6), expand=False)
history_listbox.bind("<<ListboxSelect>>", on_history_select)

hist_btn_frame = tk.Frame(right, bg="#121218")
hist_btn_frame.pack(pady=6)

export_btn = tk.Button(hist_btn_frame, text="Export CSV", command=export_history_csv,
                        bg="#00FFF5", fg="black", font=("Segoe UI", 10), relief="flat", padx=12, pady=6)
export_btn.grid(row=0, column=0, padx=6)

clear_hist_btn = tk.Button(hist_btn_frame, text="Clear History",
                            command=lambda: (history.clear(), refresh_history_listbox()),
                            bg="#3a3a3a", fg="white", font=("Segoe UI", 10), relief="flat", padx=12, pady=6)
clear_hist_btn.grid(row=0, column=1, padx=6)

refresh_history_listbox()

if __name__ == "__main__":
    window.mainloop()
