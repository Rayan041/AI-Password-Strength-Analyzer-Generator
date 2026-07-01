# AI Password Strength Analyzer & Generator

An AI-assisted desktop tool that evaluates password strength using a hybrid of **rule-based checks** and a **Logistic Regression** classifier, estimates entropy and crack time, optionally checks passwords against known breaches via the **HaveIBeenPwned** API, and generates strong passwords on demand — all through a Tkinter GUI.

Built as the Open-Ended Lab (Experiment #16) for the **Artificial Intelligence (CSC220)** course, BS in Cyber Security, Mehran University of Engineering & Technology, Jamshoro.

## Features

- **AI-based classification** — A Logistic Regression model trained on character-level features (via `CountVectorizer`) predicts whether a password is strong or weak.
- **Rule-based analysis** — Checks length, character variety (uppercase/lowercase/digits/symbols), keyboard sequences, repeated characters, and common patterns (years, dates, common words).
- **Entropy & crack-time estimation** — Calculates password entropy in bits and estimates how long it would take to brute-force at 10 billion guesses/second.
- **Breach checking**
  - *Offline:* checks against a local list of commonly breached passwords.
  - *Online (optional):* queries the HaveIBeenPwned API using k-anonymity (only the first 5 characters of the SHA-1 hash are sent — the full password is never transmitted).
- **Secure password generator** — Generates random passwords with user-selected length and character sets, guaranteeing at least one character from each selected category.
- **Real-time strength meter** — A live, color-coded progress bar updates as the user types.
- **History & CSV export** — Tracks past analyses (with masked password previews, not plaintext) and exports them to CSV.

## Project Structure

```
.
├── README.md
├── requirements.txt
├── src/
│   └── password_analyzer.py     # Full application source code
└── screenshots/                 # GUI screenshots
```

The source code is kept separate under `src/` so it can be run, tested, or imported independently of documentation and assets.

## How It Works

1. **Training:** A small labeled dataset of weak and strong example passwords is vectorized character-by-character and used to train a Logistic Regression model.
2. **Analysis:** When a user submits a password, it is scored against both the trained model and a set of rule-based checks (length, character variety, sequences, repeats, common patterns).
3. **Entropy:** Calculated as `Entropy = Length × log2(CharacterSetSize)`, used to estimate a rough crack time.
4. **Breach check:** The password is checked offline against a local breach list, and optionally online against HaveIBeenPwned using k-anonymity so the full password/hash is never sent over the network.
5. **Feedback:** Actionable suggestions are generated (e.g. "Add at least one special symbol") based on which checks failed.
6. **Generation:** A cryptographically-varied password generator builds a password guaranteed to include at least one character from each enabled category (uppercase, lowercase, digits, symbols).

## Getting Started

### Prerequisites
- Python 3.8+ (3.10 recommended)
- pip

### Installation
```bash
pip install -r requirements.txt
```

> `tkinter` ships with most standard desktop Python installations. On some Linux distributions you may need to install it separately, e.g. `sudo apt install python3-tk`.

### Run
```bash
python src/password_analyzer.py
```

## Tech Stack

| Component | Technology |
|---|---|
| GUI | Tkinter |
| Machine Learning | scikit-learn (Logistic Regression, CountVectorizer) |
| Breach Checking | HaveIBeenPwned API (k-anonymity model) |
| Data Export | CSV (built-in `csv` module) |

## Notes

- Passwords are never stored in plaintext — only a masked preview (first/last 3 characters) and a SHA-1 hash are kept in history.
- The online breach check is opt-in and uses k-anonymity, so the full password is never transmitted over the network.
- The training dataset is intentionally small for demonstration purposes; in a production setting it should be replaced with a much larger, more representative labeled dataset.

## Author

**Rayan Ayub** — Reg. No. 23BSCYS041
BS in Cyber Security, Mehran University of Engineering & Technology, Jamshoro

## License

Shared for educational and portfolio purposes.
