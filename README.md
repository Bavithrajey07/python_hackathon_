# Email & Message Phishing Pattern Screener

A small Streamlit website prototype for screening messages with transparent, rule-based checks (no machine-learning classifier).

## Run locally

1. Install Python 3.9 or newer.
2. Open a terminal in this folder.
3. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

4. Start the website:

   ```bash
   streamlit run app.py
   ```

5. Open the local address printed in the terminal (usually http://localhost:8501).

## Input format

### CSV
Use a `message` (or `text`, `body`, `content`) column. A `sender` (or `from`, `email`) column is optional.

### TXT
Separate messages with a blank line. To provide a sender, put `From: person@example.com` on a line in that message block.

A sample CSV and TXT are included in `samples/`.

## Rules

- Missing sender address
- Contextual urgent-payment phrases
- Sender domain differing from linked URL domain
- Common URL shorteners
- IP-address URLs
- Punycode domain indicator
- More than three URLs

The score is capped at 100. Low: 0–24, Medium: 25–59, High: 60–100.

## Important limitation

This is a demonstration screener, not a definitive security product. A domain mismatch, URL shortener, or urgent phrase can appear in legitimate messages. Always verify suspicious messages through a trusted channel. The prototype does not visit links or submit uploaded messages anywhere.
