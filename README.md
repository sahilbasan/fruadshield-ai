# Fraud Shield India

**Fraud Shield India** is a calm, mobile-friendly Python and Streamlit web app built to help non-tech-savvy people in India — especially elderly parents and students — check whether a suspicious message, call script, or screenshot is a scam before they lose money or share sensitive data.

## Key Features

- **Paste text or upload a screenshot**: Supports SMS, WhatsApp/Telegram messages, emails, call scripts, and PNG/JPG/WEBP screenshots.
- **Built-in sample messages**: Includes realistic examples (digital arrest call, KYC scam, courier scam, job offer scam, and normal bank alert) so anyone can test how it works with one click.
- **AI-powered scam check via Gemini API**: Reads `GEMINI_API_KEY` from environment variables or a local `.env` file (never hardcoded) and requests strict JSON output covering:
  - `verdict` (`SCAM`, `SUSPICIOUS`, or `SAFE`)
  - `confidence` (`0–100`)
  - `scam_type` (`digital arrest`, `KYC`, `courier`, `job`, `investment`, `other`)
  - `red_flags` (exact suspicious phrases)
  - `explanation` (2 simple sentences in calm English)
  - `what_to_do` (3 clear action steps)
  - `never_do` (1–2 safety warnings)
- **Safety-first rule**: Whenever there is any doubt or uncertainty, both the prompt and response validation enforce `SUSPICIOUS` instead of `SAFE`.
- **Clear visual guidance**:
  - Big colour-coded verdict card (red for `SCAM`, yellow for `SUSPICIOUS`, green for `SAFE`)
  - Highlighted red-flag phrases right inside the pasted message and as a readable list
  - **What to do right now** box with India's 24x7 National Cybercrime Helpline (**1930**) and **https://cybercrime.gov.in**
  - Copyable summary card to warn family members
- **Accessible design**: Large readable typography (`18px` base size), simple English, calm tone, and responsive mobile-friendly centered layout.
- **Graceful error handling**: Handles missing API keys, unreadable images, API/network/rate-limit errors, and malformed JSON calmly without exposing raw stack traces.

## Project Structure

```text
.
├── .streamlit/
│   └── config.toml            # Accessible high-contrast light theme & large fonts
├── tests/
│   ├── test_app.py            # Streamlit AppTest UI & state flow tests
│   └── test_scam_analyzer.py  # Pure unit tests for JSON parsing, safety rules, & errors
├── .env.example               # Template for GEMINI_API_KEY
├── .gitignore                 # Excludes .env, venv/, caches, and secrets
├── README.md
├── app.py                     # Streamlit web interface
├── requirements.txt
└── scam_analyzer.py           # Gemini API integration, prompt, JSON normalization, highlighting
```

## Setup and Installation

1. **Create and activate a virtual environment** (recommended):

   ```bash
   python -m venv venv
   ```

   - **Windows (PowerShell):**
     ```powershell
     .\venv\Scripts\Activate.ps1
     ```
   - **macOS / Linux:**
     ```bash
     source venv/bin/activate
     ```

2. **Install dependencies**:

   ```bash
   pip install -r requirements.txt
   ```

3. **Configure your Gemini API key**:

   Copy `.env.example` to `.env` and add your Gemini API key from Google AI Studio:

   ```env
   GEMINI_API_KEY=your-real-api-key
   ```

   Or set the `GEMINI_API_KEY` environment variable directly in your terminal:

   ```powershell
   $env:GEMINI_API_KEY="your-real-api-key"
   ```

   *(Optional)* Set `GEMINI_MODEL` to override the default `gemini-3.8-flash` model (which automatically falls back to `gemini-3.5-flash-lite` if needed).

## Run the App

```bash
streamlit run app.py
```

Then open the local URL shown in your terminal (usually `http://localhost:8501`).

## Run Automated Tests

Install `pytest` if it is not already installed, then run:

```bash
pytest
```

The test suite uses mocked Gemini responses to verify JSON parsing, malformed response recovery, the `SUSPICIOUS` safety fallback rule, red-flag phrase highlighting, error handling, and full Streamlit UI interactions via `AppTest`.

## Important Disclaimer

Fraud Shield India is an educational assistance tool and cannot guarantee 100% accuracy. Never share OTPs, UPI PINs, passwords, or bank details with anyone. If you have already lost money or shared sensitive details in India, call **1930** immediately and report the incident at **https://cybercrime.gov.in**.
