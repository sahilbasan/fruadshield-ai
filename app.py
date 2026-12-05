import io
import os
import re
import json
import time
import html
import urllib.parse
from datetime import datetime, timezone, timedelta

import streamlit as st
from google import genai
from google.genai import types
from PIL import Image, ImageDraw, ImageFont

MODELS = ["gemini-3.5-flash-lite", "gemini-3.8-flash"]
IST = timezone(timedelta(hours=5, minutes=30))

LANGUAGES = [
    "English",
    "हिंदी (Hindi)",
    "ಕನ್ನಡ (Kannada)",
    "मराठी (Marathi)",
    "தமிழ் (Tamil)",
    "తెలుగు (Telugu)",
    "বাংলা (Bengali)",
    "ગુજરાતી (Gujarati)",
]

st.set_page_config(page_title="Gurdx | Free Scam Check", page_icon="🛡️", layout="centered")


def H(s):
    """Flatten HTML so markdown never treats indented lines as a code block."""
    return "".join(line.strip() for line in s.splitlines())


def load_env():
    if os.path.exists(".env"):
        with open(".env") as f:
            for line in f:
                if "=" in line and not line.strip().startswith("#"):
                    k, v = line.strip().split("=", 1)
                    os.environ[k.strip()] = v.strip().strip('"').strip("'")


def get_api_key():
    load_env()
    key = os.getenv("GEMINI_API_KEY")
    if not key:
        try:
            key = st.secrets["GEMINI_API_KEY"]
        except Exception:
            key = None
    return key


# ====================================================================
# SESSION STATE INITIALIZATION
# ====================================================================
DEFAULTS = {
    "active_section": "Check a scam",
    "input_text": "",
    "output_language": "English",
    "analysis_result": None,
    "checked_text": "",
    "show_voice_recorder": False,
    "show_safe_replies": False,
    "show_recovery_wizard": False,
    "trend_category": "All",
    "last_audio_bytes": None,
}
for k, v in DEFAULTS.items():
    if k not in st.session_state:
        st.session_state[k] = v


# ====================================================================
# MULTILINGUAL AI PROMPT & SAMPLE MESSAGES
# ====================================================================
def build_system_prompt(output_language: str) -> str:
    return f"""You are Gurdx, an assistant that helps non-technical
people in India (elderly parents, students, first-time smartphone users)
check whether a message, call script, UPI link or screenshot is a scam.

CRITICAL LANGUAGE INSTRUCTION:
The user selected Output Language: "{output_language}".
- Accurately detect scam intent whether the input is in English, any Indian
  regional language, or Romanized script (Hinglish, Kanglish, Tanglish, etc.).
- Write ALL natural-language output fields ("verdict_label", "scam_type",
  "pattern_badge", "explanation", "what_to_do", "never_do", "safe_replies")
  directly in {output_language}.
- Keep "verdict" strictly as one of: "SCAM" | "SUSPICIOUS" | "SAFE".
- Keep "red_flags" as exact short substrings copied verbatim from the input
  message so they can be highlighted.

Return ONLY valid JSON in exactly this format:
{{
  "verdict": "SCAM" | "SUSPICIOUS" | "SAFE",
  "verdict_label": "Localized verdict title in {output_language}",
  "risk_score": <integer 0-100, how dangerous this is>,
  "scam_type": "Localized scam category in {output_language}",
  "pattern_badge": "Localized badge like 'Matches a known scam pattern reported across India' in {output_language}",
  "red_flags": ["exact short phrases copied from the message that are warning signs"],
  "explanation": "2 short, simple sentences in {output_language}. No jargon. Calm and kind tone.",
  "what_to_do": ["3 short, clear action steps in {output_language}"],
  "never_do": ["1-2 things the person must NOT do in {output_language}"],
  "safe_replies": [
    "2 polite, low-risk verification replies in {output_language}",
    "1 polite, low-risk verification reply in English"
  ]
}}

Facts to use:
- "Digital arrest" does not exist in Indian law. Police, CBI, ED, courts and
  customs never arrest anyone over a phone or video call.
- Real officials and banks never demand money to "clear" a case, never ask
  you to stay on the line, and never ask you to keep it secret.
- You NEVER enter a UPI PIN or scan a QR code to RECEIVE money; scanning a QR
  or approving a collect request sends money OUT of your account.
- Banks never ask for OTP, PIN, CVV, passwords or to install remote apps
  (AnyDesk, TeamViewer, QuickSupport) or unknown .apk files.
- Red flags: urgency, threats, secrecy, deadlines, unknown links, payment
  requests, unknown numbers claiming to be an authority, too-good-to-be-true
  jobs or investment returns.
- If you are unsure, choose SUSPICIOUS. Choose SAFE only if there are clearly
  no warning signs.
- Quote red_flags EXACTLY as written in the message so they can be highlighted."""


SAMPLES = {
    "👮 Digital arrest": (
        "This is Inspector Sharma from CBI. A parcel in your name contains illegal items and drugs. "
        "You are under digital arrest. Do not disconnect this video call and do not tell anyone, even your family. "
        "Transfer Rs 80,000 immediately for verification or you will be arrested today."
    ),
    "🏦 KYC scam": (
        "Dear customer, your SBI account will be BLOCKED today due to incomplete KYC. "
        "Update immediately: http://sbi-kyc-update.xyz/login and enter your OTP to avoid suspension."
    ),
    "📲 UPI QR trap": (
        "I have paid Rs 4,500 advance for your item on OLX. Scan this QR or open "
        "upi://pay?pa=merchant.refund99@okicici&pn=QuickRefund&am=4500&tn=ReceiveRefund "
        "and enter your UPI PIN to receive the refund in your bank account."
    ),
    "📦 Courier": (
        "FedEx: Your parcel is held at customs. Pay Rs 1,250 clearance fee within 2 hours at "
        "http://fedex-india-pay.top or it will be returned and a case will be filed."
    ),
    "💼 Job offer": (
        "Congratulations! You are selected for work from home. Earn Rs 5,000 daily by liking videos. "
        "Pay Rs 2,000 registration fee on WhatsApp to start today. Limited seats!"
    ),
    "✅ Genuine": (
        "HDFC Bank: Rs 450.00 debited from a/c XX1234 on 05-Dec-26 at SWIGGY. "
        "If not you, call the number on the back of your card. Do not share OTP with anyone."
    ),
}

TRENDS_DATA = [
    {
        "title": "“Digital Arrest” CBI / Customs Video Call",
        "category": "Digital Arrest",
        "badge": "HIGH SURGE",
        "desc": "Callers dressed as police, CBI, or customs officers claim a parcel in your name contains illegal drugs and keep you on video call until you transfer money.",
        "sample": SAMPLES["👮 Digital arrest"],
    },
    {
        "title": "UPI “Refund” or OLX Buyer QR Code Trap",
        "category": "UPI & QR",
        "badge": "VERY COMMON",
        "desc": "A fake buyer or support agent sends a QR code or collect link claiming you must scan it and enter your UPI PIN to receive a refund or advance payment.",
        "sample": SAMPLES["📲 UPI QR trap"],
    },
    {
        "title": "YouTube Video-Liking Part-Time Task Fraud",
        "category": "Job & Task",
        "badge": "TRENDING",
        "desc": "WhatsApp recruiters pay small amounts initially for liking videos, then demand large prepaid 'merchant task' deposits that get frozen.",
        "sample": SAMPLES["💼 Job offer"],
    },
    {
        "title": "Fake Traffic Challan / Wedding Invite .APK",
        "category": "Malware/APK",
        "badge": "DANGEROUS",
        "desc": "WhatsApp messages send malicious 'eChallan.apk' or 'Wedding_Card.apk' files that read SMS OTPs and hijack banking apps once installed.",
        "sample": "RTO ALERT: Traffic violation challan of Rs 2,500 pending on your vehicle. Download and install Parivahan_eChallan_2026.apk immediately to view photo proof and pay fine.",
    },
    {
        "title": "Fake FedEx / Courier Customs Hold Call",
        "category": "Digital Arrest",
        "badge": "ACTIVE",
        "desc": "Automated calls claim an international parcel linked to your Aadhaar is seized at customs and connect you to fake narcotics/cyber police.",
        "sample": "FedEx Security: Your parcel containing 5 passports and MDMA is seized by Mumbai Customs. Press 1 to speak to Narcotics Officer or an arrest warrant will be issued today.",
    },
    {
        "title": "Fake Bank KYC / Electricity Cut-Off SMS",
        "category": "UPI & QR",
        "badge": "ACTIVE",
        "desc": "Urgent SMS warning that your bank account will be blocked or electricity cut off tonight unless you open a lookalike phishing link and enter OTP.",
        "sample": SAMPLES["🏦 KYC scam"],
    },
]

# ====================================================================
# CSS (Purple-and-White Theme + Uiverse Cards)
# ====================================================================
CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
html, body, [class*="css"], .stApp { font-family: 'Inter', sans-serif; }
.stApp { background: radial-gradient(900px 420px at 50% -120px, #ede4ff 0%, #faf8ff 60%); }
#MainMenu, footer, [data-testid="stSidebar"], [data-testid="stSidebarCollapsedControl"] { display: none !important; }
header[data-testid="stHeader"], [data-testid="stToolbar"], [data-testid="stDecoration"] { display: none !important; }
[data-testid="stHeaderActionElements"], .stApp a.anchor-link, h1 a, h2 a, h3 a { display: none !important; }
.block-container { max-width: 840px; padding-top: 0rem; padding-bottom: 3rem; animation: contentIn 1s 2.2s cubic-bezier(.2,.8,.2,1) both; }

/* ---------- Reveal intro ---------- */
.intro{position:fixed;inset:0;z-index:999999;display:flex;flex-direction:column;align-items:center;justify-content:center;
background:linear-gradient(160deg,#2e1065 0%,#5b21b6 55%,#7c3aed 100%);animation:introOut .8s ease 2.2s forwards;pointer-events:none;}
.intro .sh{font-size:5rem;animation:introPop .9s cubic-bezier(.2,1.4,.4,1) both, introFloat 3s ease-in-out 1s infinite;filter:drop-shadow(0 12px 30px rgba(0,0,0,.4));}
.intro .ttl{color:#fff;font-weight:800;font-size:1.9rem;margin-top:10px;animation:introUp .8s .5s both;}
.intro .sub{color:#ddd0ff;font-size:1rem;margin-top:6px;animation:introUp .8s .8s both;}
.intro .bar{width:200px;height:5px;background:rgba(255,255,255,.2);border-radius:6px;overflow:hidden;margin-top:22px;}
.intro .bar i{display:block;height:100%;width:0;background:#fff;animation:introLoad 1.8s .3s ease forwards;}
@keyframes introOut{to{opacity:0;visibility:hidden;transform:scale(1.06);}}
@keyframes introPop{from{opacity:0;transform:scale(.3) rotate(-25deg);}to{opacity:1;transform:scale(1) rotate(0);}}
@keyframes introUp{from{opacity:0;transform:translateY(18px);}to{opacity:1;transform:translateY(0);}}
@keyframes introFloat{0%,100%{transform:translateY(0);}50%{transform:translateY(-10px);}}
@keyframes introLoad{to{width:100%;}}
@keyframes contentIn{from{opacity:0;transform:translateY(24px);}to{opacity:1;transform:translateY(0);}}

/* ---------- Announcement + Top Navigation Bar ---------- */
.announce { background:linear-gradient(90deg,#4c1d95,#6D28D9,#7c3aed); color:#fff !important; text-align:center; padding:9px 14px;
            border-radius:0 0 16px 16px; font-size:.85rem; font-weight:500; margin-bottom:10px; }
.announce b { background:rgba(255,255,255,.2); padding:2px 8px; border-radius:999px; margin-right:6px; font-size:.75rem; }
.logo { display:flex; align-items:center; gap:10px; font-weight:800; font-size:1.22rem; color:#2e1065; padding:4px 0; }
.logo .ic { width:38px; height:38px; border-radius:12px; display:grid; place-items:center; font-size:1.2rem; color:#fff;
            background:linear-gradient(135deg,#6D28D9,#8b5cf6); box-shadow:0 6px 16px rgba(109,40,217,.35); }
.helpline { display:block; text-align:center; background:#fff; border:1.5px solid #ddd0ff; color:#6D28D9 !important;
            padding:8px 14px; border-radius:999px; font-weight:700; font-size:.85rem; text-decoration:none !important; transition:all .2s; }
.helpline:hover { background:#6D28D9; color:#fff !important; }

/* Horizontal Nav Buttons */
div[class*="st-key-nav_btn_"] button {
  background: transparent !important;
  border: none !important;
  border-bottom: 2.5px solid transparent !important;
  border-radius: 0 !important;
  padding: 8px 2px !important;
  font-size: .9rem !important;
  box-shadow: none !important;
}
div[class*="st-key-nav_btn_"] button:hover {
  background: transparent !important;
  transform: none !important;
  color: #6D28D9 !important;
}
div[class*="st-key-nav_btn_active_"] button {
  font-weight: 800 !important;
  color: #1E1B4B !important;
  border-bottom: 2.5px solid #6D28D9 !important;
}
div[class*="st-key-nav_btn_inactive_"] button {
  font-weight: 500 !important;
  color: #475569 !important;
}

/* ---------- Hero + Word Stagger Animation ---------- */
.hero { text-align:center; padding:26px 6px 14px 6px; }
.pill { display:inline-block; background:#ede4ff; color:#6D28D9; font-weight:700; font-size:.78rem; padding:6px 14px;
        border-radius:999px; letter-spacing:.6px; animation:fadeUp .6s var(--base-delay, 2.2s) ease both; }
.hero h1 { font-size:2.9rem; line-height:1.15; font-weight:800; color:#1e1b3a; margin:16px 0 12px 0; letter-spacing:-1px; }
.hero h1 .w {
  display: inline-block;
  opacity: 0;
  transform: translateY(22px) rotateX(-35deg);
  filter: blur(6px);
  animation: wordStagger 0.65s cubic-bezier(0.22, 1, 0.36, 1) forwards;
  animation-delay: calc(var(--base-delay, 2.25s) + var(--i) * 0.09s);
}
.hero h1 .w.accent {
  background: linear-gradient(90deg, #6D28D9, #a855f7);
  -webkit-background-clip: text;
  background-clip: text;
  -webkit-text-fill-color: transparent;
}
.hero p {
  color:#5b5878; font-size:1.1rem; margin:0 auto; max-width:540px; line-height:1.6;
  animation:fadeUp .7s calc(var(--base-delay, 2.25s) + 0.85s) ease both;
}

@keyframes wordStagger {
  to {
    opacity: 1;
    transform: translateY(0) rotateX(0deg);
    filter: blur(0);
  }
}

/* ---------- Checker card ---------- */
[data-testid="stVerticalBlockBorderWrapper"] { background:#fff; border:1.5px solid #e6dcff !important; border-radius:26px !important;
  box-shadow:0 24px 60px rgba(109,40,217,.15); padding:10px 8px; }
.stTextArea label p, [data-testid="stFileUploader"] label p, .stSelectbox label p { font-weight:600 !important; color:#1e1b3a !important; }

/* Simple message input box */
div.st-key-input_text [data-baseweb="textarea"],
div.st-key-input_text [data-baseweb="base-input"] {
  background: #faf8ff !important;
  border: none !important;
  border-radius: 16px !important;
  box-shadow: none !important;
}
div.st-key-input_text textarea {
  background: #faf8ff !important;
  color: #1e1b3a !important;
  border: 1.5px solid #ddd0ff !important;
  border-radius: 16px !important;
  padding: 14px 16px !important;
  font-size: 1rem !important;
  line-height: 1.55 !important;
  transition: border-color .2s ease, box-shadow .2s ease, background .2s ease;
}
div.st-key-input_text textarea::placeholder { color: #8a87a6 !important; }
div.st-key-input_text textarea:focus {
  background: #fff !important;
  border-color: #7c3aed !important;
  box-shadow: 0 0 0 3px rgba(124, 58, 237, .14) !important;
  outline: none !important;
}

[data-testid="stFileUploaderDropzone"] { background:#faf8ff !important; border:1.5px dashed #c9b6ff !important; border-radius:16px !important; }

.stButton > button { background:#fff; color:#6D28D9; border:1.5px solid #ddd0ff; border-radius:999px; font-weight:600; font-size:.82rem;
  padding:.42rem .55rem; transition:all .2s ease; }
.stButton > button:hover { transform:translateY(-2px); border-color:#7c3aed; background:#f5f0ff; color:#4c1d95; }
.stButton > button[kind="primary"], .stButton > button[data-testid="stBaseButton-primary"] {
  background:linear-gradient(135deg,#6D28D9,#7c3aed); color:#fff; border:none; border-radius:999px; padding:.85rem 1rem; font-size:1.08rem; font-weight:700;
  box-shadow:0 12px 28px rgba(109,40,217,.4); }
.stButton > button[kind="primary"]:hover, .stButton > button[data-testid="stBaseButton-primary"]:hover { transform:translateY(-2px); box-shadow:0 16px 34px rgba(109,40,217,.5); color:#fff; }
div.st-key-emergency_help_btn button {
  background: linear-gradient(135deg, #b91c1c, #dc2626) !important;
  color: #fff !important;
  box-shadow: 0 10px 24px rgba(220, 38, 38, .32) !important;
}
.hint { text-align:center; color:#8a87a6; font-size:.85rem; margin:10px 0 6px 0; }
.trust { display:flex; justify-content:center; gap:22px; flex-wrap:wrap; margin:14px 0 4px 0; color:#5b5878; font-size:.88rem; font-weight:500; }

/* ---------- Verdict ---------- */
.verdict { display:flex; align-items:center; gap:18px; padding:22px 24px; border-radius:24px; margin:22px 0 10px 0; color:#fff; animation:pop .6s both; }
.verdict .big { font-size:3rem; }
.verdict h2 { margin:0; font-size:1.7rem; font-weight:800; color:#fff !important; }
.verdict p { margin:4px 0 0 0; color:#fff !important; opacity:.95; font-size:1rem; }
.v-scam { background:linear-gradient(135deg,#991b1b,#ef4444); animation:pop .6s both, pulseRed 1.8s infinite .6s; }
.v-sus  { background:linear-gradient(135deg,#c2410c,#f59e0b); animation:pop .6s both, pulseAmber 1.9s infinite .6s; }
.v-safe { background:linear-gradient(135deg,#166534,#22c55e); }
.pattern-badge {
  display: inline-block; background: #ede4ff; color: #5b21b6; border: 1px solid #c9b6ff;
  font-weight: 700; font-size: .83rem; padding: 6px 14px; border-radius: 999px; margin: 4px 0 10px 0;
}
.meter-wrap { margin:8px 0 8px 0; }
.meter-label { display:flex; justify-content:space-between; font-weight:600; color:#1e1b3a; margin-bottom:6px; font-size:.95rem; }
.meter { background:#e9e3fb; height:14px; border-radius:10px; overflow:hidden; }
.meter-fill { height:100%; width:0; border-radius:10px; animation:fillBar 1.5s .3s ease forwards; }

.explain { background:#f1ecff; color:#2e1065; border-radius:18px; padding:18px 20px; font-size:1.1rem; line-height:1.65; margin:12px 0; border:1px solid #e0d4ff; }
.card { background:#fff; color:#1e1b3a; border-radius:20px; padding:18px 22px; margin:14px 0; border:1px solid #ece4ff;
        box-shadow:0 8px 26px rgba(109,40,217,.08); border-left:6px solid #7c3aed; animation:fadeUp .6s ease both; }
.card h3 { margin:0 0 10px 0; font-size:1.1rem; font-weight:700; color:#1e1b3a; }
.card li, .card p { color:#3b3860; font-size:1.02rem; line-height:1.65; }
.card.warn { border-left-color:#ef4444; } .card.good { border-left-color:#22c55e; } .card.stop { border-left-color:#f59e0b; }
.d1{animation-delay:.15s;} .d2{animation-delay:.35s;} .d3{animation-delay:.55s;}
mark { background:#fde68a; color:#000; padding:1px 6px; border-radius:6px; font-weight:600; }

/* ---------- Sections ---------- */
.sec-title { text-align:center; margin:28px 0 8px 0; }
.sec-title small { color:#7c3aed; font-weight:800; letter-spacing:1.5px; font-size:.78rem; }
.sec-title h2 { font-size:1.9rem; font-weight:800; color:#1e1b3a; margin:6px 0 0 0; letter-spacing:-.5px; }
.steps { display:grid; grid-template-columns:repeat(3,1fr); gap:16px; margin:20px 0; }

/* From Uiverse.io by ali-sazzad - https://uiverse.io/ali-sazzad/plastic-shrimp-23
   MIT License, Copyright (c) dylanharriscameron (Dylan), ali-sazzad (Sazzad ALI) */
.sazzad-card {
  position: relative;
  width: 100%;
  min-height: 245px;
  border-radius: 20px;
  overflow: hidden;
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  justify-content: flex-start;
  padding: 24px 20px;
  background: rgba(255, 255, 255, 0.25);
  backdrop-filter: blur(25px);
  -webkit-backdrop-filter: blur(25px);
  border: 1px solid rgba(255, 255, 255, 0.4);
  box-shadow: 25px 25px 60px rgba(0, 0, 0, 0.12), -20px -20px 50px rgba(255, 255, 255, 0.55);
  transition: 0.4s ease;
}
.sazzad-card:hover {
  transform: translateY(-6px);
  box-shadow: 25px 35px 65px rgba(0, 0, 0, 0.22), -20px -20px 50px rgba(255, 255, 255, 0.65);
}
.sazzad-bg {
  position: absolute;
  inset: 6px;
  background: linear-gradient(145deg, rgba(255, 255, 255, 0.85), rgba(245, 245, 245, 0.6));
  border-radius: 16px;
  backdrop-filter: blur(25px);
  -webkit-backdrop-filter: blur(25px);
  border: 1px solid rgba(255, 255, 255, 0.7);
  z-index: 2;
}
.sazzad-aurora {
  position: absolute;
  top: 50%;
  left: 50%;
  width: 180px;
  height: 180px;
  border-radius: 50%;
  filter: blur(28px);
  z-index: 1;
  background: radial-gradient(circle, rgba(255, 0, 72, 0.85), rgba(255, 0, 0, 0.4), transparent);
  animation: sazzad-aurora-move 6.5s infinite ease-in-out;
  opacity: 0.9;
}
.sazzad-content { position: relative; z-index: 3; }
.sazzad-card .n { width:44px; height:44px; border-radius:14px; display:grid; place-items:center; font-size:1.4rem; background:#f1ecff; margin-bottom:14px; }
.sazzad-card b { color:#1e1b3a; font-size:1.05rem; display:block; }
.sazzad-card p { margin:8px 0 0 0; color:#5b5878; font-size:.93rem; line-height:1.55; }

@keyframes sazzad-aurora-move {
  0% { transform: translate(-60%, -60%) scale(1); }
  30% { transform: translate(10%, -40%) scale(1.15); }
  60% { transform: translate(20%, 20%) scale(1.05); }
  80% { transform: translate(-40%, 10%) scale(1.2); }
  100% { transform: translate(-60%, -60%) scale(1); }
}

.trend-card {
  background: #fff; border: 1.5px solid #ece4ff; border-radius: 20px; padding: 18px 20px; margin-bottom: 10px;
  box-shadow: 0 8px 22px rgba(109, 40, 217, .06);
}
.trend-top { display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 8px; flex-wrap: wrap; }
.trend-title { font-weight: 800; font-size: 1.06rem; color: #1E1B4B; }
.trend-pill { background: #fef2f2; color: #dc2626; border: 1px solid #fecaca; font-size: .72rem; font-weight: 800; padding: 3px 10px; border-radius: 999px; }
.trend-cat { background: #f1ecff; color: #6D28D9; font-size: .74rem; font-weight: 700; padding: 3px 10px; border-radius: 999px; margin-right: 6px; }
.trend-desc { color: #475569; font-size: .94rem; line-height: 1.55; margin: 0; }

.rule { background:#fff; color:#2e1065; border-radius:16px; padding:14px 18px; margin:10px 0; border:1px solid #ece4ff; transition:transform .2s; }
.rule:hover { transform:translateX(6px); border-color:#7c3aed; }
[data-testid="stExpander"] { background:#fff; border:1px solid #ece4ff !important; border-radius:16px !important; }

.footer { text-align:center; margin-top:40px; padding:22px 10px; color:#6b6888; font-size:.88rem; border-top:1px solid #e6dcff; line-height:1.7; }
.footer b { color:#2e1065; }

@keyframes fadeUp{from{opacity:0;transform:translateY(18px);}to{opacity:1;transform:translateY(0);}}
@keyframes pop{from{opacity:0;transform:scale(.9);}to{opacity:1;transform:scale(1);}}
@keyframes fillBar{to{width:var(--w);}}
@keyframes pulseRed{0%{box-shadow:0 0 0 0 rgba(239,68,68,.55);}70%{box-shadow:0 0 0 24px rgba(239,68,68,0);}100%{box-shadow:0 0 0 0 rgba(239,68,68,0);}}
@keyframes pulseAmber{0%{box-shadow:0 0 0 0 rgba(245,158,11,.5);}70%{box-shadow:0 0 0 22px rgba(245,158,11,0);}100%{box-shadow:0 0 0 0 rgba(245,158,11,0);}}

@media (max-width:640px){
  .hero h1{font-size:2.1rem;} .steps{grid-template-columns:1fr;} .verdict{flex-direction:column;text-align:center;}
  .announce{font-size:.78rem;}
}
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)

# Reveal intro: once per visit
first_visit = "intro_done" not in st.session_state
if first_visit:
    st.session_state["intro_done"] = True
    st.markdown(
        H("""
        <div class="intro">
          <div class="sh">🛡️</div>
          <div class="ttl">Gurdx</div>
          <div class="sub">Spot it. Stop it. Before it costs anything.</div>
          <div class="bar"><i></i></div>
        </div>
        """),
        unsafe_allow_html=True,
    )


# ====================================================================
# HELPERS: AI ANALYSIS, AUDIO TRANSCRIPTION, UPI/QR & PILLOW CARD
# ====================================================================
def analyze(text, image, output_language="English"):
    client = genai.Client(api_key=get_api_key())
    contents = [build_system_prompt(output_language)]
    if text and text.strip():
        contents.append("Message to check:\n" + text.strip())
    if image is not None:
        contents.append(image)

    last_error = None
    for model in MODELS:
        for _ in range(2):
            try:
                resp = client.models.generate_content(
                    model=model,
                    contents=contents,
                    config=types.GenerateContentConfig(response_mime_type="application/json", temperature=0.2),
                )
                raw = resp.text.strip()
                raw = re.sub(r"^```json|^```|```$", "", raw, flags=re.MULTILINE).strip()
                return json.loads(raw)
            except Exception as e:
                last_error = e
                time.sleep(1.5)
    raise last_error


def transcribe_audio(audio_bytes: bytes, mime_type: str, spoken_lang: str) -> str:
    client = genai.Client(api_key=get_api_key())
    prompt = (
        f"Transcribe this audio recording accurately. The speaker is likely speaking in {spoken_lang} "
        "(or mixed with English). Return ONLY the clean transcribed text without extra commentary."
    )
    audio_part = types.Part.from_bytes(data=audio_bytes, mime_type=mime_type or "audio/wav")
    last_error = None
    for model in MODELS:
        try:
            resp = client.models.generate_content(
                model=model,
                contents=[prompt, audio_part],
            )
            return resp.text.strip()
        except Exception as e:
            last_error = e
    raise last_error


def parse_upi_details(raw_input: str) -> dict:
    text = raw_input.strip()
    info = {"pa": "", "pn": "", "am": "", "tn": "", "flags": []}

    if "upi://" in text.lower():
        m = re.search(r"upi://pay\?[^\s\"'<>]+", text, re.IGNORECASE)
        if m:
            parsed = urllib.parse.urlparse(m.group(0))
            qs = urllib.parse.parse_qs(parsed.query)
            info["pa"] = qs.get("pa", [""])[0]
            info["pn"] = qs.get("pn", [""])[0]
            info["am"] = qs.get("am", [""])[0]
            info["tn"] = qs.get("tn", [""])[0]
    else:
        m = re.search(r"[a-zA-Z0-9.\-_]{2,}@[a-zA-Z]{2,}", text)
        if m:
            info["pa"] = m.group(0)

    combined = f"{info['pn']} {info['tn']} {text}".lower()
    if any(k in combined for k in ["refund", "cashback", "prize", "lottery", "receive", "credit"]):
        info["flags"].append(
            "Deceptive 'Refund / Receive Money' wording: Scanning a QR or approving a UPI collect request sends money OUT of your account."
        )
    if info["am"]:
        info["flags"].append(f"Pre-filled debit amount of Rs {info['am']} detected in this payment request.")
    if info["pa"] and not any(
        info["pa"].lower().endswith(h)
        for h in ["@okicici", "@oksbi", "@okhdfcbank", "@okaxis", "@ybl", "@ibl", "@axl", "@paytm"]
    ):
        info["flags"].append("Uncommon or unverified UPI handle — verify the recipient independently before paying.")
    return info


def translate_warnings(warnings: list, output_language: str) -> list:
    if not warnings or output_language == "English" or not get_api_key():
        return warnings
    try:
        client = genai.Client(api_key=get_api_key())
        resp = client.models.generate_content(
            model=MODELS[0],
            contents=f"Translate these UPI security warnings into {output_language}. Return ONLY a JSON array of strings:\n{json.dumps(warnings)}",
            config=types.GenerateContentConfig(response_mime_type="application/json", temperature=0.1),
        )
        return json.loads(resp.text.strip())
    except Exception:
        return warnings


def generate_family_shield_png(scam_type: str, red_flag: str, explanation: str) -> bytes:
    """Dynamically draw a high-contrast Family Shield Warning Card PNG via Pillow."""
    w, h = 800, 480
    img = Image.new("RGB", (w, h), color=(30, 27, 75))
    draw = ImageDraw.Draw(img)

    draw.rectangle([28, 26, w - 28, 96], fill=(220, 38, 38))
    draw.rectangle([28, 112, w - 28, 372], fill=(255, 255, 255))
    draw.rectangle([28, 388, w - 28, 454], fill=(253, 224, 71))

    try:
        font_lg = ImageFont.truetype("DejaVuSans-Bold.ttf", 26)
        font_md = ImageFont.truetype("DejaVuSans-Bold.ttf", 20)
        font_sm = ImageFont.truetype("DejaVuSans.ttf", 18)
    except Exception:
        font_lg = ImageFont.load_default()
        font_md = ImageFont.load_default()
        font_sm = ImageFont.load_default()

    def safe_txt(s: str, fallback: str) -> str:
        if any(ord(ch) > 127 for ch in s) and font_lg == ImageFont.load_default():
            return fallback
        return s

    draw.text((46, 48), "SCAM ALERT - DO NOT PAY OR SHARE OTP", fill=(255, 255, 255), font=font_lg)
    draw.text((48, 130), safe_txt(f"Scam Type: {scam_type}", "Scam Type: Suspicious Fraud Attempt"), fill=(109, 40, 217), font=font_md)
    draw.text((48, 166), safe_txt(f"Red Flag: {red_flag[:68]}", "Red Flag: Urgent money / OTP / link demand"), fill=(185, 28, 28), font=font_sm)

    clean_exp = safe_txt(
        explanation,
        "This message shows strong signs of an online scam. Do not reply, click links, or transfer money.",
    )
    words = clean_exp.split()
    lines, cur = [], ""
    for word in words:
        if len(cur) + len(word) + 1 <= 64:
            cur = (cur + " " + word).strip()
        else:
            lines.append(cur)
            cur = word
    if cur:
        lines.append(cur)

    y_pos = 210
    for line in lines[:5]:
        draw.text((48, y_pos), line, fill=(30, 27, 75), font=font_sm)
        y_pos += 29

    draw.text((46, 409), "DO NOT PAY  |  DO NOT SHARE OTP  |  CALL 1930 (GURDX)", fill=(30, 27, 75), font=font_md)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def highlight(text, flags):
    safe = html.escape(text)
    for f in flags:
        if f and f.strip():
            pat = re.compile(re.escape(html.escape(f.strip())), re.IGNORECASE)
            safe = pat.sub(lambda m: f"<mark>{m.group(0)}</mark>", safe)
    return safe.replace("\n", "<br>")


def list_html(items):
    return "<ul>" + "".join(f"<li>{html.escape(str(i))}</li>" for i in items) + "</ul>"


def set_sample(key):
    st.session_state["input_text"] = SAMPLES[key]
    st.session_state["analysis_result"] = None


def stagger_words(line1, line2):
    """Wrap each word in an indexed span for staggered entrance animation."""
    idx = 0
    out1 = []
    for word in line1.split(" "):
        out1.append(f'<span class="w" style="--i:{idx}">{html.escape(word)}</span>')
        idx += 1
    out2 = []
    for word in line2.split(" "):
        out2.append(f'<span class="w accent" style="--i:{idx}">{html.escape(word)}</span>')
        idx += 1
    return " ".join(out1) + "<br>" + " ".join(out2)


# ====================================================================
# BUTTON-TRIGGERED @st.dialog MODALS
# ====================================================================
@st.dialog("🔍 Inspect UPI / QR")
def upi_inspector_modal(prefill_text: str = "", output_language: str = "English"):
    st.write("Paste a UPI ID (`xyz@okicici`), a `upi://pay?...` link, or upload a QR screenshot to inspect who actually receives the money.")
    default_upi = prefill_text if ("@" in prefill_text or "upi://" in prefill_text.lower()) else ""
    upi_text = st.text_input("UPI ID or Payment URI", value=default_upi, placeholder="e.g. merchant.refund99@okicici or upi://pay?pa=...")
    qr_file = st.file_uploader("Upload QR screenshot (optional)", type=["png", "jpg", "jpeg", "webp"], key="upi_modal_qr")

    if st.button("🔍 Analyze UPI / QR", type="primary", use_container_width=True):
        combined_raw = upi_text.strip()
        if qr_file is not None:
            if not get_api_key():
                st.error("GEMINI_API_KEY missing for QR image vision decoding.")
                return
            with st.spinner("Decoding QR code image..."):
                try:
                    client = genai.Client(api_key=get_api_key())
                    qr_img = Image.open(qr_file)
                    resp = client.models.generate_content(
                        model=MODELS[0],
                        contents=[
                            "Decode this QR code image and extract the exact UPI URI (upi://pay?...) or UPI address (pa), payee name (pn), amount (am), and note (tn). Return plain text only.",
                            qr_img,
                        ],
                    )
                    combined_raw = (combined_raw + "\n" + resp.text.strip()).strip()
                except Exception as e:
                    st.error(f"Could not decode QR image: {e}")

        if not combined_raw:
            st.warning("Please enter a UPI ID/link or upload a QR image.")
            return

        details = parse_upi_details(combined_raw)
        c1, c2 = st.columns(2)
        c1.metric("Payee UPI Address (pa)", details["pa"] or "Not detected")
        c2.metric("Payee Name (pn)", details["pn"] or "Not specified")
        c3, c4 = st.columns(2)
        c3.metric("Amount (am)", f"₹{details['am']}" if details["am"] else "Open / Not fixed")
        c4.metric("Transaction Note (tn)", details["tn"] or "None")

        warnings = translate_warnings(details["flags"], output_language)
        if warnings:
            for w in warnings:
                st.error(f"🚨 {w}")
        else:
            st.info("ℹ️ Safety rule: Never enter your UPI PIN or scan a QR code when someone says they are SENDING you money.")


@st.dialog("📲 Share Alert to Family WhatsApp")
def family_whatsapp_modal(result: dict, output_language: str):
    scam_type = str(result.get("scam_type", "Online Scam"))
    explanation = str(result.get("explanation", ""))
    flags = result.get("red_flags") or ["Urgent money / OTP demand"]
    first_flag = str(flags[0])

    png_bytes = generate_family_shield_png(scam_type, first_flag, explanation)
    st.image(png_bytes, caption=f"Family Shield Warning Card ({output_language})", use_container_width=True)

    c1, c2 = st.columns(2)
    with c1:
        st.download_button(
            "⬇️ Download Warning Card",
            data=png_bytes,
            file_name="gurdx_family_warning.png",
            mime="image/png",
            use_container_width=True,
        )
    with c2:
        wa_text = urllib.parse.quote(
            f"🚨 *GURDX SCAM ALERT ({scam_type})*\n"
            f"{explanation}\n\n"
            f"⚠️ Red Flag: {first_flag}\n"
            f"🛡️ Do NOT pay, scan QR, or share OTP.\n"
            f"📞 Cyber Crime Helpline: 1930 | cybercrime.gov.in"
        )
        st.link_button("💬 Share on WhatsApp", f"[https://wa.me/?text=](https://wa.me/?text=){wa_text}", use_container_width=True)


@st.dialog("📄 Draft Cybercrime.gov.in Report")
def cybercrime_report_modal(raw_msg: str, result: dict):
    phones = sorted(set(re.findall(r"(?:\+91[\-\s]?)?[6-9]\d{9}", raw_msg or "")))
    upis = sorted(set(re.findall(r"[a-zA-Z0-9.\-_]{2,}@[a-zA-Z]{2,}", raw_msg or "")))
    urls = sorted(set(re.findall(r"https?://[^\s]+", raw_msg or "")))
    ist_now = datetime.now(IST).strftime("%d-%b-%Y %I:%M %p IST")

    report_text = (
        f"NATIONAL CYBER CRIME PORTAL (cybercrime.gov.in) - INCIDENT DRAFT\n"
        f"Generated via Gurdx | Timestamp: {ist_now}\n"
        f"------------------------------------------------------------\n"
        f"Suspected Fraud Type : {result.get('scam_type', 'Online Fraud')}\n"
        f"Risk Assessment      : {result.get('verdict', 'SUSPICIOUS')} ({result.get('risk_score', 0)}/100)\n"
        f"Suspect Phone(s)     : {', '.join(phones) if phones else 'None extracted'}\n"
        f"Suspect UPI ID(s)    : {', '.join(upis) if upis else 'None extracted'}\n"
        f"Suspect URL(s)       : {', '.join(urls) if urls else 'None extracted'}\n\n"
        f"Identified Warning Signs:\n"
        + "\n".join(f"  * {f}" for f in (result.get("red_flags") or ["Suspicious communication"]))
        + f"\n\nOriginal Message / Call Transcript:\n"
        f"{(raw_msg or '[Screenshot uploaded by user]').strip()}\n"
        f"------------------------------------------------------------\n"
        f"Request: Kindly investigate and block the above phone numbers, UPI IDs, and links."
    )
    st.caption("Click the copy icon in the top-right corner of the box below and paste into **cybercrime.gov.in**:")
    st.code(report_text, language=None)
    st.link_button("🌐 Open cybercrime.gov.in", "[https://cybercrime.gov.in](https://cybercrime.gov.in)", use_container_width=True)


# ====================================================================
# 1. TOP ALERT BAR & HEADER NAVIGATION
# ====================================================================
st.markdown(
    H("""
    <div class="announce"><b>ALERT</b> Police and CBI never arrest anyone over a phone or video call. "Digital arrest" is always a scam.</div>
    """),
    unsafe_allow_html=True,
)

nav_sections = ["Check a scam", "How it Works", "Scam Trends", "FAQ"]
c_brand, c_s1, c_s2, c_s3, c_s4, c_help = st.columns([1.8, 1.35, 1.3, 1.3, 0.9, 1.65], vertical_alignment="center")

with c_brand:
    st.markdown('<div class="logo"><div class="ic">🛡️</div>Gurdx</div>', unsafe_allow_html=True)

for col, sec in zip([c_s1, c_s2, c_s3, c_s4], nav_sections):
    is_act = st.session_state["active_section"] == sec
    state_cls = "active" if is_act else "inactive"
    slug = sec.lower().replace(" ", "_")
    with col:
        if st.button(sec, key=f"nav_btn_{state_cls}_{slug}", use_container_width=True):
            st.session_state["active_section"] = sec
            st.rerun()

with c_help:
    st.markdown('<a class="helpline" href="tel:1930">📞 Helpline 1930</a>', unsafe_allow_html=True)

st.markdown("<hr style='margin:6px 0 12px 0;border:none;border-top:1px solid #ede4ff;'>", unsafe_allow_html=True)

section = st.session_state["active_section"]


# ====================================================================
# SECTION 1: CHECK A SCAM
# ====================================================================
if section == "Check a scam":
    base_delay = "2.25s" if first_visit else "0.05s"
    hero_heading = stagger_words("Not sure if it's a scam?", "Check it for free.")

    st.markdown(
        H(f"""
        <div class="hero" style="--base-delay:{base_delay};">
          <span class="pill">FREE SCAM CHECK FOR INDIA</span>
          <h1>{hero_heading}</h1>
          <p>Get a quick answer in your language for any suspicious call, SMS, WhatsApp message, or UPI QR. No sign up needed.</p>
        </div>
        """),
        unsafe_allow_html=True,
    )

    with st.container(border=True):
        # Result Language Selector + Speak Message Toggle
        lang_col, speak_col = st.columns([2.4, 1.35], vertical_alignment="bottom")
        with lang_col:
            st.selectbox("🌐 Result Language", LANGUAGES, key="output_language")
        with speak_col:
            if st.button("🎙️ Speak Message", use_container_width=True):
                st.session_state["show_voice_recorder"] = not st.session_state["show_voice_recorder"]

        # Inline Voice Recorder (only shown when "Speak Message" is clicked)
        if st.session_state["show_voice_recorder"]:
            spoken_lang = st.selectbox(
                "Spoken Language",
                LANGUAGES,
                index=LANGUAGES.index(st.session_state["output_language"]),
                key="spoken_lang_select",
            )
            audio_val = st.audio_input("Record what the caller said", key="voice_audio_input")
            if audio_val is not None:
                raw_bytes = audio_val.getvalue()
                if raw_bytes and raw_bytes != st.session_state["last_audio_bytes"]:
                    if not get_api_key():
                        st.error("API key missing. Add GEMINI_API_KEY to transcribe audio.")
                    else:
                        with st.spinner("Transcribing voice message..."):
                            try:
                                transcript = transcribe_audio(raw_bytes, audio_val.type, spoken_lang)
                                st.session_state["last_audio_bytes"] = raw_bytes
                                if transcript:
                                    prev = st.session_state["input_text"].strip()
                                    st.session_state["input_text"] = (prev + "\n" + transcript).strip() if prev else transcript
                                    st.rerun()
                            except Exception as e:
                                st.error(f"Could not transcribe audio: {e}")

        text = st.text_area(
            "Message, link or what the caller said",
            key="input_text",
            height=150,
            placeholder="Paste a suspicious message here (English, Hindi, Kannada, Hinglish, etc.) or click 'Speak Message' above...",
        )

        # Screenshot uploader + Inspect UPI / QR button
        up_col, upi_col = st.columns([2.4, 1.35], vertical_alignment="center")
        with up_col:
            uploaded = st.file_uploader("📎 Attach a screenshot (optional)", type=["png", "jpg", "jpeg", "webp"])
        with upi_col:
            st.markdown("<div style='height:26px;'></div>", unsafe_allow_html=True)
            if st.button("🔍 Inspect UPI / QR", use_container_width=True):
                upi_inspector_modal(st.session_state.get("input_text", ""), st.session_state["output_language"])

        image = None
        if uploaded:
            image = Image.open(uploaded)
            st.image(image, caption="Your screenshot", use_container_width=True)

        go = st.button("🔍 Check now", type="primary", use_container_width=True)

    # One-Click Example Messages to Test Scam vs Genuine
    st.markdown('<div class="hint">👇 Not sure what to try? Click any example message below to test</div>', unsafe_allow_html=True)
    sample_items = list(SAMPLES.items())
    row1_cols = st.columns(3)
    for col, (name, _) in zip(row1_cols, sample_items[:3]):
        col.button(name, key=f"sample_btn_{name}", on_click=set_sample, args=(name,), use_container_width=True)
    row2_cols = st.columns(3)
    for col, (name, _) in zip(row2_cols, sample_items[3:]):
        col.button(name, key=f"sample_btn_{name}", on_click=set_sample, args=(name,), use_container_width=True)

    _, radar_col, _ = st.columns([1, 2, 1])
    with radar_col:
        if st.button("📊 View Trending Scams in India →", use_container_width=True):
            st.session_state["active_section"] = "Scam Trends"
            st.rerun()

    st.markdown(
        H("""
        <div class="trust">
          <span>🆓 100% free</span><span>🔓 No sign up</span><span>🔒 Nothing is stored</span><span>⚡ Result in seconds</span>
        </div>
        """),
        unsafe_allow_html=True,
    )

    # Run Scam Analysis
    if go:
        if not get_api_key():
            st.error("API key missing. Add GEMINI_API_KEY to your .env file (or Streamlit secrets).")
            st.stop()
        if not (text.strip() or image):
            st.warning("Please paste a message, click an example above, or attach a screenshot first.")
            st.stop()

        with st.status("🛡️ Gurdx is checking...", expanded=True) as status:
            st.write("🔎 Reading the message...")
            time.sleep(0.3)
            st.write("🧠 Looking for scam signals: threats, urgency, secrecy, UPI/payment requests...")
            try:
                res = analyze(text, image, st.session_state["output_language"])
                st.session_state["analysis_result"] = res
                st.session_state["checked_text"] = text
                st.session_state["show_safe_replies"] = False
                st.session_state["show_recovery_wizard"] = False
            except Exception as e:
                status.update(label="Something went wrong", state="error")
                st.error("Sorry, we could not check this right now. Please click Check now again in a few seconds.")
                st.caption(f"Details: {str(e)[:300]}")
                st.stop()
            st.write("✅ Done!")
            status.update(label="Check complete", state="complete", expanded=False)

    # Display Analysis Result
    if st.session_state["analysis_result"] is not None:
        result = st.session_state["analysis_result"]
        checked_text = st.session_state["checked_text"]

        # Mirrored Result Language selector above result card to re-render/translate
        r_lang_col, r_btn_col = st.columns([2.5, 1.3], vertical_alignment="bottom")
        with r_lang_col:
            new_res_lang = st.selectbox(
                "🌐 View / Translate Result In",
                LANGUAGES,
                index=LANGUAGES.index(st.session_state["output_language"]),
                key="result_lang_mirror",
            )
        with r_btn_col:
            if st.button("🔄 Translate Result", use_container_width=True):
                st.session_state["output_language"] = new_res_lang
                with st.spinner(f"Translating to {new_res_lang}..."):
                    st.session_state["analysis_result"] = analyze(checked_text, image, new_res_lang)
                    st.rerun()

        verdict = str(result.get("verdict", "SUSPICIOUS")).upper()
        if verdict not in ("SCAM", "SUSPICIOUS", "SAFE"):
            verdict = "SUSPICIOUS"
        try:
            risk = max(0, min(100, int(result.get("risk_score", 50))))
        except Exception:
            risk = 50

        css, icon, default_label, color = {
            "SCAM": ("v-scam", "🚨", "This is a scam", "#ef4444"),
            "SUSPICIOUS": ("v-sus", "⚠️", "Be careful: suspicious", "#f59e0b"),
            "SAFE": ("v-safe", "✅", "Looks safe", "#22c55e"),
        }[verdict]

        label = str(result.get("verdict_label") or default_label)
        scam_type = str(result.get("scam_type", "unknown"))
        pattern_badge = str(result.get("pattern_badge") or "Matches a known scam pattern reported across India")

        st.markdown(
            H(f"""
            <div class="verdict {css}">
              <div class="big">{icon}</div>
              <div><h2>{html.escape(label)}</h2><p>Type: <b>{html.escape(scam_type)}</b></p></div>
            </div>
            """),
            unsafe_allow_html=True,
        )

        if verdict in ("SCAM", "SUSPICIOUS"):
            st.markdown(f'<div class="pattern-badge">⚠️ {html.escape(pattern_badge)}</div>', unsafe_allow_html=True)

        st.markdown(
            H(f"""
            <div class="meter-wrap">
              <div class="meter-label"><span>Danger level</span><span>{risk}%</span></div>
              <div class="meter"><div class="meter-fill" style="--w:{risk}%; background:{color};"></div></div>
            </div>
            <div class="explain">💬 {html.escape(str(result.get("explanation", "")))}</div>
            """),
            unsafe_allow_html=True,
        )

        # Auto-show UPI & QR Breakdown button if UPI ID/link detected
        has_upi = bool(re.search(r"upi://|[a-zA-Z0-9.\-_]{2,}@[a-zA-Z]{2,}", checked_text)) or "upi" in scam_type.lower()
        if has_upi:
            if st.button("🔍 View UPI & QR Breakdown", use_container_width=True):
                upi_inspector_modal(checked_text, st.session_state["output_language"])

        flags = result.get("red_flags", []) or []
        if flags:
            body = highlight(checked_text, flags) if checked_text.strip() else list_html(flags)
            st.markdown(H(f"<div class='card warn d1'><h3>⚠️ Warning signs found</h3><p>{body}</p></div>"), unsafe_allow_html=True)

        steps = result.get("what_to_do", []) or []
        if steps:
            st.markdown(H(f"<div class='card good d2'><h3>✅ What to do next</h3>{list_html(steps)}</div>"), unsafe_allow_html=True)

        nevers = result.get("never_do", []) or []
        if nevers:
            st.markdown(H(f"<div class='card stop d3'><h3>❌ Never do this</h3>{list_html(nevers)}</div>"), unsafe_allow_html=True)

        # Action Bar: Safe Replies | Share Family WhatsApp | Draft Cybercrime Report
        ab1, ab2, ab3 = st.columns(3)
        with ab1:
            if st.button("💬 View Safe Replies", use_container_width=True):
                st.session_state["show_safe_replies"] = not st.session_state["show_safe_replies"]
        with ab2:
            if st.button("📲 Share Alert to Family WhatsApp", use_container_width=True):
                family_whatsapp_modal(result, st.session_state["output_language"])
        with ab3:
            if st.button("📄 Draft Cybercrime.gov.in Report", use_container_width=True):
                cybercrime_report_modal(checked_text, result)

        # Bait-Breaker Safe Replies Container
        if st.session_state["show_safe_replies"]:
            safe_replies = result.get("safe_replies") or [
                "Please send this request from your official government/company domain email rather than WhatsApp.",
                "I do not verify KYC, parcels, or payments over phone calls or links. I will check at my official branch.",
            ]
            with st.container(border=True):
                st.markdown("#### 💬 Safe Replies (Bait-Breaker Suggestions)")
                st.caption("Click the copy icon in the top-right corner of any box to reply safely without sharing personal info:")
                for idx, rep in enumerate(safe_replies, 1):
                    st.markdown(f"**Option {idx}:**")
                    st.code(str(rep), language=None)

        # Golden Hour Recovery Wizard
        if verdict in ("SCAM", "SUSPICIOUS"):
            if st.button(
                "🚨 Already Paid or Clicked? Get Immediate Help",
                key="emergency_help_btn",
                use_container_width=True,
            ):
                st.session_state["show_recovery_wizard"] = not st.session_state["show_recovery_wizard"]

            if st.session_state["show_recovery_wizard"]:
                with st.container(border=True):
                    st.markdown("### ⏱️ First 60 Minutes Action Plan")
                    t1, t2, t3 = st.tabs([
                        "💸 Money / UPI / Card Lost",
                        "📲 Suspicious .APK Installed",
                        "🔑 OTP / Details Shared",
                    ])
                    with t1:
                        st.error("Call **1930** immediately — the first 60 minutes are critical to freeze the scammer's bank account.")
                        st.link_button("📞 Call 1930 Now", "tel:1930", use_container_width=True)
                        st.checkbox("1. Dialed 1930 & registered complaint on cybercrime.gov.in", key="chk_u1")
                        st.checkbox("2. Noted 12-digit UPI UTR / Transaction ID, date, time, and recipient UPI ID", key="chk_u2")
                        st.checkbox("3. Called bank's official card/UPI block number to freeze account", key="chk_u3")
                    with t2:
                        st.warning("Complete these steps immediately to stop screen-mirroring or SMS OTP theft:")
                        st.checkbox("1. Enable Airplane Mode and turn off Wi-Fi right now", key="chk_a1")
                        st.checkbox("2. Go to Settings → Apps and uninstall the unknown .apk / screen-sharing app", key="chk_a2")
                        st.checkbox("3. Go to Settings → Accessibility & Device Admin Apps and revoke unknown permissions", key="chk_a3")
                        st.checkbox("4. Reset your UPI PIN and Net Banking password from another clean phone", key="chk_a4")
                    with t3:
                        st.warning("Lock down your SIM and banking credentials before unauthorized transactions happen:")
                        st.checkbox("1. Call your mobile operator from another phone to lock/check SIM swap status", key="chk_o1")
                        st.checkbox("2. Change Net Banking, UPI PIN, and primary email passwords immediately", key="chk_o2")
                        st.checkbox("3. Check bank statement & report any unauthorized debit at 1930", key="chk_o3")


# ====================================================================
# SECTION 2: HOW IT WORKS (With Uiverse.io sazzad-card + 5 Golden Rules)
# ====================================================================
elif section == "How it Works":
    st.markdown(
        H("""
        <div class="sec-title"><small>HOW IT WORKS</small><h2>A free scam check, whenever you need a second opinion</h2></div>
        <div class="steps">
          <div class="sazzad-card">
            <div class="sazzad-bg"></div>
            <div class="sazzad-aurora"></div>
            <div class="sazzad-content">
              <div class="n">📥</div>
              <b>1. Paste, Speak, or Upload</b>
              <p>Check SMS, WhatsApp forwards, voice recordings, or payment QR codes in English or 7 Indian languages—no sign-up needed.</p>
            </div>
          </div>
          <div class="sazzad-card">
            <div class="sazzad-bg"></div>
            <div class="sazzad-aurora"></div>
            <div class="sazzad-content">
              <div class="n">🧠</div>
              <b>2. Instant AI & UPI Check</b>
              <p>Detects fake police/CBI pressure, malicious <code>.apk</code> links, and deceptive UPI collect requests in real time.</p>
            </div>
          </div>
          <div class="sazzad-card">
            <div class="sazzad-bg"></div>
            <div class="sazzad-aurora"></div>
            <div class="sazzad-content">
              <div class="n">✅</div>
              <b>3. Act & Protect Family</b>
              <p>Generate safe reply scripts, downloadable WhatsApp warning cards for elders, and ready-to-paste <code>1930</code> / <code>cybercrime.gov.in</code> reports.</p>
            </div>
          </div>
        </div>
        """),
        unsafe_allow_html=True,
    )

    st.markdown('<div class="sec-title"><small>STAY SAFE</small><h2>5 golden rules</h2></div>', unsafe_allow_html=True)
    rules = [
        "👮 Police, CBI or courts will <strong>never</strong> arrest you on a phone or video call. \"Digital arrest\" is always a scam.",
        "🔢 Banks will <strong>never</strong> ask for your OTP, PIN, CVV or password.",
        "⏰ Scammers rush you. If someone says \"do it now\" or \"tell no one\", stop and hang up.",
        "💸 No real officer, courier or job needs you to pay money to \"clear\" something.",
        "📞 Hang up. Then call your bank or police on the <strong>official number</strong> yourself.",
    ]
    for r in rules:
        st.markdown(f"<div class='rule'>{r}</div>", unsafe_allow_html=True)

    if st.button("🔍 Check a scam now", type="primary", use_container_width=True):
        st.session_state["active_section"] = "Check a scam"
        st.rerun()


# ====================================================================
# SECTION 3: SCAM TRENDS (LIVE INDIA SCAM RADAR)
# ====================================================================
elif section == "Scam Trends":
    st.markdown(
        H("""
        <div class="sec-title">
          <small>LIVE INDIA SCAM RADAR</small>
          <h2>Trending scams across India right now</h2>
        </div>
        """),
        unsafe_allow_html=True,
    )

    categories = ["All", "Digital Arrest", "UPI & QR", "Job & Task", "Malware/APK"]
    f_cols = st.columns(len(categories))
    for col, cat in zip(f_cols, categories):
        is_sel = st.session_state["trend_category"] == cat
        label_txt = f"✓ {cat}" if is_sel else cat
        if col.button(label_txt, key=f"trend_pill_{cat}", use_container_width=True):
            st.session_state["trend_category"] = cat
            st.rerun()

    chosen = st.session_state["trend_category"]
    visible_trends = [t for t in TRENDS_DATA if chosen == "All" or t["category"] == chosen]

    for idx, item in enumerate(visible_trends):
        st.markdown(
            H(f"""
            <div class="trend-card">
              <div class="trend-top">
                <span class="trend-title">{html.escape(item['title'])}</span>
                <div>
                  <span class="trend-cat">{html.escape(item['category'])}</span>
                  <span class="trend-pill">{html.escape(item['badge'])}</span>
                </div>
              </div>
              <p class="trend-desc">{html.escape(item['desc'])}</p>
            </div>
            """),
            unsafe_allow_html=True,
        )
        if st.button("🧪 Test this example", key=f"test_example_{idx}"):
            st.session_state["input_text"] = item["sample"]
            st.session_state["analysis_result"] = None
            st.session_state["active_section"] = "Check a scam"
            st.rerun()


# ====================================================================
# SECTION 4: FAQ
# ====================================================================
elif section == "FAQ":
    st.markdown(
        H("""
        <div class="sec-title">
          <small>FREQUENTLY ASKED QUESTIONS</small>
          <h2>Everything you need to stay safe</h2>
        </div>
        """),
        unsafe_allow_html=True,
    )
    with st.expander("Can police or CBI legally arrest someone over a video call (“Digital Arrest”)?", expanded=True):
        st.write("No. Under Indian law, there is no provision for 'digital arrest'. Police, CBI, ED, Customs, and courts never conduct arrests or interrogations over WhatsApp/Skype video calls or demand money to 'clear' your name.")
    with st.expander("Do I ever need to enter my UPI PIN or scan a QR code to receive money?"):
        st.write("Never. You only enter your UPI PIN when sending money OUT of your bank account. If a buyer or customer support agent sends a QR code or collect link to 'receive' a refund, it is a scam.")
    with st.expander("What should I do in the first 60 minutes if I already transferred money?"):
        st.write("Call the National Cyber Crime Helpline **1930** immediately and report at **cybercrime.gov.in** with your 12-digit UTR number. Reporting within the golden hour allows cyber cells to place a lien on the recipient's account before funds are withdrawn.")
    with st.expander("How do I secure my phone if I accidentally installed an .apk file from WhatsApp?"):
        st.write("Immediately turn on Airplane Mode, uninstall the unknown app from Settings → Apps, check Settings → Accessibility / Device Admin Apps to revoke permissions, and reset your banking/UPI passwords from another clean device.")
    with st.expander("Are my messages or screenshots stored when I use Gurdx?"):
        st.write("No. Gurdx requires no account or login and does not store your messages, voice recordings, or screenshots. Please avoid sharing sensitive OTPs, passwords, or full card numbers.")


# ====================================================================
# FOOTER
# ====================================================================
st.markdown(
    H("""
    <div class="footer">
      <b>🛡️ Gurdx</b><br>
      Cyber Crime Helpline: <b>1930</b> &nbsp;|&nbsp; Report: <b>cybercrime.gov.in</b><br>
      AI guidance only. When in doubt, hang up and call your bank or police on the official number.<br>
      Built for PromptWars x Quad Bengaluru | Fraud Shield: Fighting AI-Powered Scams
    </div>
    """),
    unsafe_allow_html=True,
)