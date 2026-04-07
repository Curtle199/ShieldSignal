# Resume Phishing Detector

Resume Phishing Detector is a lightweight AI-powered web app that helps students and early-career job seekers review suspicious recruiter and job-offer emails before they respond.

Users can paste an email and get a fast, structured assessment of:
- phishing likelihood
- likely scam tactics
- suspicious sender or domain clues
- urgency or manipulation language
- risky payment or sensitive-data requests
- safe next steps

The app is designed to be simple to demo, practical to understand, and careful about uncertainty. It does not claim perfect detection. Instead, it helps users slow down, spot red flags, and verify opportunities safely.

## Why This Project

Job scams often target students with messages that look polished, urgent, and financially appealing. This project focuses on a real campus safety problem: fake recruiter emails, fake job offers, and phishing attempts that try to collect money, banking details, IDs, or personal information.

## What It Does

- Single-page frontend with a clean student-focused UI
- Express backend that calls the OpenAI Responses API
- Structured JSON output for reliable rendering
- Clear display of score, risk level, verdict, red flags, teaching point, and recommended action
- Graceful local fallback mode when the API is unavailable
- Built-in demo samples for legit-looking, borderline, and obvious scam messages

## Tech Stack

- HTML/CSS/JavaScript
- Node.js + Express
- OpenAI Responses API

## Local Setup

1. Open a terminal in:
   `C:\Users\Curtl\Desktop\projects\cyber-phish-detector\ShieldSignal\server`
2. Install dependencies:
   `npm install`
3. Set your API key.

Windows Command Prompt:
```bat
set OPENAI_API_KEY=your_key_here
```

Windows PowerShell:
```powershell
$env:OPENAI_API_KEY="your_key_here"
```

4. Start the server:
   `npm start`
5. Open:
   [http://localhost:3000/resume-phishing-detector.html](http://localhost:3000/resume-phishing-detector.html)

## How Analysis Works

The frontend sends the pasted message to `POST /api/analyze`.

The backend uses the OpenAI Responses API with strict structured output and returns:
- `risk_score`
- `risk_level`
- `verdict`
- `recommended_action`
- `teaching_point`
- `red_flags`

The frontend renders that structured result directly into the UI.

If the API is unavailable, the app automatically switches to a local fallback mode so the product remains demoable.

## Safety Notes

- This tool is an assistant, not a guarantee of legitimacy or fraud.
- Users should independently verify employers through official company websites, trusted job platforms, or known contacts.
- If an API key is exposed during testing or screen sharing, revoke it immediately and generate a new one.

## Demo Tips

- Use the built-in `Legit demo`, `Borderline demo`, and `Scam demo` buttons for quick comparisons.
- When the API is working, the UI shows `Live AI`.
- When the backend or API is unavailable, the UI shows `Demo fallback`.
