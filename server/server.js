import express from 'express';
import OpenAI from 'openai';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const app = express();
const port = process.env.PORT || 3000;
const MODEL = process.env.OPENAI_MODEL || 'gpt-4o-mini';

app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, '..')));

const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

const responseFormat = {
  name: 'phishing_analysis',
  strict: true,
  schema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      risk_score: { type: 'integer', minimum: 0, maximum: 100 },
      risk_level: { type: 'string', enum: ['Low', 'Medium', 'High'] },
      verdict: { type: 'string' },
      recommended_action: { type: 'string' },
      teaching_point: {
        type: 'object',
        additionalProperties: false,
        properties: {
          title: { type: 'string' },
          text: { type: 'string' }
        },
        required: ['title', 'text']
      },
      red_flags: {
        type: 'array',
        minItems: 2,
        maxItems: 6,
        items: {
          type: 'object',
          additionalProperties: false,
          properties: {
            severity: { type: 'string', enum: ['low', 'medium', 'high'] },
            title: { type: 'string' },
            explanation: { type: 'string' }
          },
          required: ['severity', 'title', 'explanation']
        }
      }
    },
    required: ['risk_score', 'risk_level', 'verdict', 'recommended_action', 'teaching_point', 'red_flags']
  }
};

const systemPrompt = [
  'You are a cybersecurity analyst focused on suspicious recruiter emails, fake job offers, and phishing attempts targeting students and early-career job seekers.',
  'Analyze the pasted message conservatively and avoid certainty. The message may be legitimate, suspicious, or likely malicious.',
  'Evaluate these factors when relevant: phishing likelihood, likely scam tactics, sender/domain mismatch clues, urgency or manipulation language, suspicious payment requests, suspicious sensitive-data requests, and whether the message looks like a fake job offer.',
  'Use the full message content, including sender, subject, names, payment requests, and application flow clues if present.',
  'Write concise, plain-language results suitable for a student skimming the page during a demo.',
  'The verdict should be a short sentence that summarizes the overall risk without claiming perfect detection.',
  'The recommended_action should be practical and safe, such as verifying via the company careers page, Handshake, or a known contact channel.',
  'The teaching_point should educate the user on one phishing or job-scam concept in a calm, practical way.',
  'Each red flag should highlight one concrete clue and explain why it matters.',
  'Return only the structured result that matches the JSON schema.'
].join(' ');

function clampRiskScore(value) {
  const numeric = Number.parseInt(value, 10);
  if (Number.isNaN(numeric)) {
    return 50;
  }
  return Math.max(0, Math.min(100, numeric));
}

function normalizeRiskLevel(level, score) {
  if (level === 'Low' || level === 'Medium' || level === 'High') {
    return level;
  }
  if (score >= 70) return 'High';
  if (score >= 40) return 'Medium';
  return 'Low';
}

function normalizeRedFlags(redFlags) {
  if (!Array.isArray(redFlags)) {
    return [];
  }

  return redFlags
    .filter((flag) => flag && typeof flag === 'object')
    .map((flag) => ({
      severity: ['low', 'medium', 'high'].includes(flag.severity) ? flag.severity : 'medium',
      title: typeof flag.title === 'string' && flag.title.trim() ? flag.title.trim() : 'Suspicious signal',
      explanation:
        typeof flag.explanation === 'string' && flag.explanation.trim()
          ? flag.explanation.trim()
          : 'This message includes a clue that deserves verification before you reply.'
    }))
    .slice(0, 6);
}

function normalizeAnalysis(payload) {
  if (!payload || typeof payload !== 'object') {
    throw new Error('Model returned an invalid analysis payload.');
  }

  const risk_score = clampRiskScore(payload.risk_score);
  const red_flags = normalizeRedFlags(payload.red_flags);

  return {
    risk_score,
    risk_level: normalizeRiskLevel(payload.risk_level, risk_score),
    verdict:
      typeof payload.verdict === 'string' && payload.verdict.trim()
        ? payload.verdict.trim()
        : 'This message shows a mix of signals and should be verified before you trust it.',
    recommended_action:
      typeof payload.recommended_action === 'string' && payload.recommended_action.trim()
        ? payload.recommended_action.trim()
        : 'Do not use links or phone numbers in the message. Verify the opportunity through the employer site or Handshake first.',
    teaching_point: {
      title:
        typeof payload.teaching_point?.title === 'string' && payload.teaching_point.title.trim()
          ? payload.teaching_point.title.trim()
          : 'Verify outside the email',
      text:
        typeof payload.teaching_point?.text === 'string' && payload.teaching_point.text.trim()
          ? payload.teaching_point.text.trim()
          : 'A polished email can still be fake, so use a trusted website or known contact path before sharing information.'
    },
    red_flags:
      red_flags.length > 0
        ? red_flags
        : [
            {
              severity: 'medium',
              title: 'Limited evidence',
              explanation: 'The message does not show many concrete scam signals, but it still deserves independent verification.'
            }
          ]
  };
}

app.post('/api/analyze', async (req, res) => {
  try {
    const { emailText } = req.body || {};
    if (!process.env.OPENAI_API_KEY) {
      return res.status(500).json({ error: 'Missing OPENAI_API_KEY in environment.' });
    }
    if (!emailText || typeof emailText !== 'string' || !emailText.trim()) {
      return res.status(400).json({ error: 'emailText is required.' });
    }

    const response = await client.responses.create({
      model: MODEL,
      input: [
        {
          role: 'system',
          content: [
            {
              type: 'input_text',
              text: systemPrompt
            }
          ]
        },
        {
          role: 'user',
          content: [
            {
              type: 'input_text',
              text: `Analyze this suspicious email or recruiter message:\n\n${emailText}`
            }
          ]
        }
      ],
      text: {
        format: {
          type: 'json_schema',
          ...responseFormat
        }
      }
    });

    if (!response.output_text) {
      throw new Error('The analysis service returned an empty response.');
    }

    const payload = JSON.parse(response.output_text);
    res.json(normalizeAnalysis(payload));
  } catch (error) {
    console.error('Analysis failed:', error);
    res.status(500).json({
      error:
        error?.message ||
        'The analysis service is temporarily unavailable. You can still review the message using the local fallback.'
    });
  }
});

app.listen(port, () => {
  console.log(`Resume Phishing Detector running on http://localhost:${port}`);
});
