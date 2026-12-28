# CyberGuard | AI-Enhanced Cybersecurity Assessment Platform

CyberGuard is a modern, privacy-first cybersecurity platform that evaluates everyday digital security postures. Users analyze passwords, URLs, and pasted emails, with all vector results combined into a single weighted score with explainable risk levels and prioritized recommendations.

The platform also includes an interactive in-browser **Crypto & Hash Lab** powered by the W3C Web Crypto API, an **ML Model Lab** visualizing model cross-validation benchmarks and ROC curves, and a **Login Anomaly Detector** flagging credential stuffing and impossible travel.

---

## Tech Stack

- **Framework**: React 18 + Vite (TypeScript)
- **Styling**: Tailwind CSS + Custom Cybersecurity theme (Cyan `#06b6d4`, Emerald `#10b981`, Dark slate `#090d16`)
- **Routing**: React Router DOM v6
- **Data Visualizations**: Recharts
- **Icons**: Lucide React
- **Cryptography**: Native Web Crypto API (SubtleCrypto) + client-side algorithms
- **Unit Testing**: Vitest

---

## Security & Privacy by Design

1. **Client-Side Only Execution**:
   - **Passwords**: Evaluated strictly in-memory. Raw passwords are never transmitted or persisted. Entropy, character pools, and offline cracking estimations are calculated locally.
   - **Emails**: Multi-pattern scanning runs locally via Aho-Corasick/Trie keyword algorithms. Phrases are tokenized and rendered as safe React elements (no `dangerouslySetInnerHTML`).
   - **URLs**: Analyzed purely as string objects. No outbound HTTP requests, pings, or DNS resolutions are initiated against candidate targets.

---

## Swappable API Adapter Architecture

`src/api/client.ts` serves as an adapter between the local browser mock layer and a real FastAPI backend:

### Mock vs. Real Switch
The adapter reads `VITE_USE_MOCK` from your `.env` configuration:
- `VITE_USE_MOCK=true` (Default): Routes calls to `src/api/mock/*` with realistic 300ms–700ms synthetic delays to demonstrate loading states and skeletons.
- `VITE_USE_MOCK=false`: Dispatches standard `fetch` requests with Bearer tokens to `VITE_API_BASE_URL` (e.g. `http://localhost:8000`).

### Endpoint Contract (FastAPI Specification)

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/auth/register` | Register new user account (`email`, `password`, `name`) |
| `POST` | `/auth/login` | Authenticate user credentials, returns JWT token & profile |
| `GET` | `/auth/me` | Fetch active user session profile |
| `POST` | `/analyze/password` | Receive password metrics and return ML resistance verdict |
| `POST` | `/analyze/url` | Submit URL string and retrieve ML phishing probability |
| `POST` | `/analyze/email` | Submit email text and retrieve NLP classification signals |
| `POST` | `/risk/assess` | Submit vector scores & weights to compute composite risk |
| `GET` | `/risk/history` | Retrieve historical assessments audit trail |
| `GET` | `/ml/metrics/{module}` | Retrieve model comparison tables, ROC curve, and confusion matrix |
| `POST` | `/crypto/{operation}` | Execute cryptographic tasks (`hash`, `hmac`, `aes-encrypt`, etc.) |
| `GET` | `/anomaly/events` | Retrieve login telemetry and anomaly flags |

---

## Quickstart & Setup

### 1. Installation
```bash
cd cyberguard-frontend
npm install
```

### 2. Configure Environment Variables
Copy `.env.example` to `.env`:
```env
VITE_USE_MOCK=true
VITE_API_BASE_URL=http://localhost:8000
```

### 3. Run Development Server
```bash
npm run dev
```
Open [http://localhost:5173](http://localhost:5173) in your browser.

### 4. 1-Click Demo Login
On the login screen, click **"Launch Demo Analyst Account"** to immediately sign in as **Alex Rivera** (Senior Cyber Analyst) with pre-seeded assessment history and anomaly telemetry.

---

## Running Automated Tests

Run the Vitest test suite for core `lib/` algorithms:
```bash
npm run test:run
```

The test suite validates:
- Shannon Entropy & password complexity scoring (`entropy.test.ts`)
- Levenshtein edit distance & homoglyph typosquatting detection (`levenshtein.test.ts`)
- Multi-pattern email keyword threat scanning & AST segmentation (`keywordScan.test.ts`)
- Weighted composite risk calculation & recommendation priority (`riskEngine.test.ts`)

---

## Production Build

To compile and verify the production bundle:
```bash
npm run build
```
The output will be placed in the `dist/` directory, ready for deployment.
