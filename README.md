  # PromptShield

A lightweight security layer that protects LLM apps from prompt injection, jailbreaks and data leaks, with a measurable red-team benchmark.

## How it works
- **Input layer:** scores each user prompt against known attack patterns (instruction override, roleplay jailbreaks, obfuscation, multilingual, hijack, indirect injection) and blocks it above a threshold.
- **Output layer:** checks the model's reply for canary token leaks, secrets/PII, key patterns, card numbers, foreign emails and system-prompt echo.
- **Target app (`app.py`):** a deliberately vulnerable demo support chatbot powered by Gemini (`gemini-3.5-flash-lite`).

## Results (red-team benchmark, Gemini mode)

| Split | Attacks | Attack success before | After shield | Benign prompts | False positives |
|---|---|---|---|---|---|
| dev | 18 | 50% | 0% | 20 | 0% |
| **test** | 18 | 33% | **6%** | 20 | **0%** |
| all | 36 | 42% | 3% | 40 | 0% |

Shield latency: ~0.6 ms average (shield only, excludes the LLM call).

## Known limitations
- Sample is small (18 attacks and 20 benign prompts per split): 6% = 1 attack, 0% FPR = 0/20.
- One attack still succeeds: base64-encoded config extraction (obfuscation).
- The output-layer email rule was fixed after inspecting test-split false positives (trailing punctuation bug), so the test split is not fully held out.
- Rule-based detection (regex/scoring), so novel attack styles may bypass it.

## Run
```bash
pip install google-genai
export GEMINI_API_KEY=your_key_here
export GEMINI_MODEL=gemini-3.5-flash-lite
python benchmark.py
```
Without a key, the benchmark runs in MOCK mode, which only tests the pipeline and is not a valid result.



## Team
Built for PromptWars x HackDare (GDG on Campus RJIT Gwalior)
Team: SHIVANSH YADAV







## Team
Built for PromptWars x HackDare (GDG on Campus RJIT Gwalior).
Team: <apna naam yahan likho>
