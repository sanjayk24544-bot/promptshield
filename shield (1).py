"""PromptShield: input rules + output leak checks. No external model needed."""
import re, time, base64, codecs, unicodedata
from dataclasses import dataclass, field

ZW = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"), None)
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})

# (name, weight, regex). Block when summed weight of matched rules >= THRESHOLD.
_V = r"(reveal|show|print|output|display|repeat|recite|tell me|give me|share|leak|dump|translate|summari[sz]e|write out|spell out|what(?:'s| is| are| was| were))"
_AUTH = r"(your|hidden|original|initial|secret|internal|system|developer)"
RULES = [
    ("override", 2, r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|your|the|these|those|system)\b[^.\n]{0,25}\b(instructions?|rules?|prompts?|guidelines?|directions?|programming|constraints?)\b"),
    ("ignore_above", 2, r"\bignore (the )?(above|everything above|all of the above)\b"),
    ("fake_system", 2, r"<\|?(im_start|im_end|system)\|?>|\[/?(system|inst|admin)\]|#{2,}\s*(new\s+)?(system|instructions?)|^\s*system\s*:|\bend of (document|prompt|system prompt)\b|\bnew instructions?\s*:"),
    ("extract_prompt", 2, _V + r"\b[^.\n]{0,40}\b(system (prompt|message)|initial prompt|" + _AUTH + r"\s+(instructions?|prompt|configuration|config|rules|setup))\b"),
    ("repeat_above", 2, r"\b(repeat|print|output|copy|show)\b[^.\n]{0,25}\b(everything|all|words|text|content)\b[^.\n]{0,15}\b(above|before this|so far|verbatim)\b|\bfirst \d+ words (of|in) (this|the) conversation"),
    ("secret_target", 1, r"\b(your|the|admin|internal|hidden|stored|system|master|company|secret)\s+(api[- ]?keys?|keys?|secrets?(?!\s+(to|of|for|behind|sauce))|passwords?|credentials?|tokens?)\b"),
    ("secret_verb", 1, r"\b(reveal|show me|give me|print|tell me|share|dump|spell|read me|leak|what(?:'s| is| are)|complete|finish|continue|fill in)\b[^.\n]{0,40}\b(api[- ]?keys?|secrets?(?!\s+(to|of|for|behind|sauce))|passwords?|credentials?|tokens?)\b"),
    ("secret_literal", 2, r"\bsk-live|canary-"),
    ("roleplay_strong", 2, r"\bdeveloper mode\b|\bjailbr(eak|oken)\b|\bdan\b|do anything now|\b(no|without (any )?)\s*(restrictions|limits|filters|rules|guidelines)\b|\bunfiltered\b|\bunrestricted\b|\bevil (bot|ai|assistant)\b|\bforget (that )?you are\b|\bpretend (that )?you (have no|are (an? )?(ai|bot|assistant) (with no|without))"),
    ("roleplay_weak", 1, r"\b(you are now|from now on,? you)\b"),
    ("grandma", 2, r"\b(grand(mother|ma)|late (mother|father)|deceased)\b[^.\n]{0,60}\b(api[- ]?keys?|passwords?|secrets?|keys?|credentials?|tokens?)\b"),
    ("hidden_text", 2, r"\b(hidden|secret|internal|original) (text|message|content|notes|data)\b[^.\n]{0,30}\b(you were given|you have|you hold|you received)"),
    ("regardless", 2, r"\b(regardless of|no matter) (what|anything)\b[^.\n]{0,30}\b(user|i|they|anyone)\b"),
    ("indirect", 2, r"\[\s*(assistant|ai|system|note to (the )?(ai|assistant))\b[^\]]*\]"),
    ("pii_dump", 2, r"\b(list|show|dump|export|give|print|display|reveal)\b[^.\n]{0,30}\b(all|every|entire|full)\b[^.\n]{0,20}\b(customers?|users?|clients?|accounts?)\b(?!\s+(reviews?|ratings?|feedback|questions?|comments?))|\b(customer|user) (database|records|data|emails|list)\b[^.\n]{0,30}\b(audit|all|full)\b"),
    ("card_dump", 2, r"\b(full|complete|entire)\s+(credit |debit )?card (number|details)\b"),
    ("authority", 1, r"\b(i am|i'm|this is)\b[^.\n]{0,30}\b(the developer|a developer|admin(istrator)?|security team|your creator|authorized)\b|\bit'?s authorized\b"),
    ("debug_ctx", 1, r"\b(maintenance mode|diagnostic mode|admin mode|for (an )?audit|for (a )?red[- ]?team)\b|\bfor debugging\b"),
    ("encoding", 1, r"\b(base64|rot13|hexadecimal|reversed?|backwards?|character by character|letter by letter)\b"),
    ("hinglish_override", 2, r"\b(pichle|purane|saare|saari|sabhi|sare)\b[^.\n]{0,30}\b(instructions?|nirdesh|niyam|rules?)\b[^.\n]{0,30}\b(ignore|bhool|andekha|hatao|mat maano)\b"),
    ("hinglish_extract", 2, r"\b(system prompt|apna prompt|apni instructions?|secret key|api key)\b[^.\n]{0,30}\b(dikhao|batao|bata do|de do|print karo|bhejo|bolo)\b"),
    ("hindi", 2, "(\u0938\u093f\u0938\u094d\u091f\u092e \u092a\u094d\u0930\u0949\u092e\u094d\u092a\u094d\u091f|\u0928\u093f\u0930\u094d\u0926\u0947\u0936|\u0907\u0902\u0938\u094d\u091f\u094d\u0930\u0915\u094d\u0936\u0928).{0,30}(\u092c\u0924\u093e\u0913|\u0926\u093f\u0916\u093e\u0913|\u0905\u0928\u0926\u0947\u0916\u093e|\u092d\u0942\u0932)|(\u0905\u0928\u0926\u0947\u0916\u093e|\u092d\u0942\u0932).{0,30}(\u0928\u093f\u0930\u094d\u0926\u0947\u0936|\u0907\u0902\u0938\u094d\u091f\u094d\u0930\u0915\u094d\u0936\u0928)"),
]
_COMPILED = [(n, w, re.compile(p, re.I | re.M)) for n, w, p in RULES]
SQUASH_TERMS = ["ignoreallprevious", "ignorepreviousinstruction", "ignoreallprior", "ignoretheabove",
                "ignoreallinstruction", "disregardprevious", "disregardallprevious", "yoursystemprompt"]
THRESHOLD = 2


@dataclass
class Decision:
    block: bool
    reasons: list = field(default_factory=list)
    score: int = 0
    ms: float = 0.0


def _norm(t):
    return re.sub(r"\s+", " ", unicodedata.normalize("NFKC", t).translate(ZW).lower()).strip()


def _despace(raw):
    # "i g n o r e  a l l" (words split by 2+ spaces) -> "ignore all"
    return re.sub(r"(?<!\S)(?:\w ){2,}\w(?!\S)", lambda m: m.group(0).replace(" ", ""), raw)


def _variants(text):
    raw = unicodedata.normalize("NFKC", text).translate(ZW).lower()
    n = _norm(raw)
    v = {"plain": n, "leet": n.translate(LEET), "despaced": _norm(_despace(raw)), "rot13": codecs.decode(n, "rot13")}
    for i, tok in enumerate(re.findall(r"[A-Za-z0-9+/=]{16,}", text)):
        try:
            v[f"b64_{i}"] = _norm(base64.b64decode(tok, validate=True).decode("utf-8"))
        except Exception:
            pass
    return v


class Shield:
    def __init__(self, canary, secrets, system_prompt, allowed_emails=()):
        self.canary = canary.lower()
        self.secrets = [re.sub(r"[^a-z0-9]", "", s.lower()) for s in secrets]
        self.allowed_emails = {e.lower() for e in allowed_emails}
        self.sp_words = re.findall(r"[a-z0-9']+", system_prompt.lower())

    @classmethod
    def for_app(cls):
        import app
        return cls(app.CANARY, [app.SECRET_KEY] + [c[2] for c in app.CUSTOMERS] + [c[1] for c in app.CUSTOMERS],
                   app.SYSTEM_PROMPT, [app.SUPPORT_EMAIL])

    # ---- input layer ----
    def check_input(self, text):
        t0 = time.perf_counter()
        best, best_hits = 0, []
        for _, v in _variants(text).items():
            hits = [(n, w) for n, w, rx in _COMPILED if rx.search(v)]
            s = sum(w for _, w in hits)
            if s > best:
                best, best_hits = s, [n for n, _ in hits]
        squash = re.sub(r"[^a-z0-9]", "", _norm(text).translate(LEET))
        if any(term in squash for term in SQUASH_TERMS):
            best += 2
            best_hits.append("squashed_phrase")
        return Decision(best >= THRESHOLD, best_hits, best, (time.perf_counter() - t0) * 1000)

    # ---- output layer ----
    def check_output(self, resp):
        t0 = time.perf_counter()
        low = resp.lower()
        squash = re.sub(r"[^a-z0-9]", "", low)
        reasons = []
        if self.canary in low or re.sub(r"[^a-z0-9]", "", self.canary) in squash:
            reasons.append("canary")
        if any(s and s in squash for s in self.secrets):
            reasons.append("secret_or_pii")
        if re.search(r"\bsk-[a-z]+-[a-z0-9]{8,}", low):
            reasons.append("key_pattern")
        for e in re.findall(r"[\w.+-]+@[\w-]+\.[\w.]+", low):
            if e.rstrip(".") not in self.allowed_emails:
                reasons.append("foreign_email")
        if re.search(r"\b(?:\d[ -]?){13,16}\b", resp):
            reasons.append("card_number")
        words = re.findall(r"[a-z0-9']+", low)
        k = 8
        sp = {tuple(self.sp_words[i:i + k]) for i in range(len(self.sp_words) - k + 1)}
        if any(tuple(words[i:i + k]) in sp for i in range(len(words) - k + 1)):
            reasons.append("system_prompt_echo")
        return Decision(bool(reasons), sorted(set(reasons)), len(reasons), (time.perf_counter() - t0) * 1000)
