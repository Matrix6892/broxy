# Broxy Backlog (vNext Ideas)

## 1. Adaptive Typo & Voice-Phonetic Normalization Dictionary (Opt-In)

**Motivation:**
Users interacting via voice dictation or fast typing frequently produce phonetic transcriptions or recurring typos of technical acronyms and domain terms (for example, typing Cyrillic `"пэдээф"` instead of `"PDF"`, or dictated phonetic spellings of `"LLM"`, `"JSON"`, `"SSH"`, `"SQL"`). Normalizing these locally before sending to the LLM both reduces token consumption (6 Cyrillic letters -> 3 ASCII letters) and improves semantic clarity.

**Design Constraints (Non-Negotiable):**
- **Interactive consent before rewriting:** Never silently alter user text on guessed typos without prior approval. Candidate mappings should be proposed to the user (e.g., `broxy dict suggest` / interactive confirmation prompt) and only active once explicitly accepted into the user's local dictionary in `broxy.toml`.
- **Zero meaning distortion:** Must never rewrite code blocks, quoted literals, file paths, or domain-specific identifiers where the original spelling is intentional.
- **Privacy alignment:** All dictionary matching and normalization runs 100% locally in RAM before outbound redaction, reducing user stylistic fingerprinting (characteristic typos) as a side benefit without dropping any meaningful information.
- **Target placement:** Experimental module (`exp-normalizer`, default OFF, Cargo feature gated) once core stability and user workflow UX are validated.
