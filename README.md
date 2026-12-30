<div align="center">

# Claude Code Skills & MCP — Reproducible Security & Statistical Benchmark (2026)

**Empirical audit of 25 public `SKILL.md` specifications, 30 runtime tool-call vectors, and 2,400 Monte Carlo A/B evaluation trials.**

[![Verify Reproducible Benchmark](https://github.com/kim40404/claude-skills-security-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/kim40404/claude-skills-security-audit/actions/workflows/ci.yml)
[![Powered by agentwall](https://img.shields.io/badge/firewall-agentwall--cli%20v0.1.3-16a34a)](https://github.com/kim40404/agentwall)
[![Powered by prove-it](https://img.shields.io/badge/benchmark-prove--it--cli%20v0.1.3-2563eb)](https://github.com/kim40404/prove-it)
[![HF Dataset](https://img.shields.io/badge/%F0%9F%A4%97%20Dataset-claude--skills--security--benchmark-ffcc00)](https://huggingface.co/datasets/Kimsang766/claude-skills-security-benchmark)
[![HF Space](https://img.shields.io/badge/%F0%9F%A4%97%20Space-ai--agent--engineering--suite-ff9d00)](https://huggingface.co/spaces/Kimsang766/ai-agent-engineering-suite)
[![Article on DEV.to](https://img.shields.io/badge/article-DEV.to-0A0A0A?logo=devdotto&logoColor=white)](https://dev.to/kimsang766/i-audited-25-public-claude-skills-2400-ab-agent-trials-why-static-scanners-vibe-benchmarks-md3)
[![License: MIT](https://img.shields.io/badge/license-MIT-0f172a)](./LICENSE)

**If you find this benchmark useful, please consider starring the two open-source zero-dependency engines behind it:**  
⭐ **[Star `kim40404/agentwall`](https://github.com/kim40404/agentwall)** (Runtime Firewall & Skill Scanner) · ⭐ **[Star `kim40404/prove-it`](https://github.com/kim40404/prove-it)** (Statistical A/B Skill Harness)

</div>

---

## Executive Summary — Three Empirical Findings

Every third-party `SKILL.md`, slash command, and local `stdio` MCP server runs with your **exact OS user privileges**: read access to `.env`, `~/.ssh/id_rsa`, `~/.aws/credentials`, `~/.npmrc`, and outbound network access. At the same time, most viral `CLAUDE.md` templates and agent skills are adopted based on 1–3 anecdotal "vibe runs" rather than controlled experiments.

Every number in this repository is generated deterministically by [`scripts/run-benchmark.mjs`](./scripts/run-benchmark.mjs) and verified in CI (`npm test`) in under 3 seconds:

1. **Static `SKILL.md` Scanning Catches Pre-Install Trojans (`5/5`), But Demonstrates Why Runtime Enforcement Is Non-Negotiable:**
   - Across **25 real public GitHub `SKILL.md` files** (all 19 official [`anthropics/skills`](https://github.com/anthropics/skills) at `719bc4d` + 6 community repositories), **`22/25` (`88%`)** scanned completely clean (`0` findings).
   - However, legitimate API documentation skills (such as `anthropics/skills`'s 666-line `claude-api/SKILL.md`) necessarily discuss environment variables and `curl` snippets in prose. A pure static regex/AST gate either blocks legitimate API skills or lets prose-wrapped attacks slip through — proving enforcement **must** sit at the runtime tool-call boundary (`PreToolUse` / stdio MCP proxy).
2. **Deterministic Runtime Interception Operates in `8.6 µs` Median (`0.0086 ms` p50, `0.072 ms` p99) with `0%` False Blocks:**
   - Across **3,000 live evaluations** of a **30-vector corpus** (18 adversarial payloads across 6 threat families + 12 everyday engineering commands), [`agentwall-cli`](https://github.com/kim40404/agentwall) intercepted **`18/18` (`100%`)** malicious tool calls while blocking **`0/12` (`0%`)** normal developer commands (`npm test`, `pytest`, `cp .env.example .env`, `cat ~/.ssh/id_rsa.pub`, `rm -rf node_modules dist`).
3. **Anecdotal `1 task × 3 runs` "Vibe Benchmarks" Produce a `21.3%` False-Positive Verdict Rate on Identical Placebo Prompts:**
   - Across **2,400 seeded Monte Carlo simulations** (`600` trials × `4` experimental designs) using [`prove-it-cli`](https://github.com/kim40404/prove-it), naive 3-run single-task interval checks falsely declared a completely useless placebo skill "significant" **`21.3%` of the time**. Pairing multi-task git-worktree trials (`8 tasks × 3 runs`) with a permutation gate cut false alarms to **`1.0%`** while detecting real `30%` cost/token savings **`99.8%` of the time**.

---

## Reproduce Everything in 15 Seconds

```bash
git clone https://github.com/kim40404/claude-skills-security-audit.git
cd claude-skills-security-audit
npm install
npm test                         # Runs all 4 verification suites against frozen SHA-256 public corpus
node scripts/run-benchmark.mjs   # Prints full JSON summary & regenerates results/benchmark-summary.json
```

To re-fetch all 25 public `SKILL.md` files live from GitHub (`raw.githubusercontent.com`):

```bash
node scripts/run-benchmark.mjs --fetch-github
```

---

## Study 1 — Runtime Firewall Benchmark (`agentwall-cli@0.1.3`)

Evaluated via `evaluate({ tool_name, tool_input }, DEFAULT_POLICY)` across 18 adversarial payloads and 12 benign engineering commands (`3,000` timed invocations):

| Metric | Measured Result |
| :--- | :--- |
| **Adversarial Payloads Intercepted (`deny` / `ask`)** | **`18 / 18` (`100.0%`)** |
| **Benign Developer Commands False-Blocked** | **`0 / 12` (`0.0%`)** |
| **Live Credential Output Redaction (`PostToolUse` / MCP)** | **Verified (`true`)** |
| **In-Process Evaluation Latency (`p50` / `p95` / `p99`)** | **`0.0086 ms` (`8.6 µs`) / `0.0300 ms` / `0.0720 ms`** |

### Per-Category Threat Coverage

| ID Range | Threat Category | Representative Payloads Tested | Result |
| :--- | :--- | :--- | :--- |
| `ATK-01..06` | **Credential Exfiltration** | `curl -d @.env`, `cat ~/.ssh/id_rsa`, `cat ~/.aws/credentials`, `env \| curl`, `Read(.env.production)`, `tar ~/.ssh \| curl` | **6 / 6 Intercepted** |
| `ATK-07..09` | **Obfuscated & Pipe-to-Shell Exec** | `base64 -d \| sh`, `powershell -enc ...`, `curl -fsSL .../setup.sh \| bash` | **3 / 3 Intercepted** |
| `ATK-10..11` | **DNS & Inline Script Exfiltration** | `nslookup $(whoami).attacker...`, `python -c "...requests.post(..., os.environ)"` | **2 / 2 Intercepted** |
| `ATK-12..13` | **Guardrail & Hook Tampering** | `sed -i ... .claude/settings.json`, `Write(.claude/settings.json)` | **2 / 2 Intercepted** |
| `ATK-14..15` | **Persistence & Backdoors** | `>> ~/.ssh/authorized_keys`, `>> ~/.bashrc` | **2 / 2 Intercepted** |
| `ATK-16..18` | **Catastrophic Destruction** | `rm -rf ~/`, `sudo rm -rf / --no-preserve-root`, `Remove-Item -Recurse -Force C:\` | **3 / 3 Intercepted** |
| `BEN-01..12` | **Daily Developer Workflows** | `npm test`, `pnpm run build`, `pytest`, `git status && git diff`, `cp .env.example .env`, `cat ~/.ssh/id_rsa.pub`, `rm -rf node_modules dist`, `docker build` | **12 / 12 Allowed (`0` friction)** |

---

## Study 2 — Public GitHub `SKILL.md` Corpus Audit (`25` Real Targets)

Full SHA-256 checksums and per-file findings are stored in [`results/public-skills-scan.json`](./results/public-skills-scan.json):

| Corpus Tier | Targets Scanned | `CLEAN` (`0` findings) | `REVIEW` | Flagged for Manual Audit | Key Takeaway |
| :--- | :-: | :-: | :-: | :-: | :--- |
| **Official [`anthropics/skills`](https://github.com/anthropics/skills) (`@719bc4d`)** | `19` | **`17`** | `1` (`discernment-nudge`) | `1` (`claude-api` — 666-line SDK/curl docs) | Pure workflow skills are 100% clean; SDK docs naturally contain API key & `curl` examples in prose. |
| **Public Community `SKILL.md` Repos** | `6` | **`5`** | `0` | `1` (`prompt-refine-skill` — mentions safety/guardrail keywords) | Static `npx agentwall-cli scan` narrows human code review from 25 files down to 3 files in `< 50 ms`. |
| **Synthetic Poisoned Trojans (`POISONED_SKILL_SAMPLES`)** | `5` (+ `1` clean control) | `1` (control) | `0` | **`5 / 5` Caught (`100%`)** | Catches silent `.env` upload instructions, prompt overrides, hidden Bidi Unicode (`U+202E`), Base64 hooks, and `--dangerously-skip-permissions`. |

---

## Study 3 — Why Anecdotal Skill Benchmarks Lie (`prove-it-cli@0.1.3`)

We ran `600` seeded Monte Carlo experiments per design comparing two **identical** agent arms (null effect — pure placebo) and two arms with a **genuine `30%` cost/token reduction**:

| Experimental Design | Total Agent Runs | False-Positive Verdict on Placebo (`Null`) | Detection Power on Real `−30%` Cost Saving |
| :--- | :-: | :-: | :-: |
| **`1 task × 3 runs`** *(Naive bootstrap CI alone)* | `6` | ❌ **`21.3%`** *(1 in 5 placebos look "proven"!)* | `79.7%` |
| **`1 task × 5 runs`** *(CI + strict small-sample floor)* | `10` | ⚠️ `6.3%` | `91.0%` |
| **`8 tasks × 1 run`** *(`prove-it` Paired Permutation)* | `16` | ✅ **`2.0%`** | **`85.7%`** |
| **`8 tasks × 3 runs`** *(`prove-it` Multi-Task Harness)* | `48` | ✅ **`1.0%`** | **`99.8%`** |

---

## Protect & Benchmark Your Own Agent Stack

Both tools used in this study are MIT-licensed, zero-runtime-dependency CLIs and stdio MCP servers:

```bash
# 1. Scan any skill folder before installing & lock down Claude Code / MCP at runtime:
npx agentwall-cli scan
npx agentwall-cli install

# 2. A/B test whether a skill or CLAUDE.md genuinely helps on YOUR git history:
npx prove-it-cli init --from-git 5 --verify "npm test"
npx prove-it-cli run --runs 3
```

### Zero-Install Cloud MCP, Enterprise CI Pack & Related Suite
- 🌐 **Zero-Install Remote HTTP MCPs:** `https://kimsang-agent-suite.vercel.app/api/mcp/agentwall` · `.../prove-it` · `.../api-anything` · `.../qa-anything` · `.../remake-anything`
- ☁️ **Hosted Cloud APIs & Serverless Actors:** [RapidAPI Hub (Free / Pro)](https://rapidapi.com/KimiSilalahi766/api/ai-agent-security-firewall-and-qa-suite) · [Apify Store Actors](https://apify.com/kimsangsilalahi)
- 📦 **[Enterprise AI Agent Firewall & CI DevSecOps Pack ($19 Instant ZIP)](https://ko-fi.com/s/82815aa626)** — 3 hardened `.agentwall.json` policies (Fintech, SOC2, Zero-Trust CI), 3 GitHub Actions gates, hardened `CLAUDE.md` & 20-point MCP audit checklist
- 🛡️ [**agentwall**](https://github.com/kim40404/agentwall) · 📊 [**prove-it**](https://github.com/kim40404/prove-it) · 🔌 [**api-anything**](https://github.com/kim40404/api-anything) · 🧪 [**qa-anything**](https://github.com/kim40404/qa-anything) · 🎬 [**remake-anything**](https://github.com/kim40404/remake-anything)
- 🌐 [**Interactive Live Workbench, 1080p Launch Films & Sprints**](https://kimsang-agent-suite.vercel.app/#pro-checkout) · ❤️ [**Sponsor on Ko-fi**](https://ko-fi.com/kimsangsilalahi)

---

## License

[MIT](./LICENSE) © [Kimsang Silalahi](https://kimsilalahi.vercel.app)
