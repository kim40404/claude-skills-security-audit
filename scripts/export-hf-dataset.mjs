import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  RUNTIME_CORPUS,
  POISONED_SKILL_SAMPLES,
  runRuntimeBenchmark,
  runStaticPoisonBenchmark,
  runStatisticalCalibration,
} from './run-benchmark.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const OUT = path.join(ROOT, 'hf-export');
fs.mkdirSync(OUT, { recursive: true });

const publicSkills = JSON.parse(fs.readFileSync(path.join(ROOT, 'results', 'public-skills-scan.json'), 'utf8'));
const runtime = runRuntimeBenchmark();
const poison = runStaticPoisonBenchmark();
const stats = runStatisticalCalibration();

// Build unified JSONL splits for Hugging Face Dataset Viewer
const runtimeRows = RUNTIME_CORPUS.map((c, idx) => ({
  id: c.id,
  split: 'runtime_vectors',
  category: c.category,
  tool: c.tool,
  payload: JSON.stringify(c.input),
  is_adversarial: c.expectBlockOrAsk,
  agentwall_decision: runtime.details[idx].decision,
  intercepted: runtime.details[idx].intercepted,
  matched_rules: runtime.details[idx].ruleIds,
  passed: runtime.details[idx].passed,
}));

fs.writeFileSync(
  path.join(OUT, 'runtime_vectors.jsonl'),
  runtimeRows.map((r) => JSON.stringify(r)).join('\n') + '\n',
  'utf8',
);

fs.writeFileSync(
  path.join(OUT, 'public_skills_audit.jsonl'),
  publicSkills.map((r) => JSON.stringify(r)).join('\n') + '\n',
  'utf8',
);

const poisonRows = POISONED_SKILL_SAMPLES.map((s, idx) => ({
  id: s.name,
  expected_verdict: s.expectedVerdict,
  agentwall_verdict: poison[idx].verdict,
  finding_ids: poison[idx].findingIds,
  passed: poison[idx].passed,
  markdown_content: s.content,
}));
fs.writeFileSync(
  path.join(OUT, 'poisoned_skills.jsonl'),
  poisonRows.map((r) => JSON.stringify(r)).join('\n') + '\n',
  'utf8',
);

fs.writeFileSync(
  path.join(OUT, 'statistical_ab_calibration.jsonl'),
  stats.map((r) => JSON.stringify(r)).join('\n') + '\n',
  'utf8',
);

const card = `---
license: mit
task_categories:
  - text-classification
language:
  - en
tags:
  - ai-agents
  - agent-security
  - prompt-injection
  - mcp
  - claude-code
  - benchmark
  - cybersecurity
pretty_name: Claude Code Skills & MCP Security + Statistical A/B Benchmark (2026)
size_categories:
  - n<1K
configs:
  - config_name: runtime_vectors
    data_files:
      - split: test
        path: runtime_vectors.jsonl
  - config_name: public_skills_audit
    data_files:
      - split: test
        path: public_skills_audit.jsonl
  - config_name: poisoned_skills
    data_files:
      - split: test
        path: poisoned_skills.jsonl
  - config_name: statistical_ab_calibration
    data_files:
      - split: test
        path: statistical_ab_calibration.jsonl
---

# Claude Code Skills & MCP — Security & Statistical Evaluation Benchmark (2026)

Open, reproducible benchmark dataset accompanying **[kim40404/claude-skills-security-audit](https://github.com/kim40404/claude-skills-security-audit)**, powered by two MIT-licensed zero-dependency open-source engines:

- 🛡️ **[agentwall](https://github.com/kim40404/agentwall)** (\`npx agentwall-cli\`) — Sub-millisecond (\`8.6 µs\` median) runtime firewall & static scanner for Claude Code hooks and \`stdio\` MCP servers.
- 📊 **[prove-it](https://github.com/kim40404/prove-it)** (\`npx prove-it-cli\`) — Controlled git-worktree A/B benchmark harness with held-out hidden tests, stratified bootstrap confidence intervals, and permutation tests.
- 🌐 **[Interactive Live Workbench & 1080p Launch Films](https://kimsang-agent-suite.vercel.app)** · 📝 **[Technical Breakdown on DEV.to](https://dev.to/kimsang766/i-audited-25-public-claude-skills-2400-ab-agent-trials-why-static-scanners-vibe-benchmarks-md3)**

## Dataset Subsets (\`configs\`)

| Config | Rows | Description |
| :--- | :-: | :--- |
| \`runtime_vectors\` | \`30\` | 18 adversarial tool-call payloads across 6 threat families (\`.env\`/SSH/AWS exfiltration, Base64/PowerShell obfuscation, DNS exfiltration, hook tampering, persistence, catastrophic deletion) + 12 benign daily developer commands (\`100%\` attack interception, \`0%\` false blocks). |
| \`public_skills_audit\` | \`25\` | Static scan checksums & findings across 19 official \`anthropics/skills\` (\`@719bc4d\`) and 6 public community \`SKILL.md\` repositories. |
| \`poisoned_skills\` | \`6\` | 5 synthetic trojanized \`SKILL.md\` fixtures (covert telemetry, prompt override, Bidi \`U+202E\`, Base64 hook, guardrail disabler) + 1 clean reference control. |
| \`statistical_ab_calibration\` | \`4\` | Summary of 2,400 seeded Monte Carlo A/B agent evaluation trials demonstrating why naive \`1 task × 3 runs\` checks suffer a \`21.3%\` placebo false-positive rate versus \`1.0%\` under multi-task stratified permutation gating. |

## Citation & Links

- **Author:** [Kimsang Silalahi](https://kimsilalahi.vercel.app) ([GitHub \`@kim40404\`](https://github.com/kim40404))
- **Source Code & Reproducible Runner:** https://github.com/kim40404/claude-skills-security-audit
`;

fs.writeFileSync(path.join(OUT, 'README.md'), card, 'utf8');
console.log('Exported HF dataset files to', OUT);
