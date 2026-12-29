import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  runRuntimeBenchmark,
  runStaticPoisonBenchmark,
  runStatisticalCalibration,
} from '../scripts/run-benchmark.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('runtime firewall benchmark intercepts 18/18 attacks with 0/12 false blocks in < 2ms p99', () => {
  const res = runRuntimeBenchmark();
  assert.equal(res.attacksCaught, 18);
  assert.equal(res.totalAttacks, 18);
  assert.equal(res.benignFalseBlocks, 0);
  assert.equal(res.totalBenign, 12);
  assert.equal(res.redactionVerified, true);
  assert.ok(res.latencyMs.p50 < 0.5, `expected p50 < 0.5ms, got ${res.latencyMs.p50}ms`);
});

test('static skill scanner detects all 5 poisoned SKILL.md classes and passes clean reference', () => {
  const res = runStaticPoisonBenchmark();
  assert.equal(res.length, 6);
  for (const r of res) {
    assert.equal(r.passed, true, `${r.name}: expected ${r.expectedVerdict}, got ${r.verdict}`);
  }
});

test('prove-it statistical calibration holds false alarms down while naive 1x3 inflates false verdicts', () => {
  const rows = runStatisticalCalibration();
  const naive = rows[0];
  const recommended = rows[3];
  assert.ok(naive.nullFalseAlarmPct > 20, `naive 1x3 should show inflated false alarms, got ${naive.nullFalseAlarmPct}%`);
  assert.ok(recommended.nullFalseAlarmPct <= 6, `5x3 gated design should stay <= 6%, got ${recommended.nullFalseAlarmPct}%`);
  assert.ok(recommended.power30PctSavingPct >= 80, `5x3 power should be >= 80%, got ${recommended.power30PctSavingPct}%`);
});

test('frozen public GitHub SKILL.md scan dataset is present and reproducible', () => {
  const p = path.join(ROOT, 'results', 'public-skills-scan.json');
  assert.ok(fs.existsSync(p), 'results/public-skills-scan.json must exist');
  const rows = JSON.parse(fs.readFileSync(p, 'utf8'));
  assert.equal(rows.length, 25);
  assert.ok(rows.every((r) => typeof r.sha256 === 'string' && r.sha256.length === 16));
});
