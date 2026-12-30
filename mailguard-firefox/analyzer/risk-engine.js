/**
 * Risk scoring engine.
 *
 * Score model (all numbers configurable in config.js / user settings):
 *
 *   effective_i = weight_i x confidence_i x sensitivity
 *   score       = 100 x (1 - PRODUCT(1 - effective_i/100))        "noisy-OR"
 *
 * Why noisy-OR instead of a sum: independent weak signals add up, but the
 * score saturates smoothly below 100 and one weak signal can never dominate.
 * On top of that:
 *   - correlation indicators ("combo.*") reward signals that agree across
 *     families (e.g. credential language + deceptive link);
 *   - a CONTENT-ONLY CAP prevents pure keyword matches from ever reaching
 *     HIGH/CRITICAL without sender, link, attachment, authentication or
 *     intelligence evidence;
 *   - FLOORS guarantee a minimum score for near-certain indicators
 *     (confirmed malicious URL, double-extension executable, ...).
 */

import {
  INDICATORS, SENSITIVITY, FLOORS, ACTIONS, LEVEL_ACTIONS, ACTION_PRIORITY,
  classify, resolveWeights, severityFromPoints,
} from './config.js';
import { safeText } from './sanitize.js';

const clamp01 = (n) => Math.min(1, Math.max(0, Number.isFinite(n) ? n : 0));

function weightedPoints(def, weight, confidence, sens) {
  const factor = def.category === 'intel' ? 1 : sens.multiplier;
  return Math.min(97, weight * confidence * factor);
}

/**
 * @param {{id:string, confidence?:number, evidence?:string[]}[]} raw
 * @param {{weights?:object, sensitivity?:'low'|'balanced'|'high', disabled?:string[]}} opts
 */
export function computeRisk(raw, opts = {}) {
  const sens = SENSITIVITY[opts.sensitivity] || SENSITIVITY.balanced;
  const weights = resolveWeights(opts.weights);
  const disabled = new Set(opts.disabled || []);

  /* ---- 1. base findings ---- */
  const findings = [];
  const seen = new Set();
  for (const ind of raw || []) {
    const def = INDICATORS[ind.id];
    if (!def || def.groups || def.special || disabled.has(ind.id) || seen.has(ind.id)) continue;
    seen.add(ind.id);
    const confidence = clamp01(ind.confidence ?? 1);
    const weight = weights[ind.id];
    const points = weightedPoints(def, weight, confidence, sens);
    if (points <= 0 || confidence <= 0) continue;
    findings.push({
      id: ind.id, category: def.category, title: def.title, explanation: def.explain,
      weight, confidence: Math.round(confidence * 100) / 100, points: Math.round(points * 10) / 10,
      evidence: (ind.evidence || []).slice(0, 6).map((e) => safeText(e, 260)),
      actions: def.actions || [],
      // exact matched phrases (content findings only) - used to highlight the evidence in the open email
      marks: Array.isArray(ind.marks) ? ind.marks.slice(0, 6).map((m) => safeText(m, 80)).filter((m) => m.length >= 3) : [],
    });
  }
  const byId = new Map(findings.map((f) => [f.id, f]));

  /* ---- 2. correlation indicators ---- */
  for (const [id, def] of Object.entries(INDICATORS)) {
    if (def.category !== 'correlation' || disabled.has(id)) continue;
    const weight = weights[id];
    if (weight <= 0) continue;
    let conf = 0;
    let evidence = [];
    if (def.special === 'multi-layer') {
      const families = ['sender', 'url', 'content', 'attachment', 'auth'];
      const strong = families.filter((fam) => findings.some((f) => f.category === fam && f.points >= 8));
      if (strong.length < 3) continue;
      conf = 1;
      evidence = [`Signals found in: ${strong.join(', ')}`];
    } else {
      const picks = [];
      let ok = true;
      for (const group of def.groups) {
        const best = group.map((gid) => byId.get(gid)).filter((f) => f && f.confidence >= 0.4 && f.points >= 3)
          .sort((a, b) => b.points - a.points)[0];
        if (!best) { ok = false; break; }
        picks.push(best);
      }
      if (!ok) continue;
      conf = picks.reduce((s, p) => s + p.confidence, 0) / picks.length;
      evidence = picks.map((p) => `${p.title}`);
    }
    const points = weightedPoints(def, weight, conf, sens);
    findings.push({
      id, category: 'correlation', title: def.title, explanation: def.explain, weight,
      confidence: Math.round(conf * 100) / 100, points: Math.round(points * 10) / 10,
      evidence, actions: def.actions || [],
    });
  }

  /* ---- 3. noisy-OR combination ---- */
  let survival = 1;
  for (const f of findings) survival *= 1 - Math.min(0.97, f.points / 100);
  let score = 100 * (1 - survival);
  const notes = [];

  /* ---- 4. content-only cap ---- */
  const structural = findings.some((f) => !['content', 'correlation'].includes(f.category) && f.points >= 15);
  const contentOnly = findings.length > 0 && !structural;
  let capped = false;
  if (contentOnly && score > sens.contentOnlyCap) {
    score = sens.contentOnlyCap;
    capped = true;
    notes.push(`Hanya ditemukan tanda dari isi tulisan. Tanpa dukungan bukti dari pengirim, tautan, lampiran, autentikasi, atau intelijen, skor dibatasi paling tinggi ${sens.contentOnlyCap}.`);
  }

  /* ---- 5. floors ---- */
  let floorId = null;
  for (const f of findings) {
    const floor = FLOORS[f.id];
    if (floor && f.confidence >= floor.minConfidence && f.weight > 0 && score < floor.score) {
      score = floor.score;
      floorId = f.id;
    }
  }
  if (floorId) notes.push(`Skor minimum diterapkan karena: ${INDICATORS[floorId].title}.`);

  score = Math.max(0, Math.min(100, Math.round(score)));
  const level = classify(score);
  findings.sort((a, b) => b.points - a.points);
  for (const f of findings) f.severity = severityFromPoints(f.points);

  return {
    score, level: level.key, label: level.label, findings, notes,
    flags: { contentOnlyCapped: capped, floorId },
  };
}

const LEVEL_ID = { LOW: 'RENDAH', MODERATE: 'SEDANG', HIGH: 'TINGGI', CRITICAL: 'KRITIS' };

/** Plain-language explanation of the verdict. */
export function explainRisk(result, ctx = {}) {
  const { score, level, findings, notes } = result;
  const top = findings.filter((f) => f.points >= 6).slice(0, 3);
  const parts = [];
  if (!findings.length) {
    parts.push('Pemeriksaan lokal tidak menemukan tanda phishing.');
  } else if (!top.length) {
    parts.push(`Hanya ditemukan ${findings.length} tanda ringan; tidak ada yang berarti jika berdiri sendiri.`);
  } else {
    parts.push(`Email ini mendapat skor ${score}/100 (${LEVEL_ID[level] || level}) terutama karena: ${top.map((f) => f.title.toLowerCase()).join('; ')}.`);
  }
  const families = new Set(findings.filter((f) => f.points >= 8 && f.category !== 'correlation').map((f) => f.category));
  if (families.size >= 3) parts.push('Beberapa kelompok tanda yang independen sepakat, sehingga penilaian ini lebih bisa diandalkan.');
  parts.push(...notes);
  if (ctx.authPassed) parts.push('Catatan: SPF/DKIM/DMARC "lolos" hanya membuktikan sebuah domain terautentikasi, bukan jaminan email ini aman.');
  if (!ctx.headersAvailable) parts.push('Header pesan belum tersedia, jadi pemeriksaan autentikasi (SPF/DKIM/DMARC) belum ikut dinilai.');
  if (!ctx.intelUsed) parts.push('Pengecekan intelijen ancaman tidak dipakai; ini analisis heuristik lokal tanpa internet.');
  if (level === 'LOW') parts.push('Skor rendah bukan jaminan aman. Heuristik bisa melewatkan serangan baru.');
  return parts.join(' ');
}

/** Ordered, de-duplicated recommendations for the verdict. */
export function buildRecommendations(result) {
  const tags = new Map();
  result.findings.filter((f) => f.points >= 8).forEach((f, i) => {
    for (const t of f.actions || []) if (!tags.has(t)) tags.set(t, i);
  });
  const ordered = [...tags.keys()].sort((a, b) => ACTION_PRIORITY.indexOf(a) - ACTION_PRIORITY.indexOf(b));
  const out = [...(LEVEL_ACTIONS[result.level] || [])];
  const limit = result.level === 'LOW' ? 0 : 6;
  for (const t of ordered) {
    if (out.length >= limit + (LEVEL_ACTIONS[result.level] || []).length) break;
    if (ACTIONS[t]) out.push(ACTIONS[t]);
  }
  if (['HIGH', 'CRITICAL'].includes(result.level) && !out.includes(ACTIONS.report)) out.push(ACTIONS.report);
  return [...new Set(out)];
}
