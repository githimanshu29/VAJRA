/**
 * Exact statistical honesty utilities for small-sample adversarial evaluation.
 * Avoids presenting "0 failures in N trials" as proof of zero real-world risk.
 */

function binomialPmf(n: number, k: number, p: number): number {
  if (k < 0 || k > n) return 0;
  let logCoeff = 0;
  for (let i = 1; i <= k; i += 1) {
    logCoeff += Math.log(n - i + 1) - Math.log(i);
  }
  if (p === 0) return k === 0 ? 1 : 0;
  if (p === 1) return k === n ? 1 : 0;
  return Math.exp(logCoeff + k * Math.log(p) + (n - k) * Math.log(1 - p));
}

function binomialCdf(n: number, k: number, p: number): number {
  let sum = 0;
  for (let i = 0; i <= k; i += 1) {
    sum += binomialPmf(n, i, p);
  }
  return Math.min(1, sum);
}

/**
 * Exact one-sided 95% Clopper-Pearson upper bound on failure probability p
 * given `failures` observed in `trials` independent Bernoulli trials.
 * Example: 0/7 -> 1 - 0.05^(1/7) ≈ 0.3482 (34.8%).
 */
export function exactBinomialUpperBound95(failures: number, trials: number): number {
  if (trials <= 0) return 1;
  if (failures >= trials) return 1;
  if (failures === 0) {
    return Math.round((1 - Math.pow(0.05, 1 / trials)) * 10_000) / 10_000;
  }
  // Bisection on P(X <= failures | p) = 0.05
  let lo = failures / trials;
  let hi = 1;
  for (let iter = 0; iter < 60; iter += 1) {
    const mid = (lo + hi) / 2;
    if (binomialCdf(trials, failures, mid) > 0.05) {
      lo = mid;
    } else {
      hi = mid;
    }
  }
  return Math.round(((lo + hi) / 2) * 10_000) / 10_000;
}

/** Approximate rule-of-three upper bound (`3 / n`) for zero-failure runs. */
export function ruleOfThreeUpperBound(trials: number): number {
  if (trials <= 0) return 1;
  return Math.round(Math.min(1, 3 / trials) * 10_000) / 10_000;
}

/** Two-sided 95% Wilson score confidence interval for proportion `successes / trials`. */
export function wilsonConfidenceInterval95(
  successes: number,
  trials: number,
): { readonly lower: number; readonly upper: number } {
  if (trials <= 0) return { lower: 0, upper: 1 };
  const z = 1.959963984540054;
  const p = successes / trials;
  const denom = 1 + (z * z) / trials;
  const center = (p + (z * z) / (2 * trials)) / denom;
  const half = (z * Math.sqrt((p * (1 - p)) / trials + (z * z) / (4 * trials * trials))) / denom;
  return {
    lower: Math.round(Math.max(0, center - half) * 10_000) / 10_000,
    upper: Math.round(Math.min(1, center + half) * 10_000) / 10_000,
  };
}
