/** Step 0-4 of the sequential blue scale (class pim-seq-N) for a count. */
export function sequentialStep(count: number): 0 | 1 | 2 | 3 | 4 {
  if (count <= 0) return 0;
  if (count <= 1) return 1;
  if (count <= 3) return 2;
  if (count <= 5) return 3;
  return 4;
}

/** Ticks from 0 to a round maximum, at most `maxTicks` intervals. */
export function niceTicks(max: number, maxTicks = 4): number[] {
  let step = 1;
  for (let magnitude = 1; Math.ceil(max / step) > maxTicks; magnitude *= 10) {
    step = [1, 2, 5].map((s) => s * magnitude).find((s) => Math.ceil(max / s) <= maxTicks) ?? magnitude * 10;
  }
  const top = Math.max(step, Math.ceil(max / step) * step);
  const ticks: number[] = [];
  for (let v = 0; v <= top; v += step) ticks.push(v);
  return ticks;
}
