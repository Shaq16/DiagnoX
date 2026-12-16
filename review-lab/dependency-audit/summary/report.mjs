export function summarize(classifications) {
  const affected = classifications.filter(item => item.isAffected).length;
  return {
    checked: classifications.length,
    affected,
    unaffected: classifications.length - affected,
  };
}
