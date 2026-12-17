export function publicBulletin(advisories, asOf) {
  const publicationDay = new Date(asOf).toISOString().slice(0, 10);
  return advisories
    .filter(item => new Date(item.releaseAt).toISOString().slice(0, 10) <= publicationDay)
    .map(item => ({
      id: item.id,
      title: item.title,
      analystNote: item.analystNote,
    }));
}
