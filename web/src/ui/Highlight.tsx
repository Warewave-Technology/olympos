/** Text with the first word of the query marked (search results). */
export function Highlight({ text, q }: { text: string; q: string }) {
  const w = q.trim().toLowerCase().split(/\s+/).filter(Boolean)[0];
  if (!w) return <>{text}</>;
  const i = text.toLowerCase().indexOf(w);
  if (i < 0) return <>{text}</>;
  return (
    <>
      {text.slice(0, i)}
      <mark className="hl">{text.slice(i, i + w.length)}</mark>
      {text.slice(i + w.length)}
    </>
  );
}
