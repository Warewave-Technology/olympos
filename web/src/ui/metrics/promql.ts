// A small hand-written PromQL highlighter (SPEC §23.6): tokens only, no parser. Strings, numbers, durations,
// functions, aggregation keywords, label names in selectors, operators and comments each get a class.

export type TokenKind = 'string' | 'number' | 'duration' | 'function' | 'keyword' | 'label' | 'metric' | 'operator' | 'punct' | 'comment' | 'space' | 'text';
export interface Token {
  kind: TokenKind;
  text: string;
}

const KEYWORDS = new Set(['by', 'without', 'on', 'ignoring', 'group_left', 'group_right', 'bool', 'offset', 'and', 'or', 'unless', 'atan2', 'start', 'end']);
const FUNCTIONS = new Set([
  'abs', 'absent', 'absent_over_time', 'avg', 'avg_over_time', 'bottomk', 'ceil', 'changes', 'clamp', 'clamp_max', 'clamp_min', 'count',
  'count_over_time', 'count_values', 'day_of_month', 'day_of_week', 'day_of_year', 'days_in_month', 'delta', 'deriv', 'exp', 'floor', 'group',
  'histogram_avg', 'histogram_count', 'histogram_fraction', 'histogram_quantile', 'histogram_sum', 'holt_winters', 'hour', 'idelta', 'increase',
  'irate', 'label_join', 'label_replace', 'last_over_time', 'limitk', 'limit_ratio', 'ln', 'log10', 'log2', 'max', 'max_over_time', 'min',
  'min_over_time', 'minute', 'month', 'predict_linear', 'present_over_time', 'quantile', 'quantile_over_time', 'rate', 'resets', 'round', 'scalar',
  'sgn', 'sort', 'sort_by_label', 'sort_by_label_desc', 'sort_desc', 'sqrt', 'stddev', 'stddev_over_time', 'stdvar', 'stdvar_over_time', 'sum',
  'sum_over_time', 'time', 'timestamp', 'topk', 'vector', 'year',
]);

/** Splits a query into tokens; joining their text gives the query back. */
export function tokenize(q: string): Token[] {
  const out: Token[] = [];
  let i = 0;
  let depth = 0; // inside { }: identifiers are label names
  const push = (kind: TokenKind, text: string) => out.push({ kind, text });
  while (i < q.length) {
    const c = q[i];
    const rest = q.slice(i);
    let m: RegExpExecArray | null;
    if (/\s/.test(c)) {
      m = /^\s+/.exec(rest)!;
      push('space', m[0]);
    } else if (c === '#') {
      m = /^#[^\n]*/.exec(rest)!;
      push('comment', m[0]);
    } else if (c === '"' || c === "'" || c === '`') {
      let j = i + 1;
      while (j < q.length && q[j] !== c) j += q[j] === '\\' && c !== '`' ? 2 : 1;
      push('string', q.slice(i, Math.min(j + 1, q.length)));
      m = { 0: q.slice(i, Math.min(j + 1, q.length)) } as unknown as RegExpExecArray;
    } else if ((m = /^\d+(ms|s|m|h|d|w|y)(\d+(ms|s|m|h|d|w|y))*/.exec(rest)) && (out.at(-1)?.text === '[' || out.at(-1)?.text === ':' || /offset\s*$/.test(q.slice(0, i)))) {
      push('duration', m[0]);
    } else if ((m = /^(0x[0-9a-fA-F]+|\d+(\.\d+)?([eE][+-]?\d+)?|\.\d+|NaN|Inf)/.exec(rest))) {
      push('number', m[0]);
    } else if ((m = /^[a-zA-Z_:][a-zA-Z0-9_:]*/.exec(rest))) {
      const w = m[0];
      if (depth > 0) push('label', w);
      else if (KEYWORDS.has(w.toLowerCase())) push('keyword', w);
      else if (FUNCTIONS.has(w) && /^\s*\(/.test(q.slice(i + w.length))) push('function', w);
      else if (out.length && out[out.length - 1].kind !== 'space' && out[out.length - 1].text === '(' && /^\s*[,)]/.test(q.slice(i + w.length)) && out.length >= 2 && ['keyword'].includes(out[out.length - 2]?.kind)) push('label', w);
      else push('metric', w);
    } else if ((m = /^(==|!=|=~|!~|>=|<=|[-+*/%^<>=])/.exec(rest))) {
      push('operator', m[0]);
    } else {
      if (c === '{') depth++;
      if (c === '}') depth = Math.max(0, depth - 1);
      push('punct', c);
      m = { 0: c } as unknown as RegExpExecArray;
    }
    i += m[0].length;
  }
  // Names in "by (a, b)" and "on (a)" are labels.
  for (let k = 0; k < out.length; k++) {
    if (out[k].kind !== 'keyword' || !['by', 'without', 'on', 'ignoring', 'group_left', 'group_right'].includes(out[k].text.toLowerCase())) continue;
    let j = k + 1;
    while (j < out.length && out[j].kind === 'space') j++;
    if (out[j]?.text !== '(') continue;
    for (j++; j < out.length && out[j].text !== ')'; j++) if (out[j].kind === 'metric') out[j] = { kind: 'label', text: out[j].text };
  }
  return out;
}
