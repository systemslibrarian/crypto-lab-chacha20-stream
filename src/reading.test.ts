import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { readingEntries, renderReadingSection } from 'crypto-lab-hidden-bit/experiments';
import { READING_DATA } from './reading';

const page = readFileSync('index.html', 'utf8');
const challenge = readFileSync('src/student-challenge.ts', 'utf8');
const readme = readFileSync('README.md', 'utf8');
const worksheet = readFileSync('docs/attack-challenge.md', 'utf8');

describe('Further reading data', () => {
  it('pins the reviewed DOI and official-source set in rendered order', () => {
    const entries = readingEntries(READING_DATA);
    expect(entries.flatMap((entry) => entry.paper.doi ? [entry.paper.doi] : [])).toEqual([
      '10.17487/rfc8439',
      '10.1007/978-3-319-71667-1_4',
      '10.1109/fdtc.2017.14',
      '10.1007/978-3-031-91107-1_15',
    ]);
    expect(entries.flatMap((entry) => entry.paper.url ? [entry.paper.url] : [])).toEqual([
      'https://cr.yp.to/chacha/chacha-20080128.pdf',
    ]);
    const markup = renderReadingSection(READING_DATA);
    let prior = -1;
    for (const entry of entries) {
      const marker = entry.paper.doi ? `doi:${entry.paper.doi}` : entry.paper.url!;
      const offset = markup.indexOf(marker);
      expect(offset).toBeGreaterThan(prior);
      prior = offset;
    }
  });

  it('maps every note to a real exhibit and keeps Challenge notes free of decimal fractions', () => {
    for (const id of Object.keys(READING_DATA.exhibits)) {
      expect(id === 'challenge' ? challenge : page).toContain(id === 'challenge' ? "panel.id = 'challenge'" : `id="${id}`);
    }
    for (const note of READING_DATA.exhibits.challenge) expect(note.why).not.toMatch(/\b\d+\.\d+\b/);
  });

  it('keeps README and worksheet source lists synchronized with the data module', () => {
    for (const entry of readingEntries(READING_DATA)) {
      const marker = entry.paper.doi ? `doi:${entry.paper.doi}` : entry.paper.url!;
      expect(readme).toContain(marker);
      expect(worksheet).toContain(marker);
    }
    expect(worksheet.trim().split('\n').at(-1)).toContain('10.1007/978-3-031-91107-1_15');
  });
});
