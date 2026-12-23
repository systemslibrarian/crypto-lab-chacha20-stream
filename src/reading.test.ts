import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { EXHIBIT_NOTES, READING_LIST } from './reading';

const page = readFileSync('index.html', 'utf8');
const challenge = readFileSync('src/student-challenge.ts', 'utf8');
const readme = readFileSync('README.md', 'utf8');
const worksheet = readFileSync('docs/attack-challenge.md', 'utf8');
const generatedSection = page.slice(
  page.indexOf('<!-- BEGIN GENERATED FURTHER READING -->'),
  page.indexOf('<!-- END GENERATED FURTHER READING -->'),
);
const markerOf = (record: (typeof READING_LIST)[number]): string => record.doi ? `doi:${record.doi}` : record.officialSource!;

/** The exhibits each note speaks about: the label that opens its sentence in the note, and the
 * id of that exhibit on the page. */
const EXHIBITS: Readonly<Record<string, string>> = {
  'Stream-cipher construction': 'section-primer',
  'ChaCha20 encryption and vectors': 'section-encrypt',
  'Nonce-reuse attack demo': 'section-nonce-reuse',
  'Implementation attack boundaries': 'section-info',
  'Reduced-round research trace': 'reduced-chacha',
  Challenge: 'challenge',
};

describe('Further reading data', () => {
  it('pins the reviewed DOI and official-source set in rendered order', () => {
    expect(READING_LIST.flatMap((record) => record.doi ? [record.doi] : [])).toEqual([
      '10.17487/rfc8439',
      '10.1145/1180405.1180435',
      '10.1145/3133956.3134027',
      '10.1007/978-3-319-71667-1_4',
      '10.1109/fdtc.2017.14',
      '10.1007/978-3-540-71039-4_30',
      '10.1007/978-3-031-91107-1_15',
    ]);
    expect(READING_LIST.flatMap((record) => record.officialSource ? [record.officialSource] : [])).toEqual([
      'https://cr.yp.to/chacha/chacha-20080128.pdf',
    ]);
    expect(generatedSection).toContain('<section id="further-reading"');
    let prior = -1;
    for (const record of READING_LIST) {
      const offset = generatedSection.indexOf(markerOf(record));
      expect(offset).toBeGreaterThan(prior);
      prior = offset;
    }
  });

  it('maps every note to a real exhibit and keeps Challenge notes free of decimal fractions', () => {
    for (const record of READING_LIST) {
      for (const label of record.label.split(', ')) {
        const id = EXHIBITS[label];
        expect(id, label).toBeTruthy();
        expect(record.note).toContain(`${label}: `);
        expect(id === 'challenge' ? challenge : page).toContain(id === 'challenge' ? "panel.id = 'challenge'" : `id="${id}"`);
      }
    }
    for (const entry of EXHIBIT_NOTES.challenge) {
      expect(entry.why).not.toMatch(/\b\d+\.\d+\b/);
      // The Challenge card's sentence is the one that closes that source's Further reading note.
      expect(READING_LIST.find((record) => record.doi === entry.paper)?.note.endsWith(`Challenge: ${entry.why}`)).toBe(true);
    }
  });

  it('keeps README and worksheet source lists synchronized with the data', () => {
    for (const record of READING_LIST) {
      expect(readme).toContain(markerOf(record));
      expect(worksheet).toContain(markerOf(record));
    }
    expect(worksheet.trim().split('\n').at(-1)).toContain('10.1007/978-3-031-91107-1_15');
  });
});
