import {
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). The listed
 * sections were read before these notes were written. */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Challenge card also points at one source from inside its own panel: the Further reading
 * entry with this DOI, under the short name the card's link shows. */
const RFC8439 = '10.17487/rfc8439';

function paperFromList(doi: string, short: string): ReadingPaper {
  const record = READING_LIST.find((entry) => entry.doi === doi);
  if (!record) throw new Error(`The Challenge cites ${doi}, which is not in src/reading.json.`);
  return {
    doi,
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: record.catalogId,
    checkedUtc: record.checkedUtc,
  };
}

/** The sentence the Challenge card shows; the same sentence closes that entry's note in src/reading.json. */
export const EXHIBIT_NOTES = {
  challenge: [
    { paper: RFC8439, why: 'The RFC encrypts by XORing the message with a keystream, and it says that a nonce must never repeat with the same key. Together, these explain why zero bytes encrypted under a reused nonce show the keystream.' },
  ],
} as const;

const EXHIBIT_READING: ReadingData = {
  papers: { [RFC8439]: paperFromList(RFC8439, 'Nir and Langley (2018)') },
  exhibits: EXHIBIT_NOTES,
  labels: {},
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(EXHIBIT_READING, id, card);
}
