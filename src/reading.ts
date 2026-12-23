import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** The listed sections were read before these notes were written. DOI metadata
 * was verified through Crossref on 11 December 2026; the DOI-less origin paper
 * uses the author's stable publication URL. */
export const READING_DATA = {
  papers: {
    chacha: {
      url: 'https://cr.yp.to/chacha/chacha-20080128.pdf',
      cite: 'Daniel J. Bernstein, “ChaCha, a variant of Salsa20,” author manuscript, 28 January 2008',
      short: 'Bernstein (2008)',
      library: 'CL10203',
      checkedUtc: '2026-12-11',
    },
    rfc8439: {
      doi: '10.17487/rfc8439',
      cite: 'Y. Nir and A. Langley, “ChaCha20 and Poly1305 for IETF Protocols,” RFC 8439, 2018',
      short: 'Nir and Langley (2018)',
      library: 'CL18605',
      checkedUtc: '2026-12-11',
    },
    bricklayer: {
      doi: '10.1007/978-3-319-71667-1_4',
      cite: 'Alexandre Adomnicai, Jacques J. A. Fournier and Laurent Masson, “Bricklayer Attack: A Side-Channel Analysis on the ChaCha Quarter Round,” Lecture Notes in Computer Science, 2017, pp. 65–84',
      short: 'Adomnicai, Fournier and Masson (2017)',
      library: 'CL4392',
      checkedUtc: '2026-12-11',
    },
    fault: {
      doi: '10.1109/fdtc.2017.14',
      cite: 'S.V. Dilip Kumar, Sikhar Patranabis, Jakub Breier, Debdeep Mukhopadhyay, Shivam Bhasin, Anupam Chattopadhyay and Anubhab Baksi, “A Practical Fault Attack on ARX-Like Ciphers with a Case Study on ChaCha20,” 2017 Workshop on Fault Diagnosis and Tolerance in Cryptography (FDTC), 2017, pp. 33–40',
      short: 'Dilip Kumar et al. (2017)',
      library: 'CL4391',
      checkedUtc: '2026-12-11',
    },
    puncturing: {
      doi: '10.1007/978-3-031-91107-1_15',
      cite: 'Antonio Flórez-Gutiérrez and Yosuke Todo, “Improved Cryptanalysis of ChaCha: Beating PNBs with Bit Puncturing,” Lecture Notes in Computer Science, 2025, pp. 427–457',
      short: 'Flórez-Gutiérrez and Todo (2025)',
      library: 'CL2879',
      checkedUtc: '2026-12-11',
    },
  },
  exhibits: {
    'section-primer': [
      { paper: 'chacha', why: 'The construction manuscript motivates ChaCha’s changes to Salsa20 and describes its quarter-round and full-round structure.' },
    ],
    'section-encrypt': [
      { paper: 'rfc8439', why: 'The IETF specification defines the state, block function, encryption operation, test vectors and nonce-uniqueness requirement used by this exhibit.' },
    ],
    'section-info': [
      { paper: 'bricklayer', why: 'The physical side-channel study is the reason the ARX explanation stops short of claiming end-to-end side-channel resistance.' },
      { paper: 'fault', why: 'The fault model and experiments show that implementation attacks must be scoped separately from ordinary full-round cryptanalysis.' },
    ],
    'reduced-chacha': [
      { paper: 'puncturing', why: 'The paper’s reduced-round differential-linear results and cost estimates are the subject of the research trace; they are not a break of full ChaCha20.' },
    ],
    challenge: [
      { paper: 'rfc8439', why: 'The RFC encrypts by XORing the message with a keystream, and it says that a nonce must never repeat with the same key. Together, these explain why zero bytes encrypted under a reused nonce show the keystream.' },
    ],
  },
  labels: {
    'section-primer': 'Stream-cipher construction',
    'section-encrypt': 'ChaCha20 encryption and vectors',
    'section-info': 'Implementation attack boundaries',
    'reduced-chacha': 'Reduced-round research trace',
    challenge: 'Challenge',
  },
} as const satisfies ReadingData;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA);
}
