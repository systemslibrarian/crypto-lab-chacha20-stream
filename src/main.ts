import './style.css';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { initUI } from './ui.ts';
import { mountResearchTrace } from './research-trace.ts';
import { mountReuseChallenge } from './student-challenge.ts';
import { readingSectionMarkup } from './reading';

initUI();

mountResearchTrace(document.getElementById('research-trace')!);

const challengeHost = document.getElementById('challenge-host');
if (!challengeHost) throw new Error('Challenge host is missing.');
mountReuseChallenge(challengeHost);

const reading = document.getElementById('lecture-reading');
if (!reading) throw new Error('Further reading host is missing.');
reading.innerHTML = readingSectionMarkup();

const challengeHashes = new Set(['#challenge', '#attack-challenge', '#student-adversary']);
function activateChallengeHash(): void {
  const sharedProgram = location.hash.startsWith('#share=');
  if (!sharedProgram && !challengeHashes.has(location.hash)) return;
  if (!sharedProgram && location.hash !== '#challenge') history.replaceState(null, '', '#challenge');
  requestAnimationFrame(() => document.getElementById('challenge')?.scrollIntoView({ block: 'start' }));
}

activateChallengeHash();
window.addEventListener('hashchange', activateChallengeHash);
