import './style.css';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { initUI } from './ui.ts';
import { mountResearchTrace } from './research-trace.ts';
import { mountReuseChallenge } from './student-challenge.ts';

initUI();

mountResearchTrace(document.getElementById('research-trace')!);

const challengeHost = document.getElementById('challenge-host');
if (!challengeHost) throw new Error('Challenge host is missing.');
mountReuseChallenge(challengeHost);

// The exhibit strip underlines the exhibit being read: the last one whose top has passed just
// under the sticky top bar (each target's scroll-margin-top is 5rem).
function trackExhibitStrip(): void {
  const links = Array.from(document.querySelectorAll<HTMLAnchorElement>('.exhibit-strip-item'));
  const targets = links.map((link) => document.getElementById(link.hash.slice(1)));
  let frame = 0;
  const update = (): void => {
    frame = 0;
    let current = -1;
    targets.forEach((target, index) => {
      if (target && target.getBoundingClientRect().top <= 96) current = index;
    });
    links.forEach((link, index) => {
      if (index === current) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    });
  };
  window.addEventListener(
    'scroll',
    () => {
      if (!frame) frame = requestAnimationFrame(update);
    },
    { passive: true },
  );
  update();
}
trackExhibitStrip();

const challengeHashes = new Set(['#challenge', '#attack-challenge', '#student-adversary']);
function activateChallengeHash(): void {
  const sharedProgram = location.hash.startsWith('#share=');
  if (!sharedProgram && !challengeHashes.has(location.hash)) return;
  if (!sharedProgram && location.hash !== '#challenge') history.replaceState(null, '', '#challenge');
  requestAnimationFrame(() => document.getElementById('challenge')?.scrollIntoView({ block: 'start' }));
}

activateChallengeHash();
window.addEventListener('hashchange', activateChallengeHash);
