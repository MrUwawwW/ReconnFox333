'use strict';

const c = require('./colors');
const { version } = require('../package.json');

const GLYPHS = {
  R: ['##### ', '#   # ', '##### ', '#  #  ', '#   # '],
  E: ['#####', '#    ', '#### ', '#    ', '#####'],
  C: [' ####', '#    ', '#    ', '#    ', ' ####'],
  O: [' ### ', '#   #', '#   #', '#   #', ' ### '],
  N: ['#   #', '##  #', '# # #', '#  ##', '#   #'],
  F: ['#####', '#    ', '#### ', '#    ', '#    '],
  X: ['#   #', ' # # ', '  #  ', ' # # ', '#   #'],
  3: ['#### ', '   # ', ' ### ', '   # ', '#### '],
};

function renderWord(word) {
  const rows = ['', '', '', '', ''];
  for (const ch of word.toUpperCase()) {
    const glyph = GLYPHS[ch];
    if (!glyph) {
      for (let i = 0; i < 5; i += 1) rows[i] += '  ';
      continue;
    }
    for (let i = 0; i < 5; i += 1) {
      rows[i] += glyph[i] + ' ';
    }
  }
  return rows;
}

function renderBanner() {
  const top = renderWord('RECONN');
  const bottom = renderWord('FOX333');
  const lines = [];
  lines.push('');
  for (const row of top) lines.push('  ' + c.orangeBold(row.replace(/\s+$/, '')));
  for (const row of bottom) lines.push('  ' + c.amber(row.replace(/\s+$/, '')));
  lines.push('');
  lines.push(
    '  ' + c.orange('==') + ' ' + c.bold('Recon Assessment Suite') + '  ' + c.dim('v' + version)
  );
  lines.push(
    '  ' +
      c.dim(
        'subfinder | assetfinder | httpx | katana | gau | waybackurls | dirsearch | grep_sensitive | export_txt'
      )
  );
  lines.push('  ' + c.dimOrange('-'.repeat(76)));
  return lines.join('\n');
}

function renderStageBanner(index, total, name, description) {
  const badge = c.bgOrange(c.black(` ${String(index).padStart(2, '0')}/${String(total).padStart(2, '0')} `));
  const title = c.orangeBold(name);
  const desc = description ? c.dim(' - ' + description) : '';
  const rule = c.dimOrange('-'.repeat(40));
  return `\n${badge} ${title}${desc}\n   ${rule}`;
}

module.exports = { renderBanner, renderStageBanner };
