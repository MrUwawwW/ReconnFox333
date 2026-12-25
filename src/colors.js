'use strict';

const enabled = Boolean(
  process.stdout &&
    process.stdout.isTTY &&
    !process.env.NO_COLOR &&
    process.env.TERM !== 'dumb'
);

function wrap(open, close) {
  return (text) => (enabled ? `\x1b[${open}m${text}\x1b[${close}m` : String(text));
}

const c = {
  enabled,
  reset: (s) => String(s),
  bold: wrap('1', '22'),
  dim: wrap('2', '22'),
  italic: wrap('3', '23'),
  underline: wrap('4', '24'),
  black: wrap('30', '39'),
  red: wrap('31', '39'),
  green: wrap('32', '39'),
  yellow: wrap('33', '39'),
  blue: wrap('34', '39'),
  magenta: wrap('35', '39'),
  cyan: wrap('36', '39'),
  white: wrap('37', '39'),
  gray: wrap('90', '39'),
  orange: wrap('38;2;255;122;0', '39'),
  orangeBold: (s) => (enabled ? `\x1b[1m\x1b[38;2;255;122;0m${s}\x1b[22m\x1b[39m` : String(s)),
  amber: wrap('38;2;255;176;64', '39'),
  dimOrange: wrap('38;2;170;90;20', '39'),
  bgOrange: wrap('48;2;255;122;0', '49'),
};

module.exports = c;
