import { describe, expect, it } from 'vitest';
import { COUNTRY_COORDS, MAP_HEIGHT, MAP_WIDTH, countryOf, projectOnMap } from '../../lib/geo';

describe('countryOf', () => {
  it.each([
    ['AU', 'AU'],
    ['Perth, AU', 'AU'],
    ['Perth, Western Australia, Australia', 'AU'],
    ['Reykjavik, Iceland', 'IS'],
    ['Korea, Republic of', 'KR'],
    ['Czech Republic', 'CZ'],
    ['united states', 'US'],
    ['Somewhere', null],
    ['', null],
    [undefined, null],
  ])('%s is in %s', (place, code) => expect(countryOf(place)).toBe(code));
});

describe('projectOnMap', () => {
  it('puts every country on the picture', () => {
    for (const [lat, lon] of Object.values(COUNTRY_COORDS)) {
      const { x, y } = projectOnMap(lat, lon);
      expect(x).toBeGreaterThan(0);
      expect(x).toBeLessThan(MAP_WIDTH);
      expect(y).toBeGreaterThan(0);
      expect(y).toBeLessThan(MAP_HEIGHT);
    }
  });

  it('puts a marker on its country (Germany is drawn around 1037, 175)', () => {
    const { x, y } = projectOnMap(51.17, 10.45);
    expect(Math.abs(x - 1037)).toBeLessThan(10);
    expect(Math.abs(y - 175)).toBeLessThan(10);
  });
});
