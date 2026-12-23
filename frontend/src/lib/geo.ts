/**
 * Shared geographic constants used by GeoMapTab and ReportTab.
 */

export const GEO_EVENT_TYPES = ['GEOINFO', 'PHYSICAL_COORDINATES', 'COUNTRY_NAME', 'PHYSICAL_ADDRESS'] as const;

/** Country code → approximate lat/lon for map positioning. */
export const COUNTRY_COORDS: Record<string, [number, number]> = {
  US: [37.0902, -95.7129], GB: [55.3781, -3.4360], DE: [51.1657, 10.4515], FR: [46.2276, 2.2137],
  CA: [56.1304, -106.3468], AU: [-25.2744, 133.7751], JP: [36.2048, 138.2529], CN: [35.8617, 104.1954],
  IN: [20.5937, 78.9629], BR: [-14.2350, -51.9253], RU: [61.5240, 105.3188], NL: [52.1326, 5.2913],
  SE: [60.1282, 18.6435], IT: [41.8719, 12.5674], ES: [40.4637, -3.7492], KR: [35.9078, 127.7669],
  SG: [1.3521, 103.8198], IE: [53.1424, -7.6921], CH: [46.8182, 8.2275], PL: [51.9194, 19.1451],
  NO: [60.4720, 8.4689], FI: [61.9241, 25.7482], DK: [56.2639, 9.5018], AT: [47.5162, 14.5501],
  BE: [50.5039, 4.4699], CZ: [49.8175, 15.4730], PT: [39.3999, -8.2245], MX: [23.6345, -102.5528],
  AR: [-38.4161, -63.6167], ZA: [-30.5595, 22.9375], IL: [31.0461, 34.8516], AE: [23.4241, 53.8478],
  TW: [23.6978, 120.9605], HK: [22.3193, 114.1694], MY: [4.2105, 101.9758], TH: [15.8700, 100.9925],
  PH: [12.8797, 121.7740], VN: [14.0583, 108.2772], ID: [-0.7893, 113.9213], NZ: [-40.9006, 174.8860],
  UA: [48.3794, 31.1656], RO: [45.9432, 24.9668], HU: [47.1625, 19.5033], BG: [42.7339, 25.4858],
  HR: [45.1000, 15.2000], SK: [48.6690, 19.6990], LT: [55.1694, 23.8813], LV: [56.8796, 24.6032],
  EE: [58.5953, 25.0136], GR: [39.0742, 21.8243], TR: [38.9637, 35.2433], EG: [26.8206, 30.8025],
  NG: [9.0820, 8.6753], KE: [0.0236, 37.9062], CO: [4.5709, -74.2973], CL: [-35.6751, -71.5430],
  PE: [-9.1900, -75.0152], VE: [6.4238, -66.5897],
  AF: [33.7, 66.0], AG: [16.8, -62.2], AI: [18.0, -63.5], AL: [41.0, 19.9], AM: [40.0, 44.9], AO: [-12.7, 17.3],
  AS: [-14.7, -171.6], AW: [12.3, -70.5], AZ: [40.1, 47.6], BA: [44.0, 17.6], BB: [12.9, -60.1], BD: [23.6, 90.3],
  BF: [12.1, -2.1], BH: [25.8, 50.4], BI: [-3.7, 29.8], BJ: [9.4, 2.0], BL: [17.6, -63.3], BM: [32.1, -65.2],
  BN: [4.4, 115.0], BO: [-17.1, -65.2], BS: [24.5, -78.5], BT: [27.2, 90.6], BW: [-22.5, 23.6], BY: [53.4, 27.9],
  BZ: [17.0, -89.3], CD: [-3.2, 23.3], CF: [6.2, 20.2], CG: [-1.2, 14.9], CI: [7.3, -5.9], CM: [5.4, 12.4],
  CR: [9.7, -84.7], CU: [21.4, -79.5], CV: [14.9, -23.9], CW: [11.9, -69.5], CY: [34.7, 32.8], DJ: [11.5, 42.3],
  DM: [15.2, -61.8], DO: [18.6, -70.9], DZ: [27.9, 2.4], EC: [-1.7, -78.9], EH: [24.1, -12.4], ER: [15.2, 38.5],
  ET: [8.3, 39.4], FJ: [-18.2, 178.4], FK: [-52.3, -59.3], FM: [6.6, 158.5], FO: [62.1, -7.2], GA: [-1.0, 11.5],
  GD: [11.9, -62.2], GE: [42.0, 43.4], GF: [3.6, -53.7], GH: [7.7, -1.5], GL: [73.6, -41.4], GM: [13.2, -15.8],
  GN: [10.2, -11.4], GP: [15.9, -62.2], GQ: [1.3, 10.1], GT: [15.4, -90.9], GU: [13.1, 145.0], GW: [11.8, -15.5],
  GY: [4.5, -59.5], HN: [14.6, -87.2], HT: [18.6, -73.1], IQ: [32.8, 43.7], IR: [32.3, 54.2], IS: [65.0, -18.8],
  JM: [17.9, -77.8], JO: [31.1, 36.6], KG: [41.4, 74.7], KH: [12.4, 104.9], KM: [-12.0, 43.2], KN: [17.1, -63.3],
  KP: [39.9, 127.2], KW: [29.1, 47.5], KY: [19.1, -81.8], KZ: [47.9, 67.2], LA: [18.2, 103.8], LB: [33.8, 35.7],
  LC: [13.6, -61.5], LK: [7.4, 80.6], LR: [6.1, -9.7], LS: [-30.0, 28.1], LU: [49.6, 5.8], LY: [26.8, 17.8],
  MA: [29.6, -8.8], MD: [47.0, 28.3], ME: [42.6, 19.1], MF: [17.8, -63.5], MG: [-19.8, 46.6], MH: [6.8, 171.5],
  MK: [41.5, 21.6], ML: [17.0, -3.8], MM: [20.7, 96.5], MN: [46.6, 103.1], MP: [15.0, 145.9], MQ: [14.4, -61.4],
  MR: [19.9, -10.6], MS: [16.5, -62.6], MT: [35.7, 14.3], MU: [-20.6, 57.5], MV: [3.9, 73.5], MW: [-13.6, 34.0],
  MZ: [-17.7, 35.4], NA: [-22.5, 17.0], NC: [-21.7, 165.9], NE: [17.1, 9.1], NI: [12.6, -85.6], NP: [28.0, 84.0],
  NR: [-0.9, 167.2], OM: [20.3, 56.0], PA: [8.2, -80.6], PF: [-18.0, -150.3], PG: [-7.0, 144.6], PK: [29.7, 69.2],
  PR: [17.9, -66.9], PS: [31.7, 35.2], PW: [7.2, 134.7], PY: [-23.6, -58.8], QA: [25.1, 51.0], RE: [-21.5, 55.5],
  RS: [44.1, 20.7], RW: [-2.3, 29.8], SA: [23.9, 44.4], SB: [-10.0, 160.5], SC: [-4.7, 55.5], SD: [15.7, 29.6],
  SI: [45.9, 14.8], SL: [8.2, -12.2], SN: [14.1, -14.8], SO: [5.7, 45.7], SR: [3.8, -56.4], SS: [7.0, 30.0],
  ST: [-0.1, 6.4], SV: [13.4, -89.4], SX: [17.8, -63.5], SY: [34.8, 38.4], SZ: [-26.9, 31.3], TC: [21.6, -72.2],
  TD: [15.1, 18.4], TG: [8.1, 0.8], TJ: [38.4, 71.0], TL: [-9.1, 126.1], TM: [38.9, 59.3], TN: [34.0, 9.3],
  TO: [-21.6, -176.2], TT: [10.2, -61.8], TV: [-8.8, 179.6], TZ: [-6.7, 34.8], UG: [1.1, 32.1], UY: [-33.2, -56.5],
  UZ: [41.6, 63.2], VC: [12.9, -61.6], VG: [18.2, -65.1], VI: [17.5, -65.3], VU: [-15.6, 167.3], WS: [-14.0, -173.4],
  XK: [42.4, 20.7], YE: [15.6, 47.4], YT: [-13.2, 45.1], ZM: [-13.7, 27.5], ZW: [-19.3, 29.7],
};

/** Names the browser's own country list (Intl.DisplayNames) spells differently. */
const OTHER_NAMES: Record<string, string> = {
  'united states of america': 'US', 'usa': 'US', 'great britain': 'GB', 'uk': 'GB', 'russian federation': 'RU',
  'republic of korea': 'KR', 'korea, republic of': 'KR', 'korea': 'KR', 'the netherlands': 'NL',
  'czech republic': 'CZ', 'turkey': 'TR', 'türkiye': 'TR', 'hong kong': 'HK', 'viet nam': 'VN', 'macedonia': 'MK',
  'iran, islamic republic of': 'IR', 'taiwan, province of china': 'TW', 'republic of moldova': 'MD',
  'syrian arab republic': 'SY', 'palestine': 'PS', 'swaziland': 'SZ', 'burma': 'MM', 'myanmar': 'MM',
  'ivory coast': 'CI', 'democratic republic of the congo': 'CD', 'congo': 'CG', "lao people's democratic republic": 'LA',
  'brunei darussalam': 'BN', 'united republic of tanzania': 'TZ', 'bosnia and herzegovina': 'BA',
  'trinidad and tobago': 'TT', 'antigua and barbuda': 'AG',
};

/** Country name (lower case) → 2-letter code. */
export const COUNTRY_NAME_TO_CODE: Record<string, string> = (() => {
  const map: Record<string, string> = {};
  const names = new Intl.DisplayNames(['en'], { type: 'region' });
  Object.keys(COUNTRY_COORDS).forEach((code) => {
    const name = names.of(code);
    if (name) map[name.toLowerCase()] = code;
  });
  return { ...map, ...OTHER_NAMES };
})();

/** The country a place such as "Perth, Western Australia, Australia", "Perth, AU" or "AU" is in, or null. */
export function countryOf(place: string | undefined): string | null {
  const parts = (place ?? '').split(',').map((p) => p.trim()).filter(Boolean);
  const last = parts[parts.length - 1];
  if (!last) return null;
  if (/^[A-Z]{2}$/i.test(last)) return last.toUpperCase();
  // The whole text first: a few country names have a comma in them ("Korea, Republic of")
  return COUNTRY_NAME_TO_CODE[(place ?? '').trim().toLowerCase()] ?? COUNTRY_NAME_TO_CODE[last.toLowerCase()] ?? null;
}

/** Size of the world map picture. */
export const MAP_WIDTH = 2000;
export const MAP_HEIGHT = 857;

// The map is drawn in the Robinson projection: its table gives, for every 5 degrees of latitude, how wide the parallel is
// and how far it lies from the equator. The centre and the scale were fitted to the country outlines of the picture.
const ROBINSON_X = [1, 0.9986, 0.9954, 0.99, 0.9822, 0.973, 0.96, 0.9427, 0.9216, 0.8962, 0.8679, 0.835, 0.7986, 0.7597,
  0.7186, 0.6732, 0.6213, 0.5722, 0.5322];
const ROBINSON_Y = [0, 0.062, 0.124, 0.186, 0.248, 0.31, 0.372, 0.434, 0.4958, 0.5571, 0.6176, 0.6769, 0.7346, 0.7903,
  0.8435, 0.8936, 0.9394, 0.9761, 1];
const MAP_CENTRE = { x: 987.9, y: 499.8 };
const MAP_SCALE = { x: 5.6515, y: 515.82 };

function fromTable(table: number[], lat: number): number {
  const at = Math.min(Math.abs(lat), 90) / 5;
  const i = Math.min(Math.floor(at), table.length - 2);
  return table[i] + (table[i + 1] - table[i]) * (at - i);
}

/** Where a latitude and longitude lie on the world map picture. */
export function projectOnMap(lat: number, lon: number): { x: number; y: number } {
  return {
    x: MAP_CENTRE.x + MAP_SCALE.x * fromTable(ROBINSON_X, lat) * lon,
    y: MAP_CENTRE.y - MAP_SCALE.y * Math.sign(lat) * fromTable(ROBINSON_Y, lat),
  };
}

/** World map SVG background (equirectangular projection, served from /public). */
export const WORLD_MAP_IMAGE = '/world-map.svg';
