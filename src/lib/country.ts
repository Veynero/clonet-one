const RULES: [string, string[]][] = [
  ["fi", ["финлянд", "finland", "helsinki", "хельсинки"]],
  ["nl", ["нидерланд", "голланди", "netherlands", "amsterdam", "амстердам"]],
  ["de", ["германи", "germany", "frankfurt", "франкфурт", "berlin", "берлин"]],
  ["se", ["швеци", "sweden", "stockholm", "стокгольм"]],
  ["ee", ["эстони", "estonia", "tallinn", "таллин"]],
  ["lv", ["латви", "latvia", "riga", "рига"]],
  ["lt", ["литв", "lithuania", "vilnius", "вильнюс"]],
  ["pl", ["польш", "poland", "warsaw", "варшав"]],
  ["fr", ["франци", "france", "paris", "париж"]],
  ["es", ["испани", "spain", "madrid", "мадрид"]],
  ["it", ["итали", "italy", "milan", "милан", "rome", "рим"]],
  ["tr", ["турци", "turkey", "türkiye", "istanbul", "стамбул"]],
  ["gb", ["великобрит", "британ", "united kingdom", "london", "лондон"]],
  ["us", ["сша", "америк", "united states", "usa"]],
  ["ch", ["швейцар", "switzerland", "zurich", "цюрих"]],
  ["at", ["австри", "austria", "vienna", "вена"]],
  ["no", ["норвег", "norway", "oslo", "осло"]],
  ["dk", ["дани", "denmark", "copenhagen"]],
  ["cz", ["чехи", "czech", "prague", "прага"]],
  ["kz", ["казахст", "kazakhstan", "almaty"]],
  ["jp", ["япони", "japan", "tokyo", "токио"]],
  ["sg", ["сингап", "singapore"]],
  ["ua", ["украин", "ukraine", "kyiv", "киев"]],
  ["ru", ["росси", "russia", "moscow", "москва"]],
];

export function detectCountryCode(name: string): string | null {
  const s = name.toLowerCase();
  for (const [code, keys] of RULES) {
    if (keys.some((k) => s.includes(k))) return code;
  }
  return null;
}
