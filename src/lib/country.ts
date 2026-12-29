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

/** Короткие названия — только целым словом: «Рим», но не «Римини». */
const WHOLE = new Set(["рим", "рига", "вена", "rome", "riga", "usa", "сша", "oslo", "осло"]);

/** Ключ должен начинать слово: иначе «Иордания» — Дания, а «Jerusalem» — США. */
const MATCHERS = RULES.map(([code, keys]) => {
  const body = keys.map((k) => (WHOLE.has(k) ? `${k}(?!\\p{L})` : k)).join("|");
  return [code, new RegExp(`(?<!\\p{L})(?:${body})`, "iu")] as const;
});

/** Флаг-эмодзи в начале названия: «🇳🇱 Amsterdam». */
const FLAG = /[\u{1F1E6}-\u{1F1FF}]{2}/u;

export function detectCountryCode(name: string): string | null {
  const flag = name.match(FLAG)?.[0];
  if (flag) {
    const code = [...flag]
      .map((c) => String.fromCharCode(c.codePointAt(0)! - 0x1f1e6 + 97))
      .join("");
    return RULES.some(([c]) => c === code) ? code : null;
  }
  for (const [code, re] of MATCHERS) {
    if (re.test(name)) return code;
  }
  return null;
}

/** Windows рисует флаги-эмодзи буквами «NL», поэтому из названия их убираем. */
export function stripFlag(name: string): string {
  return name.replace(new RegExp(FLAG.source, "gu"), "").trim() || name;
}
