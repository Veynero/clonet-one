import { detectCountryCode } from "../lib/country";

const SKY_KEYS = ["nl", "fi", "de", "jp", "se", "pl", "fr", "us", "gb", "tr", "kz", "ee", "lv", "lt", "ua", "at", "ch", "es", "it", "cz", "no", "dk", "sg", "ru"] as const;

const SKY_GRADIENTS: Record<string, string> = {
  nl: "radial-gradient(120% 70% at 30% 0%, #c92232 0%, rgba(201,34,50,0) 72%), radial-gradient(110% 60% at 75% 48%, rgba(235,235,244,.52) 0%, rgba(235,235,244,0) 68%), radial-gradient(120% 75% at 45% 100%, #2454a8 0%, rgba(36,84,168,0) 74%)",
  fi: "radial-gradient(115% 68% at 24% 16%, #0f56c2 0%, rgba(15,86,194,0) 72%), radial-gradient(120% 70% at 80% 35%, rgba(226,236,250,.56) 0%, rgba(226,236,250,0) 72%), radial-gradient(110% 68% at 50% 95%, #0b46a3 0%, rgba(11,70,163,0) 72%)",
  de: "radial-gradient(115% 58% at 45% 0%, #09090b 0%, rgba(9,9,11,0) 72%), radial-gradient(120% 65% at 35% 48%, #c81e1e 0%, rgba(200,30,30,0) 72%), radial-gradient(125% 70% at 65% 100%, #e0a800 0%, rgba(224,168,0,0) 72%)",
  jp: "radial-gradient(70% 65% at 58% 46%, #bc002d 0%, rgba(188,0,45,.52) 38%, rgba(188,0,45,0) 72%), radial-gradient(120% 95% at 30% 25%, rgba(235,235,240,.38) 0%, rgba(235,235,240,0) 74%)",
  se: "radial-gradient(120% 70% at 30% 20%, #006aa7 0%, rgba(0,106,167,0) 72%), radial-gradient(100% 55% at 60% 55%, #fecc00 0%, rgba(254,204,0,0) 68%)",
  pl: "radial-gradient(120% 65% at 50% 10%, rgba(240,240,245,.42) 0%, rgba(240,240,245,0) 72%), radial-gradient(120% 70% at 50% 95%, #dc143c 0%, rgba(220,20,60,0) 72%)",
  fr: "radial-gradient(100% 90% at 15% 50%, #002395 0%, rgba(0,35,149,0) 70%), radial-gradient(100% 80% at 50% 50%, rgba(235,235,240,.42) 0%, rgba(235,235,240,0) 65%), radial-gradient(100% 90% at 88% 50%, #ed2939 0%, rgba(237,41,57,0) 70%)",
  us: "radial-gradient(100% 75% at 22% 18%, #3c3b6e 0%, rgba(60,59,110,0) 70%), radial-gradient(120% 75% at 68% 72%, #b22234 0%, rgba(178,34,52,0) 72%)",
  gb: "radial-gradient(110% 75% at 28% 25%, #012169 0%, rgba(1,33,105,0) 72%), radial-gradient(105% 70% at 72% 70%, #c8102e 0%, rgba(200,16,46,0) 72%)",
  tr: "radial-gradient(95% 80% at 55% 45%, #e30a17 0%, rgba(227,10,23,0) 72%), radial-gradient(85% 65% at 25% 25%, rgba(240,240,245,.28) 0%, rgba(240,240,245,0) 70%)",
  kz: "radial-gradient(115% 75% at 35% 30%, #00afca 0%, rgba(0,175,202,0) 72%), radial-gradient(80% 65% at 68% 58%, #fec50c 0%, rgba(254,197,12,0) 68%)",
  ee: "radial-gradient(120% 65% at 50% 8%, #0072ce 0%, rgba(0,114,206,0) 70%), radial-gradient(110% 60% at 50% 96%, rgba(235,235,242,.42) 0%, rgba(235,235,242,0) 68%)",
  lv: "radial-gradient(120% 75% at 50% 15%, #9e3039 0%, rgba(158,48,57,0) 72%), radial-gradient(100% 50% at 50% 50%, rgba(235,235,240,.32) 0%, rgba(235,235,240,0) 68%), radial-gradient(120% 75% at 50% 95%, #9e3039 0%, rgba(158,48,57,0) 72%)",
  lt: "radial-gradient(120% 60% at 40% 10%, #fdb913 0%, rgba(253,185,19,0) 70%), radial-gradient(110% 60% at 50% 50%, #006a44 0%, rgba(0,106,68,0) 70%), radial-gradient(120% 65% at 60% 95%, #c1272d 0%, rgba(193,39,45,0) 72%)",
  ua: "radial-gradient(120% 68% at 45% 12%, #005bbb 0%, rgba(0,91,187,0) 72%), radial-gradient(120% 68% at 55% 95%, #ffd500 0%, rgba(255,213,0,0) 72%)",
  at: "radial-gradient(120% 65% at 50% 12%, #ed2939 0%, rgba(237,41,57,0) 72%), radial-gradient(120% 65% at 50% 95%, #ed2939 0%, rgba(237,41,57,0) 72%)",
  ch: "radial-gradient(115% 85% at 52% 46%, #d52b1e 0%, rgba(213,43,30,0) 72%), radial-gradient(75% 60% at 30% 25%, rgba(240,240,245,.28) 0%, rgba(240,240,245,0) 70%)",
  es: "radial-gradient(120% 65% at 45% 10%, #aa151b 0%, rgba(170,21,27,0) 72%), radial-gradient(120% 65% at 55% 58%, #f1bf00 0%, rgba(241,191,0,0) 72%)",
  it: "radial-gradient(100% 90% at 15% 50%, #009246 0%, rgba(0,146,70,0) 70%), radial-gradient(100% 90% at 88% 50%, #ce2b37 0%, rgba(206,43,55,0) 70%)",
  cz: "radial-gradient(95% 80% at 18% 48%, #11457e 0%, rgba(17,69,126,0) 70%), radial-gradient(115% 70% at 72% 85%, #d7141a 0%, rgba(215,20,26,0) 72%)",
  no: "radial-gradient(115% 75% at 55% 42%, #ba0c2f 0%, rgba(186,12,47,0) 72%), radial-gradient(95% 65% at 25% 22%, #00205b 0%, rgba(0,32,91,0) 70%)",
  dk: "radial-gradient(115% 80% at 52% 48%, #c60c30 0%, rgba(198,12,48,0) 72%), radial-gradient(75% 65% at 22% 28%, rgba(240,240,245,.28) 0%, rgba(240,240,245,0) 70%)",
  sg: "radial-gradient(120% 68% at 50% 10%, #ef3340 0%, rgba(239,51,64,0) 72%), radial-gradient(120% 65% at 50% 96%, rgba(235,235,240,.36) 0%, rgba(235,235,240,0) 72%)",
  ru: "radial-gradient(120% 65% at 35% 15%, rgba(235,235,242,.38) 0%, rgba(235,235,242,0) 70%), radial-gradient(115% 65% at 55% 52%, #0039a6 0%, rgba(0,57,166,0) 72%), radial-gradient(120% 68% at 50% 95%, #d52b1e 0%, rgba(213,43,30,0) 72%)",
};

const FALLBACK_SKY =
  "radial-gradient(110% 70% at 50% 15%, rgba(140,150,175,.35) 0%, rgba(140,150,175,0) 70%), radial-gradient(110% 75% at 50% 95%, rgba(70,80,100,.35) 0%, rgba(70,80,100,0) 72%)";

/** Pre-mounted CSS radial gradient layers for smooth 60fps zero-flicker crossfade. */
export function FlagSky({ name, visible, connected }: { name: string; visible: boolean; connected: boolean }) {
  const code = detectCountryCode(name);
  const activeKey = code && SKY_GRADIENTS[code] ? code : "fallback";

  return (
    <div className={`flag-sky${visible ? " on" : ""}${connected ? " live" : ""}`} aria-hidden="true">
      <div className="flag-sky-layers">
        {SKY_KEYS.map((k) => (
          <div
            key={k}
            className={`flag-sky-img${activeKey === k ? " active" : ""}`}
            style={{ background: SKY_GRADIENTS[k] }}
          />
        ))}
        <div
          className={`flag-sky-img${activeKey === "fallback" ? " active" : ""}`}
          style={{ background: FALLBACK_SKY }}
        />
      </div>
      <div className="flag-sky-aura" />
    </div>
  );
}
