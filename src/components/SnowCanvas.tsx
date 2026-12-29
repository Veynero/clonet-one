import { useEffect, useRef } from "react";

interface Flake {
  x: number;
  y: number;
  r: number;
  vy: number;
  vx: number;
  d: number;
  ds: number;
  a: number;
}

/** Subtle falling snowflakes on pure OLED black. */
export function SnowCanvas({ enabled }: { enabled: boolean }) {
  const ref = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const cv = ref.current;
    if (!cv || !enabled) return;
    const ctx = cv.getContext("2d");
    if (!ctx) return;

    let w = 0;
    let h = 0;
    let raf = 0;

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      w = window.innerWidth;
      h = window.innerHeight;
      cv.width = Math.round(w * dpr);
      cv.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    const make = (randomY: boolean): Flake => {
      const big = Math.random() > 0.72;
      return {
        x: Math.random() * w,
        y: randomY ? Math.random() * h : -8,
        r: big ? 1.9 + Math.random() * 1.3 : 0.9 + Math.random() * 1.1,
        vy: big ? 0.45 + Math.random() * 0.4 : 0.24 + Math.random() * 0.32,
        vx: (Math.random() - 0.5) * 0.2,
        d: Math.random() * Math.PI * 2,
        ds: 0.007 + Math.random() * 0.01,
        a: big ? 0.44 + Math.random() * 0.24 : 0.22 + Math.random() * 0.26,
      };
    };

    resize();
    const flakes = Array.from({ length: 48 }, () => make(true));
    window.addEventListener("resize", resize);

    let last = performance.now();
    const tick = (t: number) => {
      // Скорость не зависит от частоты экрана: на 144 Гц снег падал в 2,4 раза быстрее.
      const k = Math.min(3, Math.max(0, (t - last) / (1000 / 60)));
      last = t;
      if (!document.hidden) {
        ctx.clearRect(0, 0, w, h);
        for (let i = 0; i < flakes.length; i++) {
          const f = flakes[i];
          f.d += f.ds * k;
          f.x += (f.vx + Math.sin(f.d) * 0.22) * k;
          f.y += f.vy * k;
          if (f.y > h + 8) flakes[i] = make(false);
          if (f.x < -8) f.x = w + 8;
          if (f.x > w + 8) f.x = -8;
          ctx.beginPath();
          ctx.arc(f.x, f.y, f.r, 0, Math.PI * 2);
          ctx.fillStyle = `rgba(255,255,255,${f.a.toFixed(2)})`;
          ctx.fill();
        }
      }
      raf = window.requestAnimationFrame(tick);
    };
    raf = window.requestAnimationFrame(tick);

    return () => {
      window.cancelAnimationFrame(raf);
      window.removeEventListener("resize", resize);
    };
  }, [enabled]);

  if (!enabled) return null;
  return <canvas ref={ref} className="snow-canvas" aria-hidden="true" />;
}
