import { useEffect, useRef, useState } from 'react';

export function useClipboard() {
  const [result, setResult] = useState<{ text: string; ok: boolean } | null>(null);
  const attempt = useRef(0);

  useEffect(() => {
    if (!result) return;
    const timer = setTimeout(() => setResult(null), 1500);
    return () => clearTimeout(timer);
  }, [result]);

  const copy = async (text: string) => {
    const id = ++attempt.current;
    setResult(null);
    try {
      await navigator.clipboard.writeText(text);
      if (id === attempt.current) setResult({ text, ok: true });
    } catch {
      if (id === attempt.current) setResult({ text, ok: false });
    }
  };

  return { copy, result };
}
