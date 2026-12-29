import { useEffect, useState } from 'react';

export type ThemePref = 'system' | 'light' | 'dark';

const KEY = 'omniel-theme';
const media = window.matchMedia?.('(prefers-color-scheme: dark)');

const stored = (): ThemePref => {
  const v = window.localStorage?.getItem(KEY);
  return v === 'light' || v === 'dark' ? v : 'system';
};
const isDark = (pref: ThemePref) => (pref === 'system' ? !!media?.matches : pref === 'dark');

/** Applies the stored preference before the first paint; the login page needs it too. */
export function applyTheme(pref: ThemePref = stored()) {
  document.documentElement.dataset.theme = isDark(pref) ? 'dark' : 'light';
}

/** Follows the system unless the user picks light or dark. */
export function useTheme() {
  const [pref, setPrefState] = useState<ThemePref>(stored);
  const [dark, setDark] = useState(() => isDark(pref));
  useEffect(() => {
    const apply = () => {
      applyTheme(pref);
      setDark(isDark(pref));
    };
    apply();
    media?.addEventListener('change', apply);
    return () => media?.removeEventListener('change', apply);
  }, [pref]);
  const setPref = (p: ThemePref) => {
    if (p === 'system') window.localStorage?.removeItem(KEY);
    else window.localStorage?.setItem(KEY, p);
    setPrefState(p);
  };
  return { pref, dark, setPref };
}
