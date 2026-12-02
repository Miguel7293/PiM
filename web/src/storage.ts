// localStorage can throw (private mode, disabled storage, quota). Preferences
// are a convenience, so failures fall back to defaults silently.
export function readPref(key: string): string | null {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

export function writePref(key: string, value: string): void {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // Ignored: the preference only lasts for this session.
  }
}
