// Outlook category names shared by the background app and the Outlook add-in.
// The add-in can't move emails itself, so it adds a "request" category and the background app does the move.
export const CAT_HELD = 'Phish Guard: held';
export const CAT_CAUTION = 'Phish Guard: be careful';
export const CAT_RELEASE = 'Phish Guard: release to Inbox';
export const CAT_HOLD = 'Phish Guard: hold this email';

// Outlook preset colours: Preset0 = red, Preset3 = yellow, Preset4 = green, Preset7 = blue
export const CATEGORY_COLORS = { [CAT_HELD]: 'Preset0', [CAT_CAUTION]: 'Preset3', [CAT_RELEASE]: 'Preset4', [CAT_HOLD]: 'Preset7' };
