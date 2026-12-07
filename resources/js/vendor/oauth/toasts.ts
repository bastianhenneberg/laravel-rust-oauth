// The wording of the toasts the package flashes after a change. A toast shows on whichever page the change leads to,
// so an application loads these few texts with every page; the rest of the wording comes with the package's pages.
const en = {
    'oauth.disconnected': 'Agent disconnected.',
};

export type ToastKey = keyof typeof en;

const de: Record<ToastKey, string> = {
    'oauth.disconnected': 'Agent getrennt.',
};

export const toasts: Record<string, Record<ToastKey, string>> = { en, de };
