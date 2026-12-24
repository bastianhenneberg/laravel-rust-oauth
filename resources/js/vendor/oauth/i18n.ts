import { usePage } from '@inertiajs/react';

import { toasts } from './toasts';

type Translations = { [key: string]: string | Translations };

// The package's own wording. An application overrides any of it under the same key in the translations it shares
// with every page, and translates the labels of its scopes there too.
const en = {
    ...toasts.en,
    'oauth.authorize.title': 'Connect :client?',
    'oauth.authorize.description': ':client wants to work in :app in your name.',
    'oauth.authorize.published_by':
        'Its name and description come from :host, and this application doesn’t check them.',
    'oauth.authorize.registered': 'It is registered in this application.',
    'oauth.authorize.goes_back': 'After your answer, your browser goes back to :host.',
    'oauth.authorize.sent_link':
        'Did someone send you this link? Then deny: whoever started it would work in your name.',
    'oauth.authorize.this_device':
        'The agent runs on your own device. Only continue if you started it yourself just now.',
    'oauth.authorize.scopes': 'What it may do',
    'oauth.authorize.scopes_hint': 'Never more than you may do yourself. You can disconnect it at any time.',
    'oauth.authorize.not_yours': 'You don’t have this permission yourself.',
    'oauth.authorize.allow': 'Allow',
    'oauth.authorize.deny': 'Deny',
    'oauth.error.title': 'This sign-in can’t continue',
    'oauth.error.malformed': 'The request of the agent is incomplete. Start the sign-in in the agent again.',
    'oauth.error.unknown_client':
        'This application doesn’t know the agent, or the agent’s description can’t be read. Ask whoever runs it.',
    'oauth.error.redirect_uri':
        'The agent wants your browser to go back to an address it isn’t registered for. Nothing was sent there.',
    'oauth.error.expired':
        'This request was answered already or waited too long. Start the sign-in in the agent again.',
    'oauth.error.refused':
        'The agent asked for something this application doesn’t give, so your browser stays here. Ask whoever runs the agent.',
    'oauth.connections.title': 'Connected agents',
    'oauth.connections.description':
        'Agents such as Claude Code that you allowed to work in your name. Disconnect one and it loses access at once.',
    'oauth.connections.limit': 'You can connect up to :count agents.',
    'oauth.connections.empty': 'No agents connected yet.',
    'oauth.connections.agent': 'Agent',
    'oauth.connections.scopes': 'May',
    'oauth.connections.connected': 'Connected',
    'oauth.connections.used': 'Last access',
    'oauth.connections.ends': 'Ends',
    'oauth.connections.disconnect': 'Disconnect',
    'oauth.connections.disconnect_agent': 'Disconnect :client',
    'oauth.connections.confirm_title': 'Disconnect :client?',
    'oauth.connections.confirm_description': 'The agent loses access at once. To use it again, connect it anew.',
    'oauth.connections.cancel': 'Cancel',
};

export type MessageKey = keyof typeof en;

const de: Record<MessageKey, string> = {
    ...toasts.de,
    'oauth.authorize.title': ':client verbinden?',
    'oauth.authorize.description': ':client möchte in deinem Namen in :app arbeiten.',
    'oauth.authorize.published_by': 'Name und Beschreibung stammen von :host, und diese Anwendung prüft sie nicht.',
    'oauth.authorize.registered': 'Es ist in dieser Anwendung eingetragen.',
    'oauth.authorize.goes_back': 'Nach deiner Antwort kehrt dein Browser zu :host zurück.',
    'oauth.authorize.sent_link':
        'Hat dir jemand diesen Link geschickt? Dann lehne ab: Wer ihn gestartet hat, würde in deinem Namen arbeiten.',
    'oauth.authorize.this_device':
        'Der Agent läuft auf deinem eigenen Gerät. Fahre nur fort, wenn du ihn gerade selbst gestartet hast.',
    'oauth.authorize.scopes': 'Was er darf',
    'oauth.authorize.scopes_hint': 'Nie mehr, als du selbst darfst. Du kannst ihn jederzeit trennen.',
    'oauth.authorize.not_yours': 'Dieses Recht hast du selbst nicht.',
    'oauth.authorize.allow': 'Erlauben',
    'oauth.authorize.deny': 'Ablehnen',
    'oauth.error.title': 'Diese Anmeldung kann nicht weitergehen',
    'oauth.error.malformed': 'Die Anfrage des Agenten ist unvollständig. Starte die Anmeldung im Agenten neu.',
    'oauth.error.unknown_client':
        'Diese Anwendung kennt den Agenten nicht, oder seine Beschreibung lässt sich nicht lesen. Frag, wer ihn betreibt.',
    'oauth.error.redirect_uri':
        'Der Agent möchte deinen Browser an eine Adresse schicken, für die er nicht eingetragen ist. Dorthin ging nichts.',
    'oauth.error.expired':
        'Diese Anfrage ist schon beantwortet oder hat zu lange gewartet. Starte die Anmeldung im Agenten neu.',
    'oauth.error.refused':
        'Der Agent hat um etwas gebeten, das diese Anwendung nicht gibt, darum bleibt dein Browser hier. Frag, wer den Agenten betreibt.',
    'oauth.connections.title': 'Verbundene Agenten',
    'oauth.connections.description':
        'Agenten wie Claude Code, die du in deinem Namen arbeiten lässt. Trennst du einen, verliert er sofort den Zugang.',
    'oauth.connections.limit': 'Du kannst bis zu :count Agenten verbinden.',
    'oauth.connections.empty': 'Noch keine Agenten verbunden.',
    'oauth.connections.agent': 'Agent',
    'oauth.connections.scopes': 'Darf',
    'oauth.connections.connected': 'Verbunden',
    'oauth.connections.used': 'Letzter Zugriff',
    'oauth.connections.ends': 'Endet',
    'oauth.connections.disconnect': 'Trennen',
    'oauth.connections.disconnect_agent': ':client trennen',
    'oauth.connections.confirm_title': ':client trennen?',
    'oauth.connections.confirm_description':
        'Der Agent verliert sofort den Zugang. Um ihn wieder zu nutzen, verbinde ihn neu.',
    'oauth.connections.cancel': 'Abbrechen',
};

export const messages: Record<string, Record<MessageKey, string>> = { en, de };

function shared(translations: Translations | undefined, key: string): string | undefined {
    // laravel-rust-localization 0.9 shares every text by its whole key, earlier versions by groups.
    const whole = translations?.[key];
    if (typeof whole === 'string') {
        return whole;
    }
    let found: string | Translations | undefined = translations;

    for (const segment of key.split('.')) {
        found = typeof found === 'object' ? found[segment] : undefined;
    }

    return typeof found === 'string' ? found : undefined;
}

export function useTranslation() {
    const { locale, translations } = usePage<{ locale?: string; translations?: Translations }>().props;
    // Laravel names locales with an underscore ("pt_BR"), BCP 47 with a hyphen ("pt-BR"): the language comes first in both.
    const language = locale?.split(/[-_]/)[0] || 'en';

    return {
        locale: language,
        // `:count` and `:counter` are two placeholders, so each is replaced by its whole name.
        t: (key: MessageKey, replace: Record<string, string | number> = {}) =>
            (shared(translations, key) ?? (Object.hasOwn(messages, language) ? messages[language] : en)[key]).replace(
                /:(\w+)/g,
                (placeholder, name: string) => (Object.hasOwn(replace, name) ? String(replace[name]) : placeholder),
            ),
        // An application declares its scopes with a label that is either the text itself or the key of its
        // translation, so the consent page shows them in the reader's language.
        label: (label: string) => shared(translations, label) ?? label,
    };
}
