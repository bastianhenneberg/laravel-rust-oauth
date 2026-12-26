import { usePage } from '@inertiajs/react';
import { renderHook } from '@testing-library/react';
import { describe, expect, it, vi } from 'vite-plus/test';

import { messages, useTranslation } from '../vendor/oauth/i18n';

function translationIn(locale: string, translations = {}) {
    vi.mocked(usePage).mockReturnValue({ props: { locale, translations } } as unknown as ReturnType<typeof usePage>);

    return renderHook(() => useTranslation()).result.current;
}

describe('the translation', () => {
    it('takes the language of a locale written the way of Laravel or of BCP 47', () => {
        expect(translationIn('de_DE').locale).toBe('de');
        expect(translationIn('de-AT').locale).toBe('de');
        expect(translationIn('').locale).toBe('en');
    });

    it('replaces each placeholder by its whole name', () => {
        const { t } = translationIn('en', {
            oauth: { connections: { limit: 'Up to :count agents, :counter so far.' } },
        });

        expect(t('oauth.connections.limit', { count: 3, counter: 1 })).toBe('Up to 3 agents, 1 so far.');
        expect(t('oauth.connections.limit', { counter: 1 })).toBe('Up to :count agents, 1 so far.');
    });

    it('falls back to English for a language it has no texts in, whatever its name', () => {
        for (const locale of ['fr', 'constructor', 'toString', '__proto__']) {
            expect(translationIn(locale).t('oauth.connections.limit', { count: 3 })).toBe(
                'You can connect up to 3 agents.',
            );
        }
    });

    it('replaces only the placeholders it is given', () => {
        const { t } = translationIn('en', { oauth: { connections: { limit: 'Up to :count agents, :constructor' } } });

        expect(t('oauth.connections.limit', { count: 3 })).toBe('Up to 3 agents, :constructor');
    });

    it.each([
        ['by its whole key', { 'oauth.authorize.title': 'Our wording', 'Manage users': 'Manage the users' }],
        ['by groups', { oauth: { authorize: { title: 'Our wording' } }, 'Manage users': 'Manage the users' }],
    ])('prefers the texts of the application, shared %s', (_, translations) => {
        const { t, label } = translationIn('en', translations);

        expect(t('oauth.authorize.title')).toBe('Our wording');
        expect(label('Manage users')).toBe('Manage the users');
        // What the application has no text for stays the package's, and a label without a translation its English.
        expect(t('oauth.authorize.description')).toBe(messages.en['oauth.authorize.description']);
        expect(label('Keep notes')).toBe('Keep notes');
    });
});
