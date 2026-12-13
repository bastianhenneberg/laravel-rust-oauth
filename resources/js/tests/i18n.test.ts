import { usePage } from '@inertiajs/react';
import { renderHook } from '@testing-library/react';
import { describe, expect, it, vi } from 'vite-plus/test';

import { messages, useTranslation } from '../vendor/oauth/i18n';

// The package writes American English: a British spelling among its texts is a slip.
const BRITISH =
    /\b\w*(recognis|organis|authoris|normalis|colour|behaviour|favour|neighbour|licence|cancell(ed|ing)|centre)\w*/i;

function translationIn(locale: string, translations = {}) {
    vi.mocked(usePage).mockReturnValue({ props: { locale, translations } } as unknown as ReturnType<typeof usePage>);

    return renderHook(() => useTranslation()).result.current;
}

describe('the English texts', () => {
    it('use American spelling', () => {
        const british = Object.entries(messages.en).filter(([, text]) => BRITISH.test(text));

        expect(british).toEqual([]);
    });
});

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

    it('replaces only the placeholders it is given', () => {
        const { t } = translationIn('en', { oauth: { connections: { limit: 'Up to :count agents, :constructor' } } });

        expect(t('oauth.connections.limit', { count: 3 })).toBe('Up to 3 agents, :constructor');
    });
});
