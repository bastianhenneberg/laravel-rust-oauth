import { router, usePage } from '@inertiajs/react';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vite-plus/test';

import Show from '../../pages/vendor/oauth/authorize/Show';
import { type MessageKey, messages } from '../../vendor/oauth/i18n';
import { Ui } from '../ui';

const post = vi.spyOn(router, 'post');
const remove = vi.spyOn(router, 'delete');

const consent = {
    authorization: 'abc',
    client: { name: 'Claude Code', host: null as string | null, kind: 'public' as 'public' | 'document' },
    redirect_host: 'localhost',
    redirects_to_this_device: true,
    scopes: [
        { name: 'notes', label: 'areas.notes', checked: true, available: true },
        { name: 'mcp:write', label: 'Change things', checked: false, available: true },
        { name: 'admin', label: 'Administration', checked: false, available: false },
    ],
    approve: '/oauth/authorize',
    deny: '/oauth/authorize',
};

describe.each(['de', 'en'])('consent page (%s)', (locale) => {
    const t = (key: string, replace: Record<string, string | number> = {}) =>
        Object.entries(replace).reduce(
            (text, [name, value]) => text.replaceAll(`:${name}`, String(value)),
            messages[locale][`oauth.${key}` as MessageKey],
        );

    function renderPage(shown: typeof consent = consent) {
        vi.mocked(usePage).mockReturnValue({
            url: '/oauth/authorize',
            props: { locale, name: 'Acme', errors: {}, translations: { areas: { notes: 'Notizen' } } },
            flash: {},
        } as unknown as ReturnType<typeof usePage>);
        render(<Show consent={shown} />, { wrapper: Ui });

        return userEvent.setup();
    }

    it('says who asks, where the browser goes, to deny a link sent, and warns for an agent on this device', () => {
        renderPage();

        expect(screen.getByRole('heading', { name: t('authorize.title', { client: 'Claude Code' }) })).toBeTruthy();
        expect(screen.getByText(t('authorize.description', { client: 'Claude Code', app: 'Acme' }))).toBeTruthy();
        expect(screen.getByText(t('authorize.registered'))).toBeTruthy();
        expect(screen.getByText(t('authorize.goes_back', { host: 'localhost' }))).toBeTruthy();
        expect(screen.getByText(t('authorize.sent_link'))).toBeTruthy();
        expect(screen.getByRole('alert').textContent).toBe(t('authorize.this_device'));
    });

    it('names the publisher of a described agent and doesn’t warn for an address elsewhere', () => {
        renderPage({
            ...consent,
            client: { name: 'Example', host: 'agent.example.com', kind: 'document' },
            redirect_host: 'agent.example.com',
            redirects_to_this_device: false,
        });

        expect(screen.getByText(t('authorize.published_by', { host: 'agent.example.com' }))).toBeTruthy();
        expect(screen.queryByRole('alert')).toBeNull();
    });

    it('allows with the scopes the person kept, in the application’s words, never one they lack', async () => {
        const user = renderPage();
        const notes = screen.getByRole('checkbox', { name: 'Notizen' });
        const write = screen.getByRole('checkbox', { name: 'Change things' });
        const admin = screen.getByRole('checkbox', { name: 'Administration' });

        expect((notes as HTMLInputElement).checked).toBe(true);
        expect((admin as HTMLInputElement).disabled).toBe(true);
        expect(screen.getByText(t('authorize.not_yours'))).toBeTruthy();

        await user.click(write);
        await user.click(screen.getByRole('button', { name: t('authorize.allow') }));

        expect(post).toHaveBeenCalledWith(
            '/oauth/authorize',
            { authorization: 'abc', scopes: ['notes', 'mcp:write'] },
            expect.anything(),
        );
    });

    it('refuses with the request alone, and can’t allow nothing', async () => {
        const user = renderPage();

        await user.click(screen.getByRole('checkbox', { name: 'Notizen' }));
        expect((screen.getByRole('button', { name: t('authorize.allow') }) as HTMLButtonElement).disabled).toBe(true);

        await user.click(screen.getByRole('button', { name: t('authorize.deny') }));
        expect(remove).toHaveBeenCalledWith(
            '/oauth/authorize',
            expect.objectContaining({ data: { authorization: 'abc' } }),
        );
    });
});
