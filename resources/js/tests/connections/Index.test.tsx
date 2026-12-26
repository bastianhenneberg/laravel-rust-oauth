import { router, setLayoutProps, usePage } from '@inertiajs/react';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vite-plus/test';

import AuthorizationError from '../../pages/vendor/oauth/authorize/Error';
import Index from '../../pages/vendor/oauth/connections/Index';
import { type MessageKey, messages } from '../../vendor/oauth/i18n';
import { Ui } from '../ui';

const remove = vi.spyOn(router, 'delete');

const connection = {
    id: 4,
    client: 'Claude Code',
    host: 'claude.ai',
    scopes: [
        { name: 'notes', label: 'Notes' },
        { name: 'legacy', label: null },
    ],
    created_at: '2026-12-01T10:00:00Z',
    used_at: '2026-12-06T10:00:00Z',
    expires_at: '2027-03-01T10:00:00Z',
    disconnect: '/oauth/connections/4',
};

describe.each(['de', 'en'])('connected agents (%s)', (locale) => {
    const t = (key: string, replace: Record<string, string | number> = {}) =>
        Object.entries(replace).reduce(
            (text, [name, value]) => text.replaceAll(`:${name}`, String(value)),
            messages[locale][`oauth.${key}` as MessageKey],
        );

    function mockPage() {
        vi.mocked(usePage).mockReturnValue({
            url: '/oauth/connections',
            props: { locale, errors: {}, translations: { Notes: 'Notizen' } },
            flash: {},
        } as unknown as ReturnType<typeof usePage>);
    }

    it('lists each agent with what it may do, and says when there is none', () => {
        mockPage();
        const { unmount } = render(<Index connections={[connection]} limit={20} />, { wrapper: Ui });

        expect(screen.getByRole('heading', { name: t('connections.title') })).toBeTruthy();
        expect(screen.getByText('Claude Code')).toBeTruthy();
        expect(screen.getByText('claude.ai')).toBeTruthy();
        // In the column of its own, and under the agent's name where a narrow screen hides that column.
        expect(screen.getByRole('columnheader', { name: t('connections.scopes') }).dataset.showFrom).toBe('md');
        for (const scope of ['Notizen', 'legacy']) {
            const shown = screen.getAllByText(scope);
            expect(shown.length).toBe(2);
            // A long label takes a second line instead of being cut off.
            expect(shown.every((badge) => badge.classList.contains('h-auto'))).toBe(true);
            expect(shown.every((badge) => badge.classList.contains('whitespace-normal'))).toBe(true);
            expect(shown.filter((badge) => badge.closest('.md\\:hidden')).length).toBe(1);
        }
        const narrow = screen.getAllByText('Notizen').map((badge) => badge.closest('.md\\:hidden'));
        expect(narrow.find(Boolean)?.textContent).toContain(t('connections.scopes'));
        expect(screen.getByText(t('connections.limit', { count: 20 }))).toBeTruthy();
        unmount();

        render(<Index connections={[]} limit={20} />, { wrapper: Ui });
        expect(screen.getByText(t('connections.empty'))).toBeTruthy();
    });

    it('names the page in the application’s header', () => {
        mockPage();
        render(<Index connections={[]} limit={20} />, { wrapper: Ui });

        expect(setLayoutProps).toHaveBeenCalledWith({
            breadcrumbs: [{ title: t('connections.title'), href: '/oauth/connections' }],
        });
    });

    it('disconnects only after asking', async () => {
        mockPage();
        render(<Index connections={[connection]} limit={20} />, { wrapper: Ui });
        const user = userEvent.setup();

        await user.click(
            screen.getByRole('button', { name: t('connections.disconnect_agent', { client: 'Claude Code' }) }),
        );
        expect(remove).not.toHaveBeenCalled();
        expect(screen.getByText(t('connections.confirm_title', { client: 'Claude Code' }))).toBeTruthy();

        await user.click(screen.getByRole('button', { name: t('connections.disconnect') }));
        expect(remove).toHaveBeenCalledWith('/oauth/connections/4', expect.anything());
    });

    it('explains why a sign-in can’t continue', () => {
        mockPage();
        render(<AuthorizationError reason="redirect_uri" />, { wrapper: Ui });

        expect(screen.getByRole('heading', { name: t('error.title') })).toBeTruthy();
        expect(screen.getByText(t('error.redirect_uri'))).toBeTruthy();
    });
});
