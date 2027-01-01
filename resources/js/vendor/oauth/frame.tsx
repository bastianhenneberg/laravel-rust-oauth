import { Head } from '@inertiajs/react';
import { type ReactNode } from 'react';

import { useLogo } from './ui';

// The frame of the package's pages: the consent page is a narrow column in the middle of the screen, as the sign-in
// pages, so nothing distracts from the one decision; the list of connected agents has a header across the full width.
export function DecisionFrame({
    title,
    description,
    children,
}: {
    title: string;
    description?: ReactNode;
    children: ReactNode;
}) {
    const Logo = useLogo();

    return (
        <main className="flex min-h-svh flex-col items-center justify-center bg-background p-6 md:p-10">
            <Head title={title} />
            <div className="flex w-full max-w-sm flex-col gap-8">
                <div className="flex flex-col items-center gap-4 text-center">
                    {Logo && <Logo className="h-16 w-auto" />}
                    <h1 className="text-xl font-medium text-balance wrap-anywhere">{title}</h1>
                    {description && <p className="text-sm text-muted-foreground wrap-anywhere">{description}</p>}
                </div>
                {children}
            </div>
        </main>
    );
}

export function PageHeader({ title, description }: { title: string; description?: string }) {
    return (
        <header className="grid gap-1">
            <Head title={title} />
            <h1 className="text-xl font-semibold wrap-anywhere">{title}</h1>
            {description && <p className="text-sm text-muted-foreground">{description}</p>}
        </header>
    );
}
