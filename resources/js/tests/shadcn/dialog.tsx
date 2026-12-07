import { type ComponentProps, type ReactNode } from 'react';

// One dialog at a time in a test, so its title can name it by a fixed id...
export function Dialog({
    open,
    children,
}: {
    open: boolean;
    onOpenChange?: (open: boolean) => void;
    children: ReactNode;
}) {
    return open ? children : null;
}

export function DialogContent({ children }: { children: ReactNode }) {
    return (
        <div role="dialog" aria-labelledby="dialog-title">
            {children}
        </div>
    );
}

export function DialogHeader(props: ComponentProps<'div'>) {
    return <div {...props} />;
}

export function DialogFooter(props: ComponentProps<'div'>) {
    return <div {...props} />;
}

export function DialogTitle({ children }: { children: ReactNode }) {
    return <h2 id="dialog-title">{children}</h2>;
}

export function DialogDescription(props: ComponentProps<'p'>) {
    return <p {...props} />;
}
