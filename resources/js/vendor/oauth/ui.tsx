import { type ComponentType, createContext, type ReactNode, useContext } from 'react';

/** A column of a list. */
export interface OAuthTableColumn<T> {
    id: string;
    header: string;
    cell: (row: T) => ReactNode;
    showFrom?: 'sm' | 'md' | 'lg' | '2xl';
    className?: string;
}

/** A list as the application draws all of its lists. */
export interface OAuthTableProps<T> {
    id: string;
    label: string;
    columns: OAuthTableColumn<T>[];
    rows: T[];
    rowKey: (row: T) => string | number;
    empty: string;
}

export type OAuthDataTable = <T extends object>(props: OAuthTableProps<T>) => ReactNode;

interface Parts {
    DataTable: OAuthDataTable;
    Logo?: ComponentType<{ className?: string }>;
}

const Ui = createContext<Parts | null>(null);

/**
 * Hands the application's table and logo to the package's pages below it, so the list of connected agents looks like
 * all of its lists and the consent page carries its logo.
 */
export function OAuthUi({ children, ...parts }: Parts & { children: ReactNode }) {
    return <Ui.Provider value={parts}>{children}</Ui.Provider>;
}

function useParts(): Parts {
    const parts = useContext(Ui);

    if (!parts) {
        throw new Error('laravel-rust-oauth: render its pages inside <OAuthUi DataTable={…}>.');
    }

    return parts;
}

export function useDataTable(): OAuthDataTable {
    return useParts().DataTable;
}

export function useLogo(): ComponentType<{ className?: string }> | undefined {
    return useParts().Logo;
}
