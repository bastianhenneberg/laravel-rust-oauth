import { router, setLayoutProps, usePage } from '@inertiajs/react';
import { useEffect, useState } from 'react';

import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import {
    Dialog,
    DialogContent,
    DialogDescription,
    DialogFooter,
    DialogHeader,
    DialogTitle,
} from '@/components/ui/dialog';
import { type OauthListedConnection, type PageProps } from '@/wayfinder/pages';

import { PageHeader } from '../../../../vendor/oauth/frame';
import { useTranslation } from '../../../../vendor/oauth/i18n';
import { type OAuthTableColumn, useDataTable } from '../../../../vendor/oauth/ui';

// The agents the signed-in person connected, each with what it may do and a button that ends it at once.
export default function Index({ connections, limit }: PageProps<'vendor/oauth/connections/Index'>) {
    const { t, locale } = useTranslation();
    const DataTable = useDataTable();
    const { url } = usePage();
    const title = t('oauth.connections.title');
    // The agent stays chosen while the dialog fades out, so its title keeps the name until it is gone.
    const [leaving, setLeaving] = useState<OauthListedConnection | null>(null);
    const [asking, setAsking] = useState(false);
    const [processing, setProcessing] = useState(false);
    const date = (value: string) => new Date(value).toLocaleDateString(locale, { dateStyle: 'medium' });

    useEffect(() => {
        setLayoutProps({ breadcrumbs: [{ title, href: url }] });
    }, [title, url]);

    function disconnect() {
        if (!leaving) {
            return;
        }
        router.delete(leaving.disconnect, {
            preserveScroll: true,
            onStart: () => setProcessing(true),
            onFinish: () => {
                setProcessing(false);
                setAsking(false);
            },
        });
    }

    const columns: OAuthTableColumn<OauthListedConnection>[] = [
        {
            id: 'agent',
            header: t('oauth.connections.agent'),
            cell: (connection) => (
                <div className="grid min-w-32">
                    <span className="font-medium wrap-anywhere">{connection.client}</span>
                    {connection.host && <span className="text-xs text-muted-foreground">{connection.host}</span>}
                    {/* Where the column of the scopes is hidden, they stand here under its name. */}
                    <div className="mt-2 grid gap-1 md:hidden">
                        <span className="text-xs text-muted-foreground">{t('oauth.connections.scopes')}</span>
                        <Scopes scopes={connection.scopes} />
                    </div>
                </div>
            ),
        },
        {
            id: 'scopes',
            header: t('oauth.connections.scopes'),
            showFrom: 'md',
            cell: (connection) => <Scopes scopes={connection.scopes} />,
        },
        {
            id: 'connected',
            header: t('oauth.connections.connected'),
            showFrom: 'lg',
            cell: (connection) => date(connection.created_at),
        },
        {
            id: 'used',
            header: t('oauth.connections.used'),
            showFrom: 'sm',
            cell: (connection) => date(connection.used_at),
        },
        {
            id: 'ends',
            header: t('oauth.connections.ends'),
            showFrom: 'lg',
            cell: (connection) => date(connection.expires_at),
        },
        {
            id: 'actions',
            header: '',
            className: 'text-right',
            cell: (connection) => (
                <Button
                    variant="outline"
                    size="sm"
                    aria-label={t('oauth.connections.disconnect_agent', { client: connection.client })}
                    onClick={() => {
                        setLeaving(connection);
                        setAsking(true);
                    }}
                >
                    {t('oauth.connections.disconnect')}
                </Button>
            ),
        },
    ];

    return (
        <div className="grid gap-8">
            <PageHeader title={title} description={t('oauth.connections.description')} />
            <DataTable
                id="oauth-connections"
                label={title}
                columns={columns}
                rows={connections}
                rowKey={(connection) => connection.id}
                empty={t('oauth.connections.empty')}
            />
            <p className="text-sm text-muted-foreground">{t('oauth.connections.limit', { count: limit })}</p>

            <Dialog open={asking} onOpenChange={(open) => !open && !processing && setAsking(false)}>
                <DialogContent>
                    <DialogHeader>
                        <DialogTitle>
                            <span className="wrap-anywhere">
                                {t('oauth.connections.confirm_title', { client: leaving?.client ?? '' })}
                            </span>
                        </DialogTitle>
                        <DialogDescription>{t('oauth.connections.confirm_description')}</DialogDescription>
                    </DialogHeader>
                    <DialogFooter>
                        <Button variant="outline" onClick={() => setAsking(false)}>
                            {t('oauth.connections.cancel')}
                        </Button>
                        <Button variant="destructive" disabled={processing} onClick={disconnect}>
                            {t('oauth.connections.disconnect')}
                        </Button>
                    </DialogFooter>
                </DialogContent>
            </Dialog>
        </div>
    );
}

function Scopes({ scopes }: Pick<OauthListedConnection, 'scopes'>) {
    const { label } = useTranslation();

    return (
        <div className="flex flex-wrap gap-1">
            {scopes.map((scope) => (
                // A badge is one line high and cuts off the rest: a long label takes a second line instead.
                <Badge key={scope.name} variant="secondary" className="h-auto whitespace-normal">
                    {scope.label ? label(scope.label) : scope.name}
                </Badge>
            ))}
        </div>
    );
}
