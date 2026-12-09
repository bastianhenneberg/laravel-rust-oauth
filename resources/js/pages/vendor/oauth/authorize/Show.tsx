import { router, useForm, usePage } from '@inertiajs/react';
import { type FormEvent } from 'react';

import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Field, FieldDescription, FieldError, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field';

import { DecisionFrame } from '../../../../vendor/oauth/frame';
import { useTranslation } from '../../../../vendor/oauth/i18n';

/** A scope the agent asks for, ticked when the person may give it and the application ticks it for new tokens. */
interface Scope {
    name: string;
    label: string;
    checked: boolean;
    available: boolean;
}

interface Consent {
    authorization: string;
    client: { name: string; host: string | null; kind: 'public' | 'document' };
    redirect_host: string;
    redirects_to_this_device: boolean;
    scopes: Scope[];
    approve: string;
    deny: string;
}

// The one decision of a sign-in: who asks, where the browser goes afterwards, and what the agent may do. Allowing
// and refusing both leave the application, so the server answers with the agent's address and Inertia follows it.
export default function Show({ consent }: { consent: Consent }) {
    const { t, label } = useTranslation();
    const app = String(usePage<{ name?: string }>().props.name ?? '');
    const form = useForm({
        authorization: consent.authorization,
        scopes: consent.scopes.filter((scope) => scope.checked).map((scope) => scope.name),
    });

    function toggle(name: string, checked: boolean) {
        form.setData(
            'scopes',
            checked ? [...form.data.scopes, name] : form.data.scopes.filter((scope) => scope !== name),
        );
    }

    function allow(event: FormEvent) {
        event.preventDefault();
        form.post(consent.approve);
    }

    function deny() {
        router.delete(consent.deny, { data: { authorization: consent.authorization } });
    }

    return (
        <DecisionFrame
            title={t('oauth.authorize.title', { client: consent.client.name })}
            description={t('oauth.authorize.description', { client: consent.client.name, app })}
        >
            <form onSubmit={allow} className="grid gap-6">
                <div className="grid gap-1 text-sm text-muted-foreground">
                    <p>
                        {consent.client.host
                            ? t('oauth.authorize.published_by', { host: consent.client.host })
                            : t('oauth.authorize.registered')}
                    </p>
                    <p>{t('oauth.authorize.goes_back', { host: consent.redirect_host })}</p>
                    <p>{t('oauth.authorize.sent_link')}</p>
                </div>

                {consent.redirects_to_this_device && (
                    <Alert>
                        <AlertDescription>{t('oauth.authorize.this_device')}</AlertDescription>
                    </Alert>
                )}

                <FieldSet data-invalid={form.errors.scopes ? true : undefined}>
                    <FieldLegend variant="label">{t('oauth.authorize.scopes')}</FieldLegend>
                    <FieldDescription>{t('oauth.authorize.scopes_hint')}</FieldDescription>
                    {consent.scopes.map((scope) => (
                        <Field key={scope.name} orientation="horizontal" data-disabled={!scope.available || undefined}>
                            <Checkbox
                                id={`scope-${scope.name}`}
                                checked={form.data.scopes.includes(scope.name)}
                                disabled={!scope.available}
                                onCheckedChange={(checked) => toggle(scope.name, checked === true)}
                            />
                            <div className="grid gap-1">
                                <FieldLabel htmlFor={`scope-${scope.name}`}>{label(scope.label)}</FieldLabel>
                                {!scope.available && (
                                    <FieldDescription>{t('oauth.authorize.not_yours')}</FieldDescription>
                                )}
                            </div>
                        </Field>
                    ))}
                    <FieldError>{form.errors.scopes}</FieldError>
                </FieldSet>

                <div className="grid gap-3">
                    <Button
                        type="submit"
                        className="w-full"
                        disabled={form.processing || form.data.scopes.length === 0}
                    >
                        {t('oauth.authorize.allow')}
                    </Button>
                    <Button
                        type="button"
                        variant="outline"
                        className="w-full"
                        disabled={form.processing}
                        onClick={deny}
                    >
                        {t('oauth.authorize.deny')}
                    </Button>
                </div>
            </form>
        </DecisionFrame>
    );
}
