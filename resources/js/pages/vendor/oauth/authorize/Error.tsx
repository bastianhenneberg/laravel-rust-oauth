import { DecisionFrame } from '../../../../vendor/oauth/frame';
import { useTranslation } from '../../../../vendor/oauth/i18n';

type Reason = 'malformed' | 'unknown_client' | 'redirect_uri' | 'expired' | 'refused';

// A sign-in that can't go back to its agent, because the agent or its address can't be trusted: the page says why,
// and sends the browser nowhere.
export default function AuthorizationError({ reason }: { reason: Reason }) {
    const { t } = useTranslation();

    return (
        <DecisionFrame title={t('oauth.error.title')}>
            <p className="text-center text-sm text-muted-foreground">{t(`oauth.error.${reason}`)}</p>
        </DecisionFrame>
    );
}
