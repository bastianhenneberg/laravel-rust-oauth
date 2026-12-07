import { type ComponentProps } from 'react';

export function Alert(props: ComponentProps<'div'>) {
    return <div role="alert" {...props} />;
}

export function AlertDescription(props: ComponentProps<'div'>) {
    return <div {...props} />;
}
