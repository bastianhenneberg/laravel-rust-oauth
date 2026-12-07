import { type ComponentProps } from 'react';

export function Field({
    orientation: _orientation,
    ...props
}: ComponentProps<'div'> & { orientation?: 'vertical' | 'horizontal' }) {
    return <div {...props} />;
}

export function FieldGroup(props: ComponentProps<'div'>) {
    return <div {...props} />;
}

export function FieldContent(props: ComponentProps<'div'>) {
    return <div {...props} />;
}

export function FieldSet(props: ComponentProps<'fieldset'>) {
    return <fieldset {...props} />;
}

export function FieldLegend({
    variant: _variant,
    ...props
}: ComponentProps<'legend'> & { variant?: 'legend' | 'label' }) {
    return <legend {...props} />;
}

export function FieldLabel(props: ComponentProps<'label'>) {
    return <label {...props} />;
}

export function FieldDescription(props: ComponentProps<'p'>) {
    return <p {...props} />;
}

export function FieldError({ children }: ComponentProps<'div'>) {
    return children ? <p role="alert">{children}</p> : null;
}
