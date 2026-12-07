import { type ComponentProps } from 'react';

export function Checkbox({
    onCheckedChange,
    ...props
}: Omit<ComponentProps<'input'>, 'type'> & { onCheckedChange?: (checked: boolean | 'indeterminate') => void }) {
    return <input type="checkbox" onChange={(event) => onCheckedChange?.(event.target.checked)} {...props} />;
}
