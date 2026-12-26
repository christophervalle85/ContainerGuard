import type { ReactNode } from 'react';
import { focusContainer } from './focus';
import { Icon } from './Icon';
/** Part of a page that couldn't load, while the rest still works. */
export function Trouble({
  title,
  detail,
  onRetry,
  children,
}: {
  title: string;
  detail: string;
  onRetry: () => void;
  children?: ReactNode;
}) {
  return (
    <div className="trouble">
      <div role="alert">
        <p className="trouble-title">
          <Icon name="warning" />
          {title}
        </p>
        <p>{detail}</p>
      </div>
      <button
        type="button"
        className="button-secondary"
        onClick={(event) => {
          focusContainer(event.currentTarget);
          onRetry();
        }}
      >
        Try again
      </button>
      {children}
    </div>
  );
}
