/** Keep keyboard focus nearby when the pressed button is about to disappear. */
export function focusContainer(button: HTMLElement) {
  button.parentElement?.closest<HTMLElement>('[tabindex]')?.focus();
}
