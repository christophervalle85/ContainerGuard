import { formatDate } from './format';
export function Timestamp({
  value,
  precision = 'minute',
}: {
  value: string;
  precision?: 'date' | 'minute' | 'second';
}) {
  return <time dateTime={value}>{formatDate(value, precision)}</time>;
}
