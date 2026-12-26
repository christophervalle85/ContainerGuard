import { describe, expect, it } from 'vitest';
import {
  imageRepository,
  isSupportedImageReference,
  scanFormPath,
  shortImageName,
} from './reference';

describe('supported image references', () => {
  it.each([
    'docker.io/library/alpine:3.20',
    'docker.io/alpine:tag',
    '  docker.io/org/image:TAG_1  ',
  ])('accepts %s', (value) => {
    expect(isSupportedImageReference(value)).toBe(true);
  });
  it.each([
    'ghcr.io/org/image:tag',
    'https://docker.io/library/alpine:tag',
    'docker.io/user:password@host:tag',
    'docker.io/library/alpine',
    'docker.io/library/../alpine:tag',
    'docker.io/library/alpine:bad\ntag',
    'docker.io/library/alpine@sha256:' + 'a'.repeat(64),
    'docker.io/library/alpine:' + 'a'.repeat(129),
    'docker.io/' + 'a'.repeat(500) + ':tag',
  ])('rejects %s', (value) => {
    expect(isSupportedImageReference(value)).toBe(false);
  });
});

describe('image names', () => {
  it.each([
    ['docker.io/library/nginx:1.14.2', 'nginx:1.14.2'],
    ['docker.io/grafana/grafana:11.0.0', 'grafana/grafana:11.0.0'],
  ])('shortens %s', (reference, expected) => {
    expect(shortImageName(reference)).toBe(expected);
  });
  it('separates the repository from the tag', () => {
    expect(imageRepository('docker.io/library/nginx:1.14.2')).toBe(
      'docker.io/library/nginx',
    );
  });
  it('keeps a whole reference inside one query parameter', () => {
    const image = 'docker.io/a&b=c#d:1 +2';
    const url = new URL(scanFormPath(image), 'http://dashboard.test');
    expect([...url.searchParams]).toEqual([['image', image]]);
    expect(url.hash).toBe('');
  });
});
