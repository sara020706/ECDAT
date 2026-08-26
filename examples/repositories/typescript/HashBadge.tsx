/**
 * TSX: JSX syntax combined with TypeScript types.
 *
 * The TSX grammar is a third distinct grammar -- neither the JavaScript nor the plain
 * TypeScript parser handles JSX elements plus type annotations together. Crypto calls
 * appear inside JSX callbacks and generic components here, so a finding requires the
 * parser to have handled both layers.
 */

import React, { useCallback, useMemo, useState } from 'react';
import { createHash, createHmac } from 'node:crypto';
import jwt from 'jsonwebtoken';

interface Props {
  readonly label: string;
  readonly algorithm?: 'sha256' | 'md5' | 'sha512';
  onDigest?: (digest: string) => void;
}

type Status = 'idle' | 'hashing' | 'done';

/** Generic component -- `<T,>` disambiguation is TSX-specific syntax. */
function GenericValue<T extends string>({ value }: { value: T }): JSX.Element {
  return <code>{value}</code>;
}

export const HashBadge: React.FC<Props> = ({ label, algorithm = 'sha256', onDigest }) => {
  const [digest, setDigest] = useState<string | null>(null);
  const [status, setStatus] = useState<Status>('idle');

  /** SHA-256 inside a useCallback with a type parameter. */
  const compute = useCallback(
    (value: string): string => createHash('sha256').update(value).digest('hex'),
    [],
  );

  /** MD5 inside a memo -- deliberately weak, and inside JSX-adjacent code. */
  const legacyDigest = useMemo<string>(
    () => createHash('md5').update(label).digest('hex'),
    [label],
  );

  const authenticated = useMemo<string>(
    () => createHmac('sha512', Buffer.from('demo-key')).update(label).digest('hex'),
    [label],
  );

  const handleClick = (): void => {
    setStatus('hashing');
    const next = compute(label);
    setDigest(next);
    onDigest?.(next);
    setStatus('done');
  };

  return (
    <div className="hash-badge" onClick={handleClick} data-status={status}>
      <span className="label">{label}</span>
      <GenericValue<string> value={legacyDigest.slice(0, 8)} />
      {digest && <code className="digest">{digest.slice(0, 16)}</code>}
      <small>{authenticated.slice(0, 8)}</small>
      {status === 'hashing' ? <em>working…</em> : null}
    </div>
  );
};

/** JWT issued from a TSX module. */
export function issueSessionToken(userId: string, secret: string): string {
  return jwt.sign({ sub: userId }, secret, { algorithm: 'HS256' });
}

export default HashBadge;
