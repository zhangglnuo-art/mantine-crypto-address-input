import { useMemo } from 'react';
import { TextInput, type TextInputProps } from '@mantine/core';
import {
  validateCryptoAddress,
  type ValidationResult,
} from './validator.js';

export type SupportedChain =
  | 'EVM'
  | 'BTC'
  | 'SOL'
  | 'XRP'
  | 'XLM'
  | 'ATOM'
  | 'TON'
  | 'TRX'
  | 'SUI'
  | 'APT'
  | 'HBAR'
  | 'EOS';

export interface CryptoAddressInputProps
  extends Omit<TextInputProps, 'value' | 'onChange'> {
  /** Target blockchain code (e.g. BTC, EVM, SOL, XRP, XLM, ATOM, TON, TRX, SUI, APT, HBAR, EOS). */
  chain: SupportedChain | string;
  /** Controlled wallet address string. */
  value: string;
  /** Controlled change handler returning both raw string and deterministic validation result. */
  onChange: (value: string, validation: ValidationResult) => void;
  /** Optional known recipient address to guard against clipboard address-poisoning lookalikes. */
  trustedAddress?: string;
  /** Optional destination tag or memo for tag-bearing chains (XRP, XLM, ATOM, TON, HBAR, EOS). */
  memo?: string;
  /** Optional validation callback invoked whenever the input changes. */
  onValidationChange?: (result: ValidationResult) => void;
}

/**
 * Mantine TextInput extension providing zero-telemetry, deterministic multi-chain
 * crypto address syntax, checksum, memo tag, and address-poisoning validation.
 */
export function CryptoAddressInput({
  chain,
  value,
  onChange,
  trustedAddress = '',
  memo = '',
  onValidationChange,
  error,
  description,
  ...rest
}: CryptoAddressInputProps) {
  const result = useMemo(
    () => validateCryptoAddress(chain, value, memo, trustedAddress),
    [chain, value, memo, trustedAddress]
  );

  const computedError =
    error ??
    (value.trim().length > 0 && !result.valid ? result.message : undefined);

  const computedDescription =
    description ??
    (value.trim().length > 0 && result.valid ? result.message : undefined);

  return (
    <TextInput
      {...rest}
      value={value}
      error={computedError}
      description={computedDescription}
      onChange={(event) => {
        const next = event.currentTarget.value;
        const nextValidation = validateCryptoAddress(
          chain,
          next,
          memo,
          trustedAddress
        );
        onValidationChange?.(nextValidation);
        onChange(next, nextValidation);
      }}
    />
  );
}
