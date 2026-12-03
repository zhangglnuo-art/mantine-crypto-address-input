# mantine-crypto-address-input

Mantine v7/v8+ `<CryptoAddressInput />` React extension for zero-telemetry, deterministic pre-flight cryptocurrency address checksum, memo tag, and address-poisoning validation across 12 blockchain families.

Interactive client-side reference & documentation: https://allswap.io/tools/address-validator

## Installation

```bash
npm install mantine-crypto-address-input @mantine/core @mantine/hooks
```

## Usage

```tsx
import { useState } from 'react';
import { CryptoAddressInput } from 'mantine-crypto-address-input';

export function WalletField() {
  const [address, setAddress] = useState('');

  return (
    <CryptoAddressInput
      label="Recipient Address"
      chain="BTC"
      value={address}
      memo=""
      trustedAddress="bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
      onChange={(next, validation) => {
        setAddress(next);
        console.log(validation.valid, validation.format);
      }}
    />
  );
}
```

## Supported Chains

- `EVM` (with EIP-55 / alias normalization for `ETH`, `BASE`, `ARB`, `OP`, `LINEA`, `INK`, `MATIC`, `BSC`)
- `BTC` (`Base58Check` P2PKH/P2SH + `Bech32`/`Bech32m`)
- `SOL`, `XRP` (Base58Check + Destination Tag), `XLM` (StrKey CRC16-XModem + 28-byte Memo)
- `ATOM`, `TON` (Base64url CRC16 & raw), `TRX`, `SUI`, `APT`, `HBAR`, `EOS`

## License

MIT © AllSwap Security Labs
