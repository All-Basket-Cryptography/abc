export function seal(id: number, key: Uint8Array, iv: Uint8Array, input: Uint8Array): Uint8Array;
export function open(id: number, key: Uint8Array, iv: Uint8Array, input: Uint8Array): Uint8Array;
export function authenticate(id: number, key: Uint8Array, nonce: Uint8Array, aad: Uint8Array): Uint8Array;
export function verify(id: number, key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, tag: Uint8Array): boolean;
