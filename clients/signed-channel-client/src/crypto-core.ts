import { base64ToBytes, toBase64 } from './base64.js';

/**
 * The suite this client speaks, named inside the signed registration blob. It must match the
 * server's ChannelSuites: "sc2" = ECDSA P-384 + SHA-512 signatures; server→browser data in a
 * hybrid envelope (AES-256-GCM, its key wrapped with RSA-OAEP-256 to a 2048-bit key).
 */
export const CHANNEL_SUITE = 'sc2';

/** Version of the hybrid envelope format (PublicKeyUtils HybridEnvelope) this client opens. */
const ENVELOPE_VERSION = 1;
const NONCE_LENGTH = 12;
const TAG_LENGTH = 16;

/**
 * WebCrypto operations for the signed channel — framework-agnostic. Algorithms
 * must match the server's suite (see CHANNEL_SUITE). Do not change them.
 *
 * Private keys are generated NON-extractable: page scripts (an XSS payload included)
 * can use them in place but can never read the key material out. For an asymmetric
 * pair `extractable` governs only the private key — the public halves stay exportable,
 * which is all registration needs. The RSA private key may only unwrap keys: each
 * message's AES key is unwrapped straight into a non-extractable CryptoKey, so it never
 * reaches JavaScript either.
 */
export class CryptoCore {
  async generateEncryptionKeyPair(): Promise<CryptoKeyPair> {
    return window.crypto.subtle.generateKey(
      {
        name: 'RSA-OAEP',
        modulusLength: 2048,
        publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
        hash: { name: 'SHA-256' },
      },
      false,
      // The public half gets 'encrypt' (its JWK key_ops, which the server checks); the
      // private half gets 'unwrapKey' only.
      ['encrypt', 'unwrapKey']
    );
  }

  async generateSigningKeyPair(): Promise<CryptoKeyPair> {
    return window.crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-384' },
      false,
      ['sign', 'verify']
    );
  }

  async exportPublicKey(keyPair: CryptoKeyPair): Promise<JsonWebKey> {
    return crypto.subtle.exportKey('jwk', keyPair.publicKey);
  }

  async signMessage(hashAlgorithm: string, message: string, privateKey: CryptoKey): Promise<Uint8Array> {
    const encodedMessage = new TextEncoder().encode(message);
    const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: hashAlgorithm }, privateKey, encodedMessage);
    return new Uint8Array(signature);
  }

  /**
   * Opens a hybrid envelope (version 1):
   * 0x01 · wrapped-key length (2 bytes, big-endian) · wrapped key · 12-byte nonce · ciphertext · 16-byte tag.
   * The header (version, length, wrapped key) is the AES-GCM additional data, so any altered byte fails.
   * Throws on a malformed, altered or other-version envelope.
   */
  async decryptMessage(envelope: Uint8Array, privateKey: CryptoKey): Promise<string> {
    if (envelope.length < 3 + NONCE_LENGTH + TAG_LENGTH || envelope[0] !== ENVELOPE_VERSION) {
      throw new Error('Not a version 1 envelope');
    }
    const wrappedLength = new DataView(envelope.buffer, envelope.byteOffset, envelope.byteLength).getUint16(1); // big-endian
    const headerLength = 3 + wrappedLength;
    if (wrappedLength === 0 || envelope.length < headerLength + NONCE_LENGTH + TAG_LENGTH) {
      throw new Error('Truncated envelope');
    }
    const aesKey = await crypto.subtle.unwrapKey(
      'raw',
      envelope.subarray(3, headerLength) as BufferSource,
      privateKey,
      { name: 'RSA-OAEP' },
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
    const plaintext = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: envelope.subarray(headerLength, headerLength + NONCE_LENGTH) as BufferSource,
        additionalData: envelope.subarray(0, headerLength) as BufferSource,
        tagLength: TAG_LENGTH * 8,
      },
      aesKey,
      envelope.subarray(headerLength + NONCE_LENGTH) as BufferSource
    );
    return new TextDecoder().decode(plaintext);
  }

  async decryptEncryptedStringAsBase64(encryptedStringAsBase64: string, privateKey: CryptoKey): Promise<string | null> {
    try {
      return await this.decryptMessage(base64ToBytes(encryptedStringAsBase64), privateKey);
    } catch (e) {
      console.error('Decryption failed:', e);
      return null;
    }
  }

  base64Stringify(json: unknown): string {
    return toBase64(JSON.stringify(json));
  }
}
