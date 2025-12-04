# Project 2: Security Layer Implementation

## Design Choices

### State Machine Architecture
The security layer uses a state machine to manage the handshake protocol. States transition as follows:
- Client: `CLIENT_HELLO_SEND` → `SERVER_HELLO_AWAIT` → `FINISHED_SEND` → `DATA_STATE`
- Server: `CLIENT_HELLO_AWAIT` → `SERVER_HELLO_SEND` → `FINISHED_AWAIT` → `DATA_STATE`

### Key Management
- Ephemeral key pairs are generated for each session using ECDH (prime256v1 curve)
- The server's certificate private key is kept separate from the ephemeral key for proper signature generation
- Keys are derived using HKDF-SHA256 with the concatenated Client-Hello and Server-Hello as salt

### Message Caching
Client-Hello and Server-Hello messages are cached in their serialized TLV form for:
1. Computing handshake signatures
2. Deriving encryption/MAC keys (used as HKDF salt)
3. Computing the Finished transcript

### HMAC Computation
The MAC is computed over the TLV-serialized IV and Ciphertext (including their type-length headers), ensuring the entire authenticated structure is verified.

## Problems Encountered

### TLV Serialization for Signatures
Initially, I needed to ensure that signatures were computed over properly TLV-serialized data rather than raw bytes. The spec requires signing over serialized TLV representations, which include type and length bytes.

### Certificate Public Key vs Ephemeral Public Key
The Server-Hello contains two public keys: one inside the certificate (for signature verification) and one ephemeral key (for Diffie-Hellman). Care was taken to use the correct key for each purpose - certificate key for verifying the handshake signature, ephemeral key for deriving the shared secret.

### DNS Name Comparison
The certificate's DNS name may include a null terminator. The comparison logic handles both cases by checking for and removing the terminator before comparing with the expected hostname.

## Solutions

1. **Signature Data Construction**: Built signature data by concatenating serialized TLV messages, ensuring consistency between signing and verification.

2. **Key Separation**: Saved and restored the certificate private key before/after generating ephemeral keys to ensure correct key usage for signing vs key exchange.

3. **Flexible DNS Matching**: Implemented length-aware comparison that handles null-terminated and non-null-terminated DNS names.
