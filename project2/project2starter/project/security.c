#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include "consts.h"
#include "io.h"
#include "libsecurity.h"

int state_sec = 0;     // Current state for handshake
char* hostname = NULL; // For client: storing inputted hostname
EVP_PKEY* priv_key = NULL;

// Cached serialized messages for key derivation
uint8_t client_hello_buf[500];
uint16_t client_hello_len = 0;
uint8_t server_hello_buf[500];
uint16_t server_hello_len = 0;

bool inc_mac = false;  // For testing only: send incorrect MACs

// Helper to read big-endian 64-bit value
static uint64_t read_be_uint64(const uint8_t* buf) {
    uint64_t val = 0;
    for (int i = 0; i < 8; i++) {
        val = (val << 8) | buf[i];
    }
    return val;
}

void init_sec(int initial_state, char* host, bool bad_mac) {
    state_sec = initial_state;
    hostname = host;
    inc_mac = bad_mac;
    init_io();

    if (state_sec == CLIENT_CLIENT_HELLO_SEND) {
        // Client: load CA public key for later verification
        load_ca_public_key("ca_public_key.bin");
    } else if (state_sec == SERVER_CLIENT_HELLO_AWAIT) {
        // Server: load certificate and private key
        load_certificate("server_cert.bin");
        load_private_key("server_key.bin");
    }
}

ssize_t input_sec(uint8_t* buf, size_t max_length) {
    switch (state_sec) {
    case CLIENT_CLIENT_HELLO_SEND: {
        // Generate ephemeral key pair
        generate_private_key();
        derive_public_key();

        // Create Client Hello
        tlv* ch = create_tlv(CLIENT_HELLO);

        // Add nonce
        tlv* nn = create_tlv(NONCE);
        uint8_t nonce[NONCE_SIZE];
        generate_nonce(nonce, NONCE_SIZE);
        add_val(nn, nonce, NONCE_SIZE);
        add_tlv(ch, nn);

        // Add public key
        tlv* pk = create_tlv(PUBLIC_KEY);
        add_val(pk, public_key, pub_key_size);
        add_tlv(ch, pk);

        // Serialize and cache
        client_hello_len = serialize_tlv(client_hello_buf, ch);
        memcpy(buf, client_hello_buf, client_hello_len);

        free_tlv(ch);

        // Transition to waiting for Server Hello
        state_sec = CLIENT_SERVER_HELLO_AWAIT;
        return client_hello_len;
    }
    case SERVER_SERVER_HELLO_SEND: {
        // Generate ephemeral key pair for DH FIRST
        generate_private_key();
        priv_key = get_private_key();
        derive_public_key();

        // Now reload the certificate's private key for signing
        load_private_key("server_key.bin");

        // Create Server Hello
        tlv* sh = create_tlv(SERVER_HELLO);

        // Add nonce
        tlv* nn = create_tlv(NONCE);
        uint8_t nonce[NONCE_SIZE];
        generate_nonce(nonce, NONCE_SIZE);
        add_val(nn, nonce, NONCE_SIZE);
        add_tlv(sh, nn);

        // Add certificate (already TLV-encoded from file)
        tlv* cert_tlv = deserialize_tlv(certificate, cert_size);
        add_tlv(sh, cert_tlv);

        // Add ephemeral public key
        tlv* pk = create_tlv(PUBLIC_KEY);
        add_val(pk, public_key, pub_key_size);
        add_tlv(sh, pk);

        // Create handshake signature over: Client-Hello || Nonce || Certificate || Public-Key
        uint8_t sign_data[2000];
        uint16_t sign_len = 0;
        memcpy(sign_data + sign_len, client_hello_buf, client_hello_len);
        sign_len += client_hello_len;
        sign_len += serialize_tlv(sign_data + sign_len, nn);
        // Serialize certificate for signing
        uint8_t cert_buf[500];
        uint16_t cert_buf_len = serialize_tlv(cert_buf, cert_tlv);
        memcpy(sign_data + sign_len, cert_buf, cert_buf_len);
        sign_len += cert_buf_len;
        sign_len += serialize_tlv(sign_data + sign_len, pk);

        // Sign with certificate private key (already loaded via load_private_key)
        uint8_t signature[255];
        size_t sig_size = sign(signature, sign_data, sign_len);

        tlv* hs_sig = create_tlv(HANDSHAKE_SIGNATURE);
        add_val(hs_sig, signature, sig_size);
        add_tlv(sh, hs_sig);

        // Serialize Server Hello
        server_hello_len = serialize_tlv(server_hello_buf, sh);
        memcpy(buf, server_hello_buf, server_hello_len);

        // Now derive keys using ephemeral private key
        set_private_key(priv_key);

        // Load client's ephemeral public key from cached Client Hello
        tlv* ch = deserialize_tlv(client_hello_buf, client_hello_len);
        tlv* client_pk = get_tlv(ch, PUBLIC_KEY);
        load_peer_public_key(client_pk->val, client_pk->length);

        // Derive shared secret and keys
        derive_secret();

        // Salt is Client-Hello + Server-Hello
        uint8_t salt[1000];
        memcpy(salt, client_hello_buf, client_hello_len);
        memcpy(salt + client_hello_len, server_hello_buf, server_hello_len);
        derive_keys(salt, client_hello_len + server_hello_len);

        free_tlv(ch);
        free_tlv(sh);

        // Transition to waiting for Finished
        state_sec = SERVER_FINISHED_AWAIT;
        return server_hello_len;
    }
    case CLIENT_FINISHED_SEND: {
        // Compute transcript: HMAC of Client-Hello + Server-Hello
        uint8_t salt[1000];
        memcpy(salt, client_hello_buf, client_hello_len);
        memcpy(salt + client_hello_len, server_hello_buf, server_hello_len);

        uint8_t transcript[MAC_SIZE];
        hmac(transcript, salt, client_hello_len + server_hello_len);

        // Create Finished message
        tlv* fin = create_tlv(FINISHED);
        tlv* tr = create_tlv(TRANSCRIPT);
        add_val(tr, transcript, MAC_SIZE);
        add_tlv(fin, tr);

        uint16_t len = serialize_tlv(buf, fin);
        free_tlv(fin);

        // Transition to data state
        state_sec = DATA_STATE;
        return len;
    }
    case DATA_STATE: {
        // Calculate max plaintext size
        // Max payload = max_length
        // DATA header = 2-3 bytes, IV = 18 bytes, MAC = 34 bytes, Ciphertext header = 2-3 bytes
        // Reserve space for headers and crypto overhead
        size_t overhead = 3 + 18 + 34 + 3;  // Conservative estimate
        size_t max_ciphertext = max_length - overhead;
        // Round down to multiple of 16, then subtract 1 to avoid extra padding block
        size_t max_plaintext = ((max_ciphertext / 16) * 16) - 1;
        if (max_plaintext > 943) max_plaintext = 943;  // Cap per spec

        uint8_t plaintext[1024];
        ssize_t plain_len = input_io(plaintext, max_plaintext);
        if (plain_len <= 0) return 0;

        // Encrypt
        uint8_t iv[IV_SIZE];
        uint8_t ciphertext[1024];
        size_t cipher_len = encrypt_data(iv, ciphertext, plaintext, plain_len);

        // Build Data TLV
        tlv* data = create_tlv(DATA);

        tlv* iv_tlv = create_tlv(IV);
        add_val(iv_tlv, iv, IV_SIZE);
        add_tlv(data, iv_tlv);

        tlv* ct_tlv = create_tlv(CIPHERTEXT);
        add_val(ct_tlv, ciphertext, cipher_len);
        add_tlv(data, ct_tlv);

        // Compute MAC over serialized IV + Ciphertext TLVs
        uint8_t mac_data[1100];
        uint16_t mac_data_len = 0;
        mac_data_len += serialize_tlv(mac_data, iv_tlv);
        mac_data_len += serialize_tlv(mac_data + mac_data_len, ct_tlv);

        uint8_t mac_digest[MAC_SIZE];
        hmac(mac_digest, mac_data, mac_data_len);

        // For testing: corrupt MAC if inc_mac is set
        if (inc_mac) {
            mac_digest[0] ^= 0xFF;
        }

        tlv* mac_tlv = create_tlv(MAC);
        add_val(mac_tlv, mac_digest, MAC_SIZE);
        add_tlv(data, mac_tlv);

        uint16_t len = serialize_tlv(buf, data);
        free_tlv(data);

        return len;
    }
    default:
        return 0;
    }
}

void output_sec(uint8_t* buf, size_t length) {
    switch (state_sec) {
    case SERVER_CLIENT_HELLO_AWAIT: {
        // Parse and cache Client Hello
        tlv* ch = deserialize_tlv(buf, length);
        if (ch == NULL || ch->type != CLIENT_HELLO) {
            exit(6);  // Unexpected message
        }

        memcpy(client_hello_buf, buf, length);
        client_hello_len = length;

        free_tlv(ch);

        // Transition to send Server Hello
        state_sec = SERVER_SERVER_HELLO_SEND;
        break;
    }
    case CLIENT_SERVER_HELLO_AWAIT: {
        // Parse Server Hello
        tlv* sh = deserialize_tlv(buf, length);
        if (sh == NULL || sh->type != SERVER_HELLO) {
            exit(6);  // Unexpected message
        }

        // Cache Server Hello
        memcpy(server_hello_buf, buf, length);
        server_hello_len = length;

        // Extract components
        tlv* nonce_tlv = get_tlv(sh, NONCE);
        tlv* cert_tlv = get_tlv(sh, CERTIFICATE);
        tlv* pk_tlv = get_tlv(sh, PUBLIC_KEY);
        tlv* hs_sig_tlv = get_tlv(sh, HANDSHAKE_SIGNATURE);

        if (!nonce_tlv || !cert_tlv || !pk_tlv || !hs_sig_tlv) {
            exit(6);
        }

        // Extract certificate components
        tlv* dns_tlv = get_tlv(cert_tlv, DNS_NAME);
        tlv* cert_pk_tlv = get_tlv(cert_tlv, PUBLIC_KEY);
        tlv* lifetime_tlv = get_tlv(cert_tlv, LIFETIME);
        tlv* cert_sig_tlv = get_tlv(cert_tlv, SIGNATURE);

        if (!dns_tlv || !cert_pk_tlv || !lifetime_tlv || !cert_sig_tlv) {
            exit(1);  // Bad certificate
        }

        // 1. Verify certificate was signed by CA
        // Signature is over: DNS-Name || Public-Key || Lifetime (all TLV serialized)
        uint8_t cert_sign_data[500];
        uint16_t cert_sign_len = 0;
        cert_sign_len += serialize_tlv(cert_sign_data, dns_tlv);
        cert_sign_len += serialize_tlv(cert_sign_data + cert_sign_len, cert_pk_tlv);
        cert_sign_len += serialize_tlv(cert_sign_data + cert_sign_len, lifetime_tlv);

        int cert_verify = verify(cert_sig_tlv->val, cert_sig_tlv->length,
                                  cert_sign_data, cert_sign_len, ec_ca_public_key);
        if (cert_verify != 1) {
            exit(1);  // Bad certificate
        }

        // 2. Verify certificate lifetime
        uint64_t not_before = read_be_uint64(lifetime_tlv->val);
        uint64_t not_after = read_be_uint64(lifetime_tlv->val + 8);
        time_t now = time(NULL);
        if ((uint64_t)now < not_before || (uint64_t)now > not_after) {
            exit(1);  // Certificate expired or not yet valid
        }

        // 3. Verify DNS name matches expected hostname
        // DNS name may or may not have null terminator
        size_t hostname_len = strlen(hostname);
        size_t dns_len = dns_tlv->length;
        // Remove null terminator from comparison if present
        if (dns_len > 0 && dns_tlv->val[dns_len - 1] == '\0') {
            dns_len--;
        }
        if (dns_len != hostname_len || memcmp(dns_tlv->val, hostname, hostname_len) != 0) {
            exit(2);  // Bad DNS name
        }

        // 4. Verify handshake signature
        // Signature is over: Client-Hello || Nonce || Certificate || Public-Key
        uint8_t hs_sign_data[2000];
        uint16_t hs_sign_len = 0;
        memcpy(hs_sign_data, client_hello_buf, client_hello_len);
        hs_sign_len += client_hello_len;
        hs_sign_len += serialize_tlv(hs_sign_data + hs_sign_len, nonce_tlv);
        hs_sign_len += serialize_tlv(hs_sign_data + hs_sign_len, cert_tlv);
        hs_sign_len += serialize_tlv(hs_sign_data + hs_sign_len, pk_tlv);

        // Load certificate's public key for verification
        load_peer_public_key(cert_pk_tlv->val, cert_pk_tlv->length);
        int hs_verify = verify(hs_sig_tlv->val, hs_sig_tlv->length,
                                hs_sign_data, hs_sign_len, ec_peer_public_key);
        if (hs_verify != 1) {
            exit(3);  // Bad signature
        }

        // 5. Derive shared secret using server's ephemeral public key
        load_peer_public_key(pk_tlv->val, pk_tlv->length);
        derive_secret();

        // 6. Derive keys
        uint8_t salt[1000];
        memcpy(salt, client_hello_buf, client_hello_len);
        memcpy(salt + client_hello_len, server_hello_buf, server_hello_len);
        derive_keys(salt, client_hello_len + server_hello_len);

        free_tlv(sh);

        // Transition to send Finished
        state_sec = CLIENT_FINISHED_SEND;
        break;
    }
    case SERVER_FINISHED_AWAIT: {
        // Parse Finished message
        tlv* fin = deserialize_tlv(buf, length);
        if (fin == NULL || fin->type != FINISHED) {
            exit(6);  // Unexpected message
        }

        tlv* tr_tlv = get_tlv(fin, TRANSCRIPT);
        if (!tr_tlv || tr_tlv->length != MAC_SIZE) {
            exit(4);  // Bad transcript
        }

        // Compute our own transcript
        uint8_t salt[1000];
        memcpy(salt, client_hello_buf, client_hello_len);
        memcpy(salt + client_hello_len, server_hello_buf, server_hello_len);

        uint8_t our_transcript[MAC_SIZE];
        hmac(our_transcript, salt, client_hello_len + server_hello_len);

        // Compare transcripts
        if (memcmp(tr_tlv->val, our_transcript, MAC_SIZE) != 0) {
            exit(4);  // Bad transcript
        }

        free_tlv(fin);

        // Transition to data state
        state_sec = DATA_STATE;
        break;
    }
    case DATA_STATE: {
        // Parse Data message
        tlv* data = deserialize_tlv(buf, length);
        if (data == NULL || data->type != DATA) {
            exit(6);  // Unexpected message
        }

        tlv* iv_tlv = get_tlv(data, IV);
        tlv* ct_tlv = get_tlv(data, CIPHERTEXT);
        tlv* mac_tlv = get_tlv(data, MAC);

        if (!iv_tlv || !ct_tlv || !mac_tlv) {
            exit(5);  // Bad MAC (malformed)
        }

        // Verify MAC over serialized IV + Ciphertext TLVs
        uint8_t mac_data[1100];
        uint16_t mac_data_len = 0;
        mac_data_len += serialize_tlv(mac_data, iv_tlv);
        mac_data_len += serialize_tlv(mac_data + mac_data_len, ct_tlv);

        uint8_t computed_mac[MAC_SIZE];
        hmac(computed_mac, mac_data, mac_data_len);

        if (memcmp(mac_tlv->val, computed_mac, MAC_SIZE) != 0) {
            exit(5);  // Bad MAC
        }

        // Decrypt
        uint8_t plaintext[1024];
        size_t plain_len = decrypt_cipher(plaintext, ct_tlv->val, ct_tlv->length, iv_tlv->val);

        // Output to stdout
        output_io(plaintext, plain_len);

        free_tlv(data);
        break;
    }
    default:
        exit(6);  // Unexpected message
    }
}
