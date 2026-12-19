// AWS-LC FIPS 203/204 adapters. Output sizes are fixed by the algorithms.
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/experimental/kem_deterministic_api.h>
#include <openssl/nid.h>
#include <openssl/mem.h>
#include <stdint.h>

void release(uint8_t *p, size_t n) {
  OPENSSL_cleanse(p, n);
  free(p);
}

int public87(const uint8_t *seed, uint8_t *pk) {
  EVP_PKEY *key = EVP_PKEY_pqdsa_new_raw_private_key(NID_MLDSA87, seed, 32);
  size_t len = 2592;
  int ok = key && EVP_PKEY_get_raw_public_key(key, pk, &len) == 1 && len == 2592;
  EVP_PKEY_free(key);
  return ok;
}

int sign87(const uint8_t *seed, const uint8_t *msg, size_t n, uint8_t *sig) {
  EVP_PKEY *key = EVP_PKEY_pqdsa_new_raw_private_key(NID_MLDSA87, seed, 32);
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  size_t len = 4627;
  int ok = key && ctx && EVP_DigestSignInit(ctx, NULL, NULL, NULL, key) == 1 &&
    EVP_DigestSign(ctx, sig, &len, msg, n) == 1 && len == 4627;
  EVP_MD_CTX_free(ctx);
  EVP_PKEY_free(key);
  return ok;
}

int verify87(const uint8_t *pk, const uint8_t *msg, size_t n, const uint8_t *sig) {
  EVP_PKEY *key = EVP_PKEY_pqdsa_new_raw_public_key(NID_MLDSA87, pk, 2592);
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  int ok = key && ctx && EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, key) == 1 &&
    EVP_DigestVerify(ctx, sig, 4627, msg, n) == 1;
  EVP_MD_CTX_free(ctx);
  EVP_PKEY_free(key);
  return ok;
}

static EVP_PKEY *expand(const uint8_t *seed) {
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, NULL);
  EVP_PKEY *key = NULL;
  size_t len = 64;
  if (!ctx || EVP_PKEY_keygen_init(ctx) != 1 ||
      EVP_PKEY_CTX_kem_set_params(ctx, NID_MLKEM1024) != 1 ||
      EVP_PKEY_keygen_deterministic(ctx, &key, seed, &len) != 1) {
    EVP_PKEY_free(key);
    key = NULL;
  }
  EVP_PKEY_CTX_free(ctx);
  return key;
}

int public1024(const uint8_t *seed, uint8_t *pk) {
  EVP_PKEY *key = expand(seed);
  size_t len = 1568;
  int ok = key && EVP_PKEY_get_raw_public_key(key, pk, &len) == 1 && len == 1568;
  EVP_PKEY_free(key);
  return ok;
}

int encaps1024(const uint8_t *pk, uint8_t *ct, uint8_t *secret) {
  EVP_PKEY *key = EVP_PKEY_kem_new_raw_public_key(NID_MLKEM1024, pk, 1568);
  EVP_PKEY_CTX *ctx = key ? EVP_PKEY_CTX_new(key, NULL) : NULL;
  size_t n = 1568, m = 32;
  int ok = ctx && EVP_PKEY_encapsulate(ctx, ct, &n, secret, &m) == 1 && n == 1568 && m == 32;
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(key);
  return ok;
}

int decaps1024(const uint8_t *seed, const uint8_t *ct, uint8_t *secret) {
  EVP_PKEY *key = expand(seed);
  EVP_PKEY_CTX *ctx = key ? EVP_PKEY_CTX_new(key, NULL) : NULL;
  size_t n = 32;
  int ok = ctx && EVP_PKEY_decapsulate(ctx, secret, &n, ct, 1568) == 1 && n == 32;
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(key);
  return ok;
}
