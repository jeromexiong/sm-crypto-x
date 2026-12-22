#ifndef SM_CRYPTO_CORE_H_
#define SM_CRYPTO_CORE_H_
#ifdef __cplusplus
extern "C" {
#endif

/* 失败语义：返回 NULL 表示抛错，用 smx_last_error() 取消息；
   返回空串表示业务失败（与 sm-crypto 0.5.7 的 "" 语义一致）。
   返回值为堆内存，必须 smx_free()。 */

void smx_free(char *ptr);
const char *smx_last_error(void);

/* sm2 */
char *smx_sm2_generate_keypair(void); /* "privateKey,publicKey" */
char *smx_sm2_pub_from_priv(const char *priv_hex);
char *smx_sm2_compress(const char *pub_hex);
int smx_sm2_compare(const char *a, const char *b);
int smx_sm2_verify_pub(const char *pub_hex);
char *smx_sm2_encrypt(const char *msg, const char *pub_hex, unsigned int cipher_mode);
char *smx_sm2_decrypt(const char *ct_hex, const char *priv_hex, unsigned int cipher_mode);
char *smx_sm2_sign(const char *msg, const char *priv_hex, int hash, int der,
                  const char *user_id, const char *pub_hex);
int smx_sm2_verify_sig(const char *msg, const char *sig_hex, const char *pub_hex,
                      int hash, int der, const char *user_id);
char *smx_sm2_get_point(void); /* "privateKey,publicKey,k,x1" */
char *smx_sm2_ecdh(const char *priv_hex, const char *peer_pub_hex);
char *smx_sm2_compute_z(const char *pub_hex, const char *user_id);

/* sm3 */
char *smx_sm3(const char *msg, const char *key_hex);
char *smx_sm3_pbkdf2(const char *password, const char *salt_hex,
                     unsigned int iterations, unsigned int out_len);

/* sm4：output="array" 时返回逗号分隔的十进制字节 */
char *smx_sm4_encrypt(const char *msg, const char *key_hex, const char *padding,
                      const char *mode, const char *iv_hex, const char *output);
char *smx_sm4_decrypt(const char *ct_hex, const char *key_hex, const char *padding,
                      const char *mode, const char *iv_hex, const char *output);
char *smx_sm4_ctr(const char *data_hex, const char *key_hex, const char *iv_hex);

#ifdef __cplusplus
}
#endif
#endif
