#include <stdio.h>
/* planted: AES S-box (first bytes match the Rijndael S-box fingerprint) */
static const unsigned char aes_sbox[16] = {
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76};
/* planted: DES S-box row */
static const unsigned char des_sbox0[16] = {14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7};
/* planted: embedded private key + cloud key + weak algo names + secret */
static const char *pem =
  "-----BEGIN RSA PRIVATE KEY-----\n"
  "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n"
  "-----END RSA PRIVATE KEY-----\n";
static const char *aws = "AKIAIOSFODNN7EXAMPLE";
static const char *algo1 = "RC4";
static const char *algo2 = "MD5";
static const char *secret = "api_key=Zx9KpQ2mN8vLw4Rt7Yb3Fh6Jc1Dg5Ak";
int main(void){
  volatile int s = aes_sbox[0] + des_sbox0[0];
  printf("%s %s %s %s %s %d\n", pem, aws, algo1, algo2, secret, s);
  return 0;
}
